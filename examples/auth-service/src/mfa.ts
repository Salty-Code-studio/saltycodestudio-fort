/**
 * mfa.ts — TOTP multi-factor authentication (RFC 6238)
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * TOTP step-up after a successful password (or for any sensitive operation).
 * Controls (patterns/authn-passwordless-mfa):
 *   - HMAC-SHA1 TOTP per RFC 6238, 30s step, 6 digits.
 *   - CONSTANT-TIME code comparison (no early-exit -> no timing oracle).
 *   - BOUNDED drift: accept only the current +/- 1 window (clock skew), never a
 *     wide window that weakens the second factor.
 *   - REPLAY GUARD: a code, once accepted, is recorded so the same code in the
 *     same window cannot be reused (the store binds (userId, window)).
 *   - TOTP secret is stored ENCRYPTED at rest (see patterns/encryption-data-
 *     protection); this module never logs it.
 *
 * We implement TOTP with Node crypto only (no extra dependency). For WebAuthn /
 * passkeys (phishing-resistant, preferred where possible) use a vetted library
 * such as @simplewebauthn/server and verify the assertion server-side — the same
 * fail-closed, replay-guarded principles apply.
 *
 * Refs: RFC 6238 (TOTP), RFC 4226 (HOTP), OWASP A07:2021, OWASP MFA Cheat Sheet.
 */

import { createHmac, timingSafeEqual, randomBytes } from 'node:crypto';

const STEP_SECONDS = 30;
const DIGITS = 6;
/** Accept the current window and ONE step either side. Do not widen this. */
const ALLOWED_DRIFT_STEPS = 1;

/** RFC 4628 base32 (no padding) for provisioning secrets to authenticator apps.*/
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input: string): Buffer {
  const clean = input.replace(/=+$/g, '').toUpperCase().replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32 in TOTP secret');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/** Generate a new TOTP secret (160 bits) to enroll a user. Encrypt before storage. */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

/** Compute the TOTP code for a given secret + counter (RFC 6238 / RFC 4226). */
function computeTotp(secret: Buffer, counter: number): string {
  const buf = Buffer.alloc(8);
  // Big-endian 64-bit counter. JS bitwise is 32-bit, so write hi/lo halves.
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = createHmac('sha1', secret).update(buf).digest();
  // Dynamic truncation (RFC 4226 §5.3). readUInt8 returns a definite number and
  // bounds-checks, which is both correct and clean under noUncheckedIndexedAccess.
  const offset = hmac.readUInt8(hmac.length - 1) & 0x0f;
  const binary =
    ((hmac.readUInt8(offset) & 0x7f) << 24) |
    (hmac.readUInt8(offset + 1) << 16) |
    (hmac.readUInt8(offset + 2) << 8) |
    hmac.readUInt8(offset + 3);
  return (binary % 10 ** DIGITS).toString().padStart(DIGITS, '0');
}

/** Replay guard: returns true if (userId, window) has NOT been used yet, and
 *  records it. In production back this with Redis (key TTL = a few windows). */
export interface TotpReplayGuard {
  tryConsume(userId: string, window: number): Promise<boolean>;
}

export interface VerifyTotpResult {
  ok: boolean;
}

/**
 * Verify a user-presented TOTP code. FAIL-CLOSED and REPLAY-GUARDED:
 *   - Bounded drift window only.
 *   - Constant-time digit comparison.
 *   - A matched window is consumed via the replay guard; reusing the same code
 *     in the same window is rejected even though it would otherwise be "valid."
 */
export async function verifyTotp(
  base32Secret: string,
  code: string,
  guard: TotpReplayGuard,
  userId: string,
  nowMs: number = Date.now(),
): Promise<VerifyTotpResult> {
  // Validate shape defensively (handler already did; defense-in-depth).
  if (!/^\d{6}$/.test(code)) return { ok: false };

  let secret: Buffer;
  try {
    secret = base32Decode(base32Secret);
  } catch {
    return { ok: false }; // malformed stored secret -> deny
  }

  const currentWindow = Math.floor(nowMs / 1000 / STEP_SECONDS);
  const presented = Buffer.from(code, 'utf8');

  for (let drift = -ALLOWED_DRIFT_STEPS; drift <= ALLOWED_DRIFT_STEPS; drift++) {
    const window = currentWindow + drift;
    const expected = Buffer.from(computeTotp(secret, window), 'utf8');
    // Constant-time compare; do NOT short-circuit out of the loop on mismatch
    // before checking the replay guard, but we may early-accept on match.
    if (expected.length === presented.length && timingSafeEqual(expected, presented)) {
      // Code is cryptographically valid for this window — now enforce single-use.
      const fresh = await guard.tryConsume(userId, window);
      return { ok: fresh }; // replayed same-window code => ok:false
    }
  }
  return { ok: false };
}

/** Build an otpauth:// URI for enrollment QR codes. Label/issuer are URI-encoded. */
export function totpProvisioningUri(secret: string, accountEmail: string, issuer: string): string {
  const label = encodeURIComponent(`${issuer}:${accountEmail}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(DIGITS),
    period: String(STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/** Generate N single-use recovery codes (return plaintext to user ONCE; store
 *  only hashes via passwords.hashRecoveryCode). */
export function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    // 10 hex chars grouped, ~40 bits each — fine as a single-use backup factor.
    const raw = randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}
