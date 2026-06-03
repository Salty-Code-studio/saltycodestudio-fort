/**
 * passwords.ts — password hashing & verification done right
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * Controls (patterns/password-hashing):
 *   1. Argon2id with OWASP-aligned params (memory-hard => expensive to crack
 *      offline after a DB breach). OWASP A02:2021 Cryptographic Failures.
 *   2. Optional HMAC PEPPER applied before hashing, with the pepper kept in a
 *      SEPARATE secret store. A hash-column leak alone is then not enough.
 *   3. Anti-enumeration: verify ALWAYS runs a hash (a fixed DUMMY hash if the
 *      user is absent) so the timing/branching of "no such user" matches "wrong
 *      password." OWASP A07:2021.
 *   4. Rehash-on-login: transparently upgrade hashes when params strengthen.
 *   5. HIBP k-anonymity breach check: reject known-pwned passwords WITHOUT ever
 *      sending the password or its full hash off-box (only a 5-char SHA-1 prefix).
 *
 * Dependency: `argon2` (node-argon2).  npm i argon2
 */

import argon2 from 'argon2';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

/** OWASP Password Storage Cheat Sheet Argon2id baseline. Tune to your hardware;
 *  target ~250–500ms per hash on your prod CPU. */
const ARGON2_OPTS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 19_456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
};

/** A precomputed dummy hash to verify against when the user does not exist, so
 *  attackers cannot distinguish "no such account" from "wrong password" by
 *  timing. Generated once at module load. */
let DUMMY_HASH_PROMISE: Promise<string> | null = null;
function dummyHash(pepper: Buffer): Promise<string> {
  if (!DUMMY_HASH_PROMISE) {
    DUMMY_HASH_PROMISE = argon2.hash(peppered('a-non-matching-sentinel-value', pepper), ARGON2_OPTS);
  }
  return DUMMY_HASH_PROMISE;
}

/** Apply the HMAC pepper. We HMAC the password with the server-held pepper key
 *  BEFORE Argon2, so the value Argon2 sees is useless without the pepper. */
function peppered(plaintext: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(plaintext, 'utf8').digest('base64');
}

/** Hash a new/changed password. */
export async function hashPassword(plaintext: string, pepper: Buffer): Promise<string> {
  return argon2.hash(peppered(plaintext, pepper), ARGON2_OPTS);
}

export interface VerifyResult {
  ok: boolean;
  /** True when the stored hash used weaker params and should be re-hashed. */
  needsRehash: boolean;
}

/**
 * Verify a password against a stored hash. FAIL-CLOSED and ENUMERATION-SAFE:
 *   - If `storedHash` is null (no such user / OAuth-only account), we STILL run
 *     a verify against the dummy hash, then return ok=false. Same work, same time.
 *   - Any error verifying => ok=false (deny), never "assume valid."
 */
export async function verifyPassword(
  plaintext: string,
  storedHash: string | null,
  pepper: Buffer,
): Promise<VerifyResult> {
  const candidate = peppered(plaintext, pepper);
  try {
    if (storedHash === null) {
      // Burn equivalent CPU so absent-user timing matches wrong-password timing.
      await argon2.verify(await dummyHash(pepper), candidate);
      return { ok: false, needsRehash: false };
    }
    const ok = await argon2.verify(storedHash, candidate);
    const needsRehash = ok && argon2.needsRehash(storedHash, ARGON2_OPTS);
    return { ok, needsRehash };
  } catch {
    // Malformed hash / verify error => deny. (fail-closed)
    return { ok: false, needsRehash: false };
  }
}

/**
 * HIBP "Pwned Passwords" range API via k-anonymity. We send ONLY the first 5
 * hex chars of the SHA-1 of the password; the password never leaves the box.
 * We then match the suffix locally in CONSTANT TIME.
 *
 * FAIL-CLOSED POLICY DECISION: if the breach service is unreachable, we DEFAULT
 * to rejecting unverifiable passwords on REGISTRATION / RESET (deny by default).
 * For login of an existing account we do NOT call this (it would just add an
 * outbound dependency to the hot path). Adjust to your risk appetite, but
 * document the choice.
 *
 * Dependency: global fetch (Node 18+).
 */
export async function isPasswordBreached(
  plaintext: string,
  opts: { failClosed?: boolean; fetchImpl?: typeof fetch } = {},
): Promise<boolean> {
  const failClosed = opts.failClosed ?? true;
  const doFetch = opts.fetchImpl ?? fetch;
  const sha1 = createHash('sha1').update(plaintext, 'utf8').digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  try {
    const res = await doFetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' }, // padded response hides count signal
      signal: AbortSignal.timeout(2500),
    });
    if (!res.ok) return failClosed; // service error => treat as breached if fail-closed
    const body = await res.text();
    const wantSuffix = Buffer.from(suffix, 'utf8');
    for (const line of body.split('\n')) {
      const lineSuffix = line.split(':')[0]?.trim();
      if (!lineSuffix) continue;
      const candidate = Buffer.from(lineSuffix.toUpperCase(), 'utf8');
      // Constant-time compare to avoid leaking which suffix matched via timing.
      if (candidate.length === wantSuffix.length && timingSafeEqual(candidate, wantSuffix)) {
        return true; // found in a breach corpus -> reject
      }
    }
    return false;
  } catch {
    return failClosed; // network/timeout => fail-closed default
  }
}

/** Hash a recovery code for storage (high-entropy => SHA-256 is adequate, but
 *  we still HMAC with the pepper for an extra layer). Compare in constant time. */
export function hashRecoveryCode(code: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(code.replace(/\s+/g, '').toUpperCase(), 'utf8').digest('hex');
}

export function verifyRecoveryCode(code: string, storedHashes: string[], pepper: Buffer): boolean {
  const candidate = Buffer.from(hashRecoveryCode(code, pepper), 'utf8');
  let matched = false;
  // Scan ALL codes so timing does not reveal position. (constant-ish time)
  for (const h of storedHashes) {
    const stored = Buffer.from(h, 'utf8');
    if (stored.length === candidate.length && timingSafeEqual(stored, candidate)) {
      matched = true;
    }
  }
  return matched;
}
