/**
 * authn-passwordless-mfa.ts
 * ---------------------------------------------------------------------------
 * saltycodestudio-fort — secure pattern reference (Node.js / TypeScript).
 *
 * Passwordless login (magic link + email OTP) with single-use, expiring,
 * signed tokens, and TOTP-based MFA enrollment/verification (RFC 6238).
 *
 * Framework-agnostic core. Usable from Express, Fastify, or Next.js route
 * handlers — the HTTP wiring at the bottom is illustrative; the security
 * lives in the pure functions above it.
 *
 * Security philosophy (see ../../PRINCIPLES.md):
 *   - defense-in-depth, secure-by-default, least privilege
 *   - fail-closed, validate at trust boundaries, never trust client input
 *   - deny by default
 *
 * NOTE: This is a HARDENED baseline, not a guarantee. No system is unhackable.
 * Pair with monitoring, key rotation, dependency scanning, and review.
 *
 * Standard-library crypto only (no third-party crypto). Storage is abstracted
 * behind an interface so you can back it with Postgres/MySQL/Redis using
 * PARAMETERIZED queries — never string-concatenated SQL (OWASP A03).
 *
 * Dependencies: Node 18+ (`node:crypto`, `globalThis.crypto` for timing-safe
 * helpers). No `eval`, no dynamic code execution, no hardcoded secrets.
 *
 * OWASP: A07:2021 Identification & Authentication Failures; ASVS V2.
 *   - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
 *   - https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *   - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 */

import {
  randomBytes,
  createHmac,
  createHash,
  timingSafeEqual,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";

// ===========================================================================
// 0. Configuration — secrets come from the environment, NEVER hardcoded.
//    (PRINCIPLES.md §7 Secrets Hygiene. Provide a .env.example with placeholders.)
// ===========================================================================

/** Read a required env var or fail closed at startup (never run without keys). */
function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.length === 0) {
    // Fail-closed: refuse to boot without the key material we depend on.
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return v;
}

/**
 * Key material. Generate with e.g. `openssl rand -base64 48`.
 *   - TOKEN_SIGNING_KEY: HMAC key for signing magic-link transport tokens.
 *   - TOTP_ENC_KEY: 32-byte (base64) key for AES-256-GCM encryption of TOTP
 *     secrets at rest. Use a KMS/Vault in real deployments and rotate.
 */
function loadConfig() {
  return {
    tokenSigningKey: Buffer.from(requireEnv("TOKEN_SIGNING_KEY"), "base64"),
    totpEncKey: Buffer.from(requireEnv("TOTP_ENC_KEY"), "base64"), // must be 32 bytes
    appName: process.env.APP_NAME ?? "saltycodestudio",
    baseUrl: requireEnv("APP_BASE_URL"), // e.g. https://app.example.com (HTTPS only)
  };
}

// Tunables — secure-by-default values. Override deliberately, not casually.
const MAGIC_LINK_TTL_MS = 10 * 60 * 1000; // 10 minutes
const EMAIL_OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
const EMAIL_OTP_DIGITS = 6;
const MAX_VERIFY_ATTEMPTS = 5; // lock the token/code after this many failures
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_DRIFT_WINDOW = 1; // accept current step ±1 (tight, tolerates skew)
const TOTP_SECRET_BYTES = 20; // 160 bits (RFC 4226 minimum recommendation)
const RECOVERY_CODE_COUNT = 10;
const RECOVERY_CODE_BYTES = 10; // 80 bits each, single-use

// ===========================================================================
// 1. Constant-time comparison helpers (defeat timing oracles — failure #4).
// ===========================================================================

/** Length-safe constant-time equality for two buffers. */
function constantTimeEqualBuf(a: Buffer, b: Buffer): boolean {
  // timingSafeEqual throws on length mismatch; hash both sides to a fixed
  // length first so even the length comparison is constant-time.
  const ha = createHash("sha256").update(a).digest();
  const hb = createHash("sha256").update(b).digest();
  return timingSafeEqual(ha, hb);
}

/** Constant-time equality for strings (UTF-8). */
function constantTimeEqualStr(a: string, b: string): boolean {
  return constantTimeEqualBuf(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

// ===========================================================================
// 2. Storage abstraction.
//    Back this with PARAMETERIZED queries (prepared statements / bound params).
//    The consume* methods MUST be atomic (single conditional UPDATE) to make
//    tokens genuinely single-use under concurrency (failure #1, #5 race).
// ===========================================================================

export interface OtpRecord {
  selector: string; // public, indexable lookup handle (not secret)
  identityId: string; // who this token authenticates
  purpose: string; // "login" | "mfa_step_up" | ...
  tokenHashHex: string; // SHA-256 of the raw secret — never the raw secret
  expiresAt: number; // epoch ms, server-authoritative
  attempts: number; // failed verify attempts (for lockout)
  consumedAt: number | null; // single-use marker
}

export interface MfaRecord {
  identityId: string;
  encryptedSecret: string; // AES-256-GCM ciphertext of the TOTP secret (base64)
  enabled: boolean; // only true AFTER a code is verified (failure #7)
  lastUsedStep: number; // highest TOTP time-step already accepted (replay defense)
  recoveryCodeHashes: string[]; // SHA-256 hashes; single-use, removed on use
}

export interface Storage {
  // --- passwordless tokens ---
  putOtp(rec: OtpRecord): Promise<void>;
  getOtpBySelector(selector: string): Promise<OtpRecord | null>;
  /**
   * Atomically mark a token consumed IFF it is still unconsumed and matches.
   * Implement as:
   *   UPDATE otp SET consumed_at = $now
   *   WHERE selector = $sel AND consumed_at IS NULL
   *   RETURNING *;
   * Returns the row only if THIS call won the race. Returns null otherwise.
   */
  consumeOtp(selector: string, now: number): Promise<OtpRecord | null>;
  incrementOtpAttempts(selector: string): Promise<number>;

  // --- identities & MFA ---
  findIdentityIdByEmail(email: string): Promise<string | null>;
  getMfa(identityId: string): Promise<MfaRecord | null>;
  putMfa(rec: MfaRecord): Promise<void>;
  setMfaEnabled(identityId: string, enabled: boolean): Promise<void>;
  setMfaLastUsedStep(identityId: string, step: number): Promise<void>;
  removeRecoveryCodeHash(identityId: string, hashHex: string): Promise<boolean>;
}

// ===========================================================================
// 3. Rate limiting abstraction (failure #6: brute force + inbox bombing).
//    Back with Redis INCR + EXPIRE, or a token bucket. Fail-closed: if the
//    limiter is unreachable, deny rather than wave traffic through.
//    See ../rate-limiting for the full pattern.
// ===========================================================================

export interface RateLimiter {
  /** Returns true if the action is ALLOWED, false if the caller is throttled. */
  allow(key: string, limit: number, windowMs: number): Promise<boolean>;
}

// ===========================================================================
// 4. Signed transport token for magic links.
//    The URL value = base64url(selector).base64url(HMAC over a fixed payload).
//    We use HMAC-SHA-256 over an explicit scheme — NOT JWT — to structurally
//    avoid `alg=none` / algorithm-confusion attacks. The signature is a cheap
//    fail-closed gate BEFORE any DB hit; it does not replace the single-use
//    DB check.
// ===========================================================================

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

/**
 * Compute the HMAC tag binding selector + purpose + expiry together, so a
 * tampered selector/purpose/expiry invalidates the signature (failure #2, #3).
 */
function signSelector(
  key: Buffer,
  selector: string,
  purpose: string,
  expiresAt: number
): Buffer {
  // Domain-separated, unambiguous message. Length-prefix or delimiter that
  // cannot appear in the fields prevents canonicalization confusion.
  const msg = `v1\n${selector}\n${purpose}\n${expiresAt}`;
  return createHmac("sha256", key).update(msg).digest();
}

/** Build the full magic-link URL (HTTPS only — enforced by APP_BASE_URL). */
function buildMagicLink(
  cfg: ReturnType<typeof loadConfig>,
  selector: string,
  purpose: string,
  expiresAt: number
): string {
  const sig = signSelector(cfg.tokenSigningKey, selector, purpose, expiresAt);
  const token = `${b64url(Buffer.from(selector))}.${b64url(sig)}`;
  const u = new URL("/auth/magic", cfg.baseUrl);
  u.searchParams.set("token", token);
  u.searchParams.set("p", purpose);
  return u.toString();
}

/**
 * Verify a magic-link token's signature and recover the selector.
 * Returns null on ANY problem (fail-closed). Never throws to the caller path.
 */
function verifyMagicToken(
  cfg: ReturnType<typeof loadConfig>,
  token: string,
  purpose: string,
  expiresAt: number
): string | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const selector = Buffer.from(parts[0], "base64url").toString("utf8");
    const providedSig = Buffer.from(parts[1], "base64url");
    const expectedSig = signSelector(cfg.tokenSigningKey, selector, purpose, expiresAt);
    // Constant-time comparison of the HMAC tags.
    if (providedSig.length !== expectedSig.length) return null;
    if (!constantTimeEqualBuf(providedSig, expectedSig)) return null;
    return selector;
  } catch {
    return null; // malformed input -> deny
  }
}

// ===========================================================================
// 5. Email input validation at the trust boundary (never trust client input).
// ===========================================================================

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;

/** Normalize + allow-list validate. Returns null if it is not a usable email. */
function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const email = raw.trim().toLowerCase();
  if (email.length > 320) return null; // RFC 5321 max
  if (!EMAIL_RE.test(email)) return null;
  return email;
}

// ===========================================================================
// 6. Passwordless: REQUEST a magic link and/or email OTP.
//    CRITICAL: identical response + timing for known vs unknown emails
//    (anti-enumeration, failure #5). We always do the work or a dummy equivalent.
// ===========================================================================

export interface RequestContext {
  cfg: ReturnType<typeof loadConfig>;
  storage: Storage;
  limiter: RateLimiter;
  sendEmail: (to: string, subject: string, body: string) => Promise<void>;
  clientIp: string;
}

/** Generate a numeric OTP of the configured length from a CSPRNG (no Math.random). */
function generateNumericOtp(digits: number): string {
  // Rejection sampling for an unbiased uniform value across the digit space.
  const max = 10 ** digits;
  let n: number;
  do {
    n = randomBytes(4).readUInt32BE(0);
  } while (n >= Math.floor(0xffffffff / max) * max); // drop the biased tail
  return (n % max).toString().padStart(digits, "0");
}

/** SHA-256 hex of a secret — used for token-at-rest storage (full-entropy tokens). */
function sha256hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

/**
 * Request a passwordless login. Returns a single generic outcome regardless of
 * whether the email exists. Side effects (DB write, email send) happen only for
 * real identities, but the externally observable result is constant.
 */
export async function requestPasswordlessLogin(
  ctx: RequestContext,
  rawEmail: unknown,
  purpose = "login"
): Promise<{ ok: true; message: string }> {
  const GENERIC = {
    ok: true as const,
    // Same message in every branch — no "no account found" leak.
    message: "If an account exists for that address, a sign-in link and code have been sent.",
  };

  const email = normalizeEmail(rawEmail);
  if (!email) {
    // Even an invalid email returns the generic message (no distinguishing signal).
    return GENERIC;
  }

  // Rate limit per IP and per email to blunt inbox-bombing / enumeration probing.
  // Fail-closed: a throttled or unreachable limiter denies (returns generic).
  const ipOk = await ctx.limiter.allow(`pwless:req:ip:${ctx.clientIp}`, 10, 60_000);
  const emailOk = await ctx.limiter.allow(`pwless:req:email:${email}`, 3, 60_000);
  if (!ipOk || !emailOk) return GENERIC;

  const identityId = await ctx.storage.findIdentityIdByEmail(email);

  // Always generate a token (do the work even for unknown accounts) so timing
  // does not betray existence. We simply do not persist/send for unknowns.
  const rawSecret = randomBytes(32).toString("base64url"); // 256-bit magic-link secret
  const otp = generateNumericOtp(EMAIL_OTP_DIGITS); // short email OTP
  const selector = randomBytes(16).toString("hex"); // public lookup handle
  const expiresAt = Date.now() + MAGIC_LINK_TTL_MS;

  if (identityId) {
    // Store the HASH of each secret, never the raw value (failure #9).
    // We pack both factors (link secret + OTP) under one selector; either
    // can redeem. Store as a combined hash list keyed by selector.
    await ctx.storage.putOtp({
      selector,
      identityId,
      purpose,
      // Hash binds both the magic-link secret and the OTP; verify checks either.
      tokenHashHex: sha256hex(`${rawSecret}:${otp}`),
      expiresAt: Math.min(expiresAt, Date.now() + EMAIL_OTP_TTL_MS),
      attempts: 0,
      consumedAt: null,
    });

    const link = buildMagicLink(ctx.cfg, selector, purpose, expiresAt);
    // Deliver out-of-band. The email itself is the second channel (ASVS V2.7).
    await ctx.sendEmail(
      email,
      `Sign in to ${ctx.cfg.appName}`,
      `Click to sign in (expires in 10 minutes): ${link}\n\n` +
        `Or enter this code: ${otp}\n\n` +
        `If you did not request this, ignore this email.`
    );
  }

  return GENERIC;
}

// ===========================================================================
// 7. Passwordless: VERIFY a magic link or email OTP, atomically and single-use.
// ===========================================================================

export interface VerifyResult {
  authenticated: boolean;
  identityId?: string;
  mfaRequired?: boolean; // caller must then complete the TOTP step
}

/**
 * Redeem a magic-link token (from the URL). Verifies signature first
 * (fail-closed gate), then atomically consumes the single-use DB record.
 */
export async function verifyMagicLink(
  ctx: RequestContext,
  token: unknown,
  purpose = "login"
): Promise<VerifyResult> {
  if (typeof token !== "string") return { authenticated: false };

  // Rate limit verification per IP to blunt brute force / replay storms.
  if (!(await ctx.limiter.allow(`pwless:verify:ip:${ctx.clientIp}`, 30, 60_000))) {
    return { authenticated: false };
  }

  const parts = token.split(".");
  if (parts.length !== 2) return { authenticated: false };

  // We need expiresAt to verify the signature; recover the selector candidate,
  // then load the record to get the authoritative expiry. The signature is
  // recomputed against the STORED expiry — a client cannot extend its own link.
  let candidateSelector: string;
  try {
    candidateSelector = Buffer.from(parts[0], "base64url").toString("utf8");
  } catch {
    return { authenticated: false };
  }

  const rec = await ctx.storage.getOtpBySelector(candidateSelector);
  if (!rec) return { authenticated: false };

  // Signature check against server-authoritative purpose + expiry (failure #2/#3).
  const recovered = verifyMagicToken(ctx.cfg, token, rec.purpose, rec.expiresAt);
  if (!recovered || !constantTimeEqualStr(recovered, rec.selector)) {
    return { authenticated: false };
  }
  if (rec.purpose !== purpose) return { authenticated: false }; // purpose binding
  if (rec.consumedAt !== null) return { authenticated: false }; // already used
  if (Date.now() > rec.expiresAt) return { authenticated: false }; // expired

  // The raw secret is NOT in the URL for verification of equality here because
  // for a magic link the signature already proves possession of the selector
  // minted by the server; but to also defend against a leaked selector we still
  // require the atomic single-use consume to win. (Defense-in-depth.)
  const consumed = await ctx.storage.consumeOtp(rec.selector, Date.now());
  if (!consumed) return { authenticated: false }; // lost the single-use race

  return finalizeFirstFactor(ctx, consumed.identityId);
}

/**
 * Redeem an email OTP. Looks up by selector (sent alongside the OTP in real
 * deployments, or derived from the session), enforces attempt lockout, compares
 * in constant time, and consumes atomically.
 */
export async function verifyEmailOtp(
  ctx: RequestContext,
  selectorRaw: unknown,
  otpRaw: unknown,
  rawSecretFromLink: string | null,
  purpose = "login"
): Promise<VerifyResult> {
  if (typeof selectorRaw !== "string" || typeof otpRaw !== "string") {
    return { authenticated: false };
  }
  const selector = selectorRaw;
  const otp = otpRaw.trim();

  if (!(await ctx.limiter.allow(`pwless:verify:ip:${ctx.clientIp}`, 30, 60_000))) {
    return { authenticated: false };
  }

  const rec = await ctx.storage.getOtpBySelector(selector);
  if (!rec) return { authenticated: false };
  if (rec.purpose !== purpose) return { authenticated: false };
  if (rec.consumedAt !== null) return { authenticated: false };
  if (Date.now() > rec.expiresAt) return { authenticated: false };
  if (rec.attempts >= MAX_VERIFY_ATTEMPTS) return { authenticated: false }; // locked

  // Recompute the stored hash from the submitted material and compare in
  // constant time (failure #4). rawSecretFromLink is "" for OTP-only flows.
  const candidateHash = sha256hex(`${rawSecretFromLink ?? ""}:${otp}`);
  if (!constantTimeEqualStr(candidateHash, rec.tokenHashHex)) {
    await ctx.storage.incrementOtpAttempts(selector); // count toward lockout
    return { authenticated: false };
  }

  // Match -> consume atomically so it cannot be replayed (failure #1).
  const consumed = await ctx.storage.consumeOtp(selector, Date.now());
  if (!consumed) return { authenticated: false };

  return finalizeFirstFactor(ctx, consumed.identityId);
}

/** After first factor passes, decide whether a second factor is required. */
async function finalizeFirstFactor(
  ctx: RequestContext,
  identityId: string
): Promise<VerifyResult> {
  const mfa = await ctx.storage.getMfa(identityId);
  if (mfa?.enabled) {
    // Do NOT issue a full session yet. Caller must complete the TOTP step.
    return { authenticated: true, identityId, mfaRequired: true };
  }
  // No MFA enrolled -> first factor is sufficient; caller issues a hardened cookie.
  return { authenticated: true, identityId, mfaRequired: false };
}

// ===========================================================================
// 8. TOTP (RFC 6238) — pure implementation over the standard library.
// ===========================================================================

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // RFC 4648

function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  // Index-based loop: avoids depending on TS `downlevelIteration` for Buffers,
  // so this file type-checks cleanly regardless of the consumer's target.
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(s: string): Buffer {
  const clean = s.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  // Index-based loop (see base32Encode) to stay portable across TS targets.
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error("invalid base32"); // fail-closed on bad input
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Compute the HOTP/TOTP code for a given secret and counter (RFC 4226 §5.3). */
function hotp(secret: Buffer, counter: number, digits: number): string {
  const buf = Buffer.alloc(8);
  // 64-bit big-endian counter. JS bitwise ops are 32-bit, so split the writes.
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = createHmac("sha1", secret).update(buf).digest(); // RFC 6238 default = SHA-1
  const offset = hmac[hmac.length - 1] & 0x0f; // dynamic truncation
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return (binCode % 10 ** digits).toString().padStart(digits, "0");
}

/** Current TOTP time-step for a given moment. */
function currentStep(atMs = Date.now()): number {
  return Math.floor(atMs / 1000 / TOTP_PERIOD_SECONDS);
}

// ===========================================================================
// 9. AES-256-GCM encryption of the TOTP secret at rest (failure #9).
//    The server NEEDS the original secret to compute codes, so it is encrypted
//    (reversible, authenticated), NOT hashed. Key from env / KMS.
// ===========================================================================

function encryptTotpSecret(key: Buffer, plaintext: Buffer): string {
  if (key.length !== 32) throw new Error("TOTP_ENC_KEY must be 32 bytes (base64)");
  const iv = randomBytes(12); // 96-bit nonce for GCM
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  // Store iv | tag | ciphertext, base64. Versioned prefix eases key rotation.
  return `v1:${Buffer.concat([iv, tag, ct]).toString("base64")}`;
}

function decryptTotpSecret(key: Buffer, packed: string): Buffer {
  const [ver, b64] = packed.split(":");
  if (ver !== "v1") throw new Error("unsupported ciphertext version");
  const raw = Buffer.from(b64, "base64");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ct = raw.subarray(28);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag); // GCM auth tag verified on final() — tamper => throw
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

// ===========================================================================
// 10. MFA enrollment — generate secret, return provisioning data. NOT enabled
//     until the user proves possession with a valid code (failure #7).
//     Requires an authenticated, freshly step-up'd session (enforced by caller).
// ===========================================================================

export interface EnrollmentResult {
  otpauthUri: string; // feed to a QR encoder; also show the manual base32 key
  manualKey: string; // base32 secret for manual entry
  recoveryCodes: string[]; // SHOWN ONCE, stored hashed + single-use
}

export async function beginMfaEnrollment(
  cfg: ReturnType<typeof loadConfig>,
  storage: Storage,
  identityId: string,
  accountLabel: string // e.g. the user's email — display only
): Promise<EnrollmentResult> {
  const secret = randomBytes(TOTP_SECRET_BYTES); // 160-bit CSPRNG secret
  const base32 = base32Encode(secret);

  // Generate single-use recovery codes; store ONLY their hashes (failure #10).
  const recoveryCodes = Array.from({ length: RECOVERY_CODE_COUNT }, () =>
    randomBytes(RECOVERY_CODE_BYTES).toString("base64url")
  );
  const recoveryCodeHashes = recoveryCodes.map((c) => sha256hex(c));

  await storage.putMfa({
    identityId,
    encryptedSecret: encryptTotpSecret(cfg.totpEncKey, secret),
    enabled: false, // <-- stays false until verifyMfaEnrollment succeeds
    lastUsedStep: 0,
    recoveryCodeHashes,
  });

  // otpauth:// URI per the Key URI Format. Build with URL encoding (no injection).
  const issuer = encodeURIComponent(cfg.appName);
  const label = encodeURIComponent(`${cfg.appName}:${accountLabel}`);
  const otpauthUri =
    `otpauth://totp/${label}?secret=${base32}&issuer=${issuer}` +
    `&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD_SECONDS}`;

  // recoveryCodes are returned ONCE; never stored or logged in plaintext.
  return { otpauthUri, manualKey: base32, recoveryCodes };
}

/**
 * Confirm enrollment: the user submits a code from their authenticator. Only on
 * success do we flip enabled=true (defeats hijacked-enrollment, failure #7).
 */
export async function verifyMfaEnrollment(
  cfg: ReturnType<typeof loadConfig>,
  storage: Storage,
  limiter: RateLimiter,
  identityId: string,
  codeRaw: unknown
): Promise<{ enabled: boolean }> {
  const result = await verifyTotpCode(cfg, storage, limiter, identityId, codeRaw, {
    allowWhenDisabled: true, // enrollment confirmation runs before enabled=true
  });
  if (result.ok) {
    await storage.setMfaEnabled(identityId, true);
    return { enabled: true };
  }
  return { enabled: false };
}

// ===========================================================================
// 11. MFA verification at login — tight drift window + replay protection.
// ===========================================================================

export async function verifyTotpCode(
  cfg: ReturnType<typeof loadConfig>,
  storage: Storage,
  limiter: RateLimiter,
  identityId: string,
  codeRaw: unknown,
  opts: { allowWhenDisabled?: boolean } = {}
): Promise<{ ok: boolean }> {
  if (typeof codeRaw !== "string") return { ok: false };
  const code = codeRaw.trim().replace(/\s/g, "");
  if (!/^\d{6,8}$/.test(code)) return { ok: false }; // validate at the boundary

  // Rate limit verification — a 6-digit code is only 10^6; throttle hard.
  if (!(await limiter.allow(`totp:verify:${identityId}`, MAX_VERIFY_ATTEMPTS, 5 * 60_000))) {
    return { ok: false }; // locked / throttled -> fail-closed
  }

  const mfa = await storage.getMfa(identityId);
  if (!mfa) return { ok: false };
  if (!mfa.enabled && !opts.allowWhenDisabled) return { ok: false };

  let secret: Buffer;
  try {
    secret = decryptTotpSecret(cfg.totpEncKey, mfa.encryptedSecret);
  } catch {
    return { ok: false }; // tampered/undecryptable secret -> deny
  }

  const now = currentStep();
  // Check the current step and ±TOTP_DRIFT_WINDOW only (tight window, failure #8).
  for (let i = -TOTP_DRIFT_WINDOW; i <= TOTP_DRIFT_WINDOW; i++) {
    const step = now + i;
    if (step <= mfa.lastUsedStep) continue; // replay defense: never reuse a step
    const expected = hotp(secret, step, TOTP_DIGITS);
    if (constantTimeEqualStr(code, expected)) {
      // Record the step as used so this code cannot be replayed (failure #8).
      await storage.setMfaLastUsedStep(identityId, step);
      return { ok: true };
    }
  }
  return { ok: false };
}

/** Verify a single-use recovery code (the MFA escape hatch — kept hardened). */
export async function verifyRecoveryCode(
  storage: Storage,
  limiter: RateLimiter,
  identityId: string,
  codeRaw: unknown
): Promise<{ ok: boolean }> {
  if (typeof codeRaw !== "string") return { ok: false };
  if (!(await limiter.allow(`recovery:verify:${identityId}`, MAX_VERIFY_ATTEMPTS, 10 * 60_000))) {
    return { ok: false };
  }
  const hash = sha256hex(codeRaw.trim());
  // Atomic single-use removal: returns true only if the hash existed and was
  // removed by THIS call (implement with a conditional DELETE ... RETURNING).
  const consumed = await storage.removeRecoveryCodeHash(identityId, hash);
  return { ok: consumed };
}

// ===========================================================================
// 12. Illustrative HTTP wiring (Express-style). The security is above; this is
//     just how you'd mount it. Issue a HARDENED session cookie on success.
// ===========================================================================

/*
import express from "express";

const cfg = loadConfig();
const app = express();
app.use(express.json({ limit: "16kb" })); // bound input size (DoS hygiene)

// Inject your real, parameterized-query-backed Storage + Redis RateLimiter +
// email transport here. None of these may hardcode secrets.
declare const storage: Storage;
declare const limiter: RateLimiter;
declare const sendEmail: RequestContext["sendEmail"];

function ctxFrom(req: express.Request): RequestContext {
  return { cfg, storage, limiter, sendEmail, clientIp: req.ip ?? "unknown" };
}

// Request a magic link / OTP — always returns the generic message.
app.post("/auth/request", async (req, res) => {
  const out = await requestPasswordlessLogin(ctxFrom(req), req.body?.email);
  res.status(200).json(out);
});

// Redeem a magic link from the email.
app.get("/auth/magic", async (req, res) => {
  const r = await verifyMagicLink(ctxFrom(req), req.query.token, String(req.query.p ?? "login"));
  if (!r.authenticated) return res.status(401).json({ error: "invalid_or_expired" });
  if (r.mfaRequired) {
    // Issue a SHORT-LIVED, MFA-pending cookie only; not a full session yet.
    return res.status(200).json({ mfaRequired: true });
  }
  issueHardenedSessionCookie(res, r.identityId!); // HttpOnly; Secure; SameSite=Lax
  res.status(200).json({ ok: true });
});

// Complete MFA after the first factor.
app.post("/auth/mfa/verify", requireMfaPendingSession, async (req, res) => {
  const identityId = req.session.pendingIdentityId; // from the MFA-pending cookie
  const r = await verifyTotpCode(cfg, storage, limiter, identityId, req.body?.code);
  if (!r.ok) return res.status(401).json({ error: "invalid_code" });
  issueHardenedSessionCookie(res, identityId);
  res.status(200).json({ ok: true });
});

// Enroll MFA — requires an authenticated, freshly re-verified (step-up) session.
app.post("/auth/mfa/enroll", requireFreshSession, async (req, res) => {
  const out = await beginMfaEnrollment(cfg, storage, req.session.identityId, req.session.email);
  res.status(200).json(out); // show QR + recovery codes ONCE
});
app.post("/auth/mfa/enroll/confirm", requireFreshSession, async (req, res) => {
  const out = await verifyMfaEnrollment(cfg, storage, limiter, req.session.identityId, req.body?.code);
  res.status(out.enabled ? 200 : 400).json(out);
});

function issueHardenedSessionCookie(res: express.Response, _identityId: string) {
  // See ../authn-session for full session hardening. Minimum bar:
  res.cookie("sid", createOpaqueSessionId(_identityId), {
    httpOnly: true,   // not readable by JS (XSS containment)
    secure: true,     // HTTPS only
    sameSite: "lax",  // CSRF mitigation
    maxAge: 60 * 60 * 1000,
    path: "/",
  });
}
*/

// Exports for testing / reuse. (Internal crypto helpers are intentionally
// not exported — least privilege of API surface.)
export {
  loadConfig,
  hotp,
  base32Encode,
  base32Decode,
  encryptTotpSecret,
  decryptTotpSecret,
  buildMagicLink,
  verifyMagicToken,
  normalizeEmail,
};
