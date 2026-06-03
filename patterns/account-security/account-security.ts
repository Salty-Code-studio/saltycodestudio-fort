/**
 * account-security.ts — saltycodestudio-fort
 * ---------------------------------------------------------------------------
 * Hardened ACCOUNT-PROTECTION building blocks for Node/TypeScript. Designed to
 * be dropped into an Express, Fastify, or Next.js (route handler / server
 * action) codebase. The core classes are framework-agnostic; thin Express glue
 * is shown at the bottom.
 *
 * What this implements (defense-in-depth, secure-by-default, fail-closed):
 *   1. Login throttling + progressive lockout — per-account AND per-IP, so
 *      neither targeted brute force nor distributed credential stuffing wins.
 *   2. TOTP MFA (RFC 6238) verification with a constant-time, replay-resistant
 *      check, plus single-use hashed recovery codes.
 *   3. Device / session management — bind sessions to a device, list them,
 *      and revoke one or all (global sign-out) on demand or on compromise.
 *   4. Suspicious-login detection — score a login by new device, new
 *      geo/ASN, impossible travel, and Tor/known-bad IP, then step-up or block.
 *   5. Secure password reset with NO user enumeration — identical responses
 *      and timing whether or not the account exists; single-use, hashed,
 *      short-lived tokens; full session revocation on reset.
 *   6. Email-change confirmation — double opt-in: verify the NEW address AND
 *      notify the OLD one with an "undo" window before the change commits.
 *
 * Security philosophy (see ../../PRINCIPLES.md):
 *   - Fail closed        : store/RNG/IO error on a sensitive path => DENY.
 *   - Never trust client : IP comes from a CONFIGURED trusted proxy hop count,
 *                          never a raw forgeable X-Forwarded-For. Tokens are
 *                          verified server-side; client state is ignored.
 *   - Least privilege     : tokens are single-purpose, single-use, short-lived.
 *   - Deny by default      : unknown/expired/used token => reject.
 *   - Validate at boundary : all inputs normalized + checked before use.
 *   - No secrets in source : pepper/keys come from env / a secrets manager.
 *
 * Mitigates (OWASP):
 *   - A07:2021 Identification and Authentication Failures (brute force, weak
 *     MFA, credential stuffing, account enumeration).
 *   - A04:2021 Insecure Design (lockout, step-up, undo windows as controls).
 *   - A01:2021 Broken Access Control (session/device revocation).
 *   - API ASVS V2 (Authentication), V3 (Session Management).
 *
 * Dependencies (peer):
 *   npm i ioredis otpauth
 *   (otpauth is a small, dependency-free RFC 6238 TOTP lib. Node's built-in
 *    `crypto` covers hashing/CSPRNG/constant-time compare.)
 *
 * Config comes from the environment — NO secrets in source:
 *   ACCOUNT_TOKEN_PEPPER=<base64, >=32 bytes>   // HMAC key for token hashing
 *   REDIS_URL=rediss://:password@host:6379/0     // throttle/session store
 *
 * HONEST FRAMING: this is HARDENED and raises the bar substantially. It is NOT
 * "unhackable." Layer it with TLS everywhere, a strong CSP, a WAF/CDN edge
 * limit, breached-password checks, and monitoring/alerting on lockout and
 * step-up spikes.
 */

import crypto from 'node:crypto';
import type Redis from 'ioredis';
// `otpauth` provides standards-compliant TOTP. Type import kept structural so
// this file type-checks even before the dep is installed.
import { TOTP, Secret } from 'otpauth';

/* =========================================================================
 * 0. Shared crypto helpers — never trust input, always fail closed.
 * ===================================================================== */

/**
 * Load the token pepper (an HMAC key) from the environment. We HMAC reset /
 * email / recovery tokens before storing them, so a leaked DB/store dump does
 * NOT yield usable tokens (the attacker would also need the pepper, which lives
 * in a secrets manager). Fail closed: refuse to run a sensitive path without it.
 */
function loadPepper(): Buffer {
  const raw = process.env.ACCOUNT_TOKEN_PEPPER;
  if (!raw) {
    // Fail closed rather than silently downgrading to an unkeyed hash.
    throw new Error('ACCOUNT_TOKEN_PEPPER is not set; refusing to run insecurely.');
  }
  const key = Buffer.from(raw, 'base64');
  if (key.length < 32) {
    throw new Error('ACCOUNT_TOKEN_PEPPER must decode to >= 32 bytes.');
  }
  return key;
}

/** Generate a high-entropy, URL-safe secret token (the value sent to the user). */
function generateToken(bytes = 32): string {
  // 256 bits of CSPRNG entropy. Base64url so it is safe in URLs/headers.
  return crypto.randomBytes(bytes).toString('base64url');
}

/**
 * Derive the STORAGE key for a secret token. We HMAC-SHA-256 the raw token with
 * the pepper; only this digest is ever persisted. Verification re-derives and
 * compares in constant time, so timing does not leak whether a token matched.
 */
function hashToken(rawToken: string, pepper: Buffer): string {
  return crypto.createHmac('sha256', pepper).update(rawToken, 'utf8').digest('hex');
}

/** Constant-time string compare (avoids leaking match progress via timing). */
function timingSafeEqualStr(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) {
    // Compare against self to keep the work constant even on length mismatch.
    crypto.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

/** Normalize an email for comparison/keys (case-fold; trim). Validate elsewhere. */
function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/* =========================================================================
 * 1. Login throttling + progressive lockout
 *
 * Defense-in-depth: limit per ACCOUNT (stops targeted brute force) AND per IP
 * (stops one host spraying many accounts). Credential stuffing is distributed,
 * so neither dimension alone is enough — we enforce both.
 *
 * State lives in Redis with a TTL so counters self-expire. Fail CLOSED: if the
 * store is unreachable we treat the principal as locked (deny), because login
 * is a sensitive path and we must not let throttling silently disappear.
 * ===================================================================== */

export interface ThrottleConfig {
  /** Failures (per account) before a lockout window engages. */
  maxAccountFailures: number;
  /** Failures (per IP) before that IP is throttled across all accounts. */
  maxIpFailures: number;
  /** Rolling window over which failures are counted (seconds). */
  windowSec: number;
  /** Base lockout duration (seconds). Backoff multiplies this per lockout. */
  baseLockoutSec: number;
  /** Cap on the exponential backoff lockout (seconds). */
  maxLockoutSec: number;
}

export const DEFAULT_THROTTLE: ThrottleConfig = {
  maxAccountFailures: 5,
  maxIpFailures: 50,
  windowSec: 15 * 60,
  baseLockoutSec: 60,
  maxLockoutSec: 60 * 60,
};

export interface ThrottleDecision {
  allowed: boolean;
  /** Seconds the caller should wait before retrying (for Retry-After). */
  retryAfterSec: number;
  reason?: 'account_locked' | 'ip_locked' | 'store_error';
}

export class LoginThrottle {
  constructor(
    private readonly redis: Redis,
    private readonly cfg: ThrottleConfig = DEFAULT_THROTTLE,
    private readonly prefix = 'throttle',
  ) {}

  private accKey(accountId: string) {
    return `${this.prefix}:acc:${accountId}`;
  }
  private accLockKey(accountId: string) {
    return `${this.prefix}:acclock:${accountId}`;
  }
  private ipKey(ip: string) {
    return `${this.prefix}:ip:${ip}`;
  }

  /**
   * Call BEFORE verifying the password. Returns whether the attempt may proceed.
   * Deny-by-default: any store error fails closed.
   */
  async check(accountId: string, ip: string): Promise<ThrottleDecision> {
    try {
      const lockTtl = await this.redis.ttl(this.accLockKey(accountId));
      if (lockTtl > 0) {
        return { allowed: false, retryAfterSec: lockTtl, reason: 'account_locked' };
      }
      const ipCount = Number((await this.redis.get(this.ipKey(ip))) ?? 0);
      if (ipCount >= this.cfg.maxIpFailures) {
        return { allowed: false, retryAfterSec: this.cfg.windowSec, reason: 'ip_locked' };
      }
      return { allowed: true, retryAfterSec: 0 };
    } catch {
      // Fail closed on a sensitive auth path.
      return { allowed: false, retryAfterSec: this.cfg.baseLockoutSec, reason: 'store_error' };
    }
  }

  /**
   * Record a FAILED login. Increments both counters with a rolling TTL and,
   * once the account threshold is crossed, engages an exponential-backoff lock.
   * Returns the (possibly updated) decision so the caller can surface lockout.
   */
  async recordFailure(accountId: string, ip: string): Promise<ThrottleDecision> {
    try {
      const accKey = this.accKey(accountId);
      const ipKey = this.ipKey(ip);

      // Atomic increment + (re)set window TTL via a small pipeline.
      const pipe = this.redis.multi();
      pipe.incr(accKey);
      pipe.expire(accKey, this.cfg.windowSec);
      pipe.incr(ipKey);
      pipe.expire(ipKey, this.cfg.windowSec);
      const res = await pipe.exec();
      const accFailures = Number(res?.[0]?.[1] ?? 0);

      if (accFailures >= this.cfg.maxAccountFailures) {
        // Count how many times we've locked this account to grow the backoff.
        const lockTimes = await this.redis.incr(`${this.prefix}:acklocks:${accountId}`);
        await this.redis.expire(`${this.prefix}:acklocks:${accountId}`, this.cfg.maxLockoutSec);
        const backoff = Math.min(
          this.cfg.baseLockoutSec * 2 ** (lockTimes - 1),
          this.cfg.maxLockoutSec,
        );
        await this.redis.set(this.accLockKey(accountId), '1', 'EX', backoff);
        // Reset the rolling counter so the next window starts fresh post-lock.
        await this.redis.del(accKey);
        return { allowed: false, retryAfterSec: backoff, reason: 'account_locked' };
      }
      return { allowed: true, retryAfterSec: 0 };
    } catch {
      return { allowed: false, retryAfterSec: this.cfg.baseLockoutSec, reason: 'store_error' };
    }
  }

  /** Call on SUCCESSFUL login: clear the account's failure state. */
  async recordSuccess(accountId: string): Promise<void> {
    try {
      await this.redis.del(
        this.accKey(accountId),
        this.accLockKey(accountId),
        `${this.prefix}:acklocks:${accountId}`,
      );
    } catch {
      // Non-fatal: failing to clear counters only makes us stricter, never laxer.
    }
  }
}

/* =========================================================================
 * 2. TOTP MFA (RFC 6238) + single-use recovery codes
 *
 * The TOTP shared secret and recovery-code HASHES are stored server-side. We
 * verify with a small ±1 step window (clock skew) and REJECT reused codes via
 * a short-lived "consumed step" marker, so a sniffed 6-digit code cannot be
 * replayed within its validity window (OWASP MFA Cheat Sheet).
 * ===================================================================== */

export interface MfaSecretStore {
  /** Persist a per-user marker that a TOTP step was already consumed (replay guard). */
  markTotpStepConsumed(userId: string, step: number, ttlSec: number): Promise<boolean>;
}

export class TotpMfa {
  constructor(
    private readonly store: MfaSecretStore,
    private readonly issuer = 'saltycodestudio',
    private readonly periodSec = 30,
    private readonly digits = 6,
  ) {}

  /** Provision a new TOTP secret. Persist `secretBase32` server-side, encrypted. */
  provision(userId: string, accountName: string): { secretBase32: string; otpauthUri: string } {
    const secret = new Secret({ size: 20 }); // 160-bit secret per RFC 4226 guidance
    const totp = new TOTP({
      issuer: this.issuer,
      label: accountName,
      algorithm: 'SHA1', // SHA1 is the interoperable default for authenticator apps
      digits: this.digits,
      period: this.periodSec,
      secret,
    });
    return { secretBase32: secret.base32, otpauthUri: totp.toString() };
  }

  /**
   * Verify a user-supplied TOTP code. Returns true only if valid AND not yet
   * consumed. Constant-window verification; replay-resistant.
   */
  async verify(userId: string, secretBase32: string, code: string): Promise<boolean> {
    const cleaned = code.replace(/\s+/g, '');
    if (!/^\d{6,8}$/.test(cleaned)) return false; // validate at the boundary

    const totp = new TOTP({
      issuer: this.issuer,
      algorithm: 'SHA1',
      digits: this.digits,
      period: this.periodSec,
      secret: Secret.fromBase32(secretBase32),
    });

    // `delta` is the matched step offset within the window, or null if no match.
    const delta = totp.validate({ token: cleaned, window: 1 });
    if (delta === null) return false;

    const currentStep = Math.floor(Date.now() / 1000 / this.periodSec) + delta;
    // Mark this step consumed for ~2 periods so the same code can't be replayed.
    const fresh = await this.store.markTotpStepConsumed(userId, currentStep, this.periodSec * 2);
    return fresh; // false => already used this step => reject replay
  }

  /**
   * Generate N recovery codes. Returns the PLAINTEXT codes to show the user
   * ONCE, plus their hashes to store. Codes are single-use: delete the hash on
   * successful use.
   */
  generateRecoveryCodes(pepper: Buffer, count = 10): { codes: string[]; hashes: string[] } {
    const codes: string[] = [];
    const hashes: string[] = [];
    for (let i = 0; i < count; i++) {
      // Human-friendly but high-entropy: 10 base32 chars ~= 50 bits.
      const code = crypto.randomBytes(7).toString('base64url').slice(0, 10).toUpperCase();
      codes.push(code);
      hashes.push(hashToken(code, pepper));
    }
    return { codes, hashes };
  }

  /** Verify a recovery code against stored hashes (constant-time). */
  verifyRecoveryCode(code: string, storedHashes: string[], pepper: Buffer): { ok: boolean; usedHash?: string } {
    const candidate = hashToken(code.trim().toUpperCase(), pepper);
    // Compare against every stored hash in constant time; do not early-return.
    let matchedHash: string | undefined;
    for (const h of storedHashes) {
      if (timingSafeEqualStr(candidate, h)) matchedHash = h;
    }
    return matchedHash ? { ok: true, usedHash: matchedHash } : { ok: false };
  }
}

/* =========================================================================
 * 3. Device / session management
 *
 * Sessions are opaque IDs (hashed before storage) bound to a device record.
 * Users can list active devices and revoke individually or globally. On
 * password reset / detected compromise the app calls `revokeAll`, which kills
 * every session server-side (the client cannot "keep" a session we deleted).
 * ===================================================================== */

export interface DeviceSession {
  sessionId: string; // opaque, returned to client in an HttpOnly cookie
  userId: string;
  deviceLabel: string; // e.g. "Chrome on macOS"
  ipPrefix: string; // truncated IP for display (no full PII in UI)
  createdAt: number;
  lastSeenAt: number;
}

export interface SessionStore {
  put(hashedId: string, data: Omit<DeviceSession, 'sessionId'>, ttlSec: number): Promise<void>;
  get(hashedId: string): Promise<Omit<DeviceSession, 'sessionId'> | null>;
  listByUser(userId: string): Promise<Array<{ hashedId: string; data: Omit<DeviceSession, 'sessionId'> }>>;
  delete(hashedId: string): Promise<void>;
  deleteAllForUser(userId: string, exceptHashedId?: string): Promise<number>;
}

export class SessionManager {
  constructor(
    private readonly store: SessionStore,
    private readonly pepper: Buffer,
    private readonly ttlSec = 8 * 60 * 60, // absolute cap
  ) {}

  /** Create a new device-bound session. Returns the opaque ID for the cookie. */
  async create(userId: string, deviceLabel: string, ip: string): Promise<string> {
    const sessionId = generateToken(32);
    const hashedId = hashToken(sessionId, this.pepper);
    const now = Date.now();
    await this.store.put(
      hashedId,
      {
        userId,
        deviceLabel: deviceLabel.slice(0, 120),
        ipPrefix: truncateIp(ip),
        createdAt: now,
        lastSeenAt: now,
      },
      this.ttlSec,
    );
    return sessionId; // store only the hash; the raw ID lives only in the cookie
  }

  /** Resolve a session cookie to its record, or null. Deny-by-default on miss. */
  async resolve(sessionId: string): Promise<Omit<DeviceSession, 'sessionId'> | null> {
    if (!sessionId) return null;
    try {
      return await this.store.get(hashToken(sessionId, this.pepper));
    } catch {
      return null; // fail closed
    }
  }

  /** List a user's active sessions for the "your devices" screen. */
  async list(userId: string): Promise<DeviceSession[]> {
    const rows = await this.store.listByUser(userId);
    return rows.map((r) => ({ sessionId: '••••', ...r.data })); // never expose stored hashes
  }

  /** Revoke a single session (the user clicked "sign out this device"). */
  async revoke(sessionId: string): Promise<void> {
    await this.store.delete(hashToken(sessionId, this.pepper));
  }

  /**
   * Global sign-out. Call on password reset, MFA change, or detected
   * compromise. Optionally keep the current session alive.
   */
  async revokeAll(userId: string, keepSessionId?: string): Promise<number> {
    const except = keepSessionId ? hashToken(keepSessionId, this.pepper) : undefined;
    return this.store.deleteAllForUser(userId, except);
  }
}

/** Truncate an IP for display: keep /24 (IPv4) or /48 (IPv6), drop the rest. */
function truncateIp(ip: string): string {
  if (ip.includes(':')) return ip.split(':').slice(0, 3).join(':') + '::';
  const parts = ip.split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.x` : 'unknown';
}

/* =========================================================================
 * 4. Suspicious-login detection (risk scoring -> allow / step-up / block)
 *
 * We score each login on independent signals. Signals are heuristics, not
 * proof, so the OUTPUT is a graded action: low risk = allow, medium = require
 * step-up MFA, high = block + notify the user out of band. This is risk-based
 * authentication (OWASP MFA Cheat Sheet: "adaptive / step-up").
 * ===================================================================== */

export interface LoginContext {
  userId: string;
  ip: string;
  deviceFingerprint: string; // a hash of stable client attributes (not PII)
  country?: string;
  asn?: string;
  isTorOrKnownBadIp?: boolean;
  /** Most recent prior successful login for impossible-travel checks. */
  lastLogin?: { country?: string; at: number; lat?: number; lon?: number };
  current?: { lat?: number; lon?: number };
  knownDeviceFingerprints: string[]; // fingerprints we've seen succeed before
}

export type RiskAction = 'allow' | 'step_up' | 'block';

export interface RiskResult {
  score: number; // 0..100
  action: RiskAction;
  signals: string[];
}

export function assessLoginRisk(ctx: LoginContext): RiskResult {
  let score = 0;
  const signals: string[] = [];

  if (ctx.isTorOrKnownBadIp) {
    score += 50;
    signals.push('tor_or_known_bad_ip');
  }
  if (!ctx.knownDeviceFingerprints.includes(ctx.deviceFingerprint)) {
    score += 30;
    signals.push('new_device');
  }
  if (ctx.lastLogin?.country && ctx.country && ctx.lastLogin.country !== ctx.country) {
    score += 20;
    signals.push('new_country');
  }
  // Impossible travel: distance/time implies an implausible velocity.
  if (
    ctx.lastLogin?.lat != null &&
    ctx.lastLogin?.lon != null &&
    ctx.current?.lat != null &&
    ctx.current?.lon != null
  ) {
    const km = haversineKm(ctx.lastLogin.lat, ctx.lastLogin.lon, ctx.current.lat, ctx.current.lon);
    const hours = Math.max((Date.now() - ctx.lastLogin.at) / 3_600_000, 1 / 60);
    const kmh = km / hours;
    if (kmh > 1000) {
      // faster than a commercial flight
      score += 40;
      signals.push('impossible_travel');
    }
  }

  score = Math.min(100, score);
  const action: RiskAction = score >= 70 ? 'block' : score >= 30 ? 'step_up' : 'allow';
  return { score, action, signals };
}

/** Great-circle distance in km (Haversine). */
function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

/* =========================================================================
 * 5. Secure password reset — NO user enumeration
 *
 * The #1 mistake here is leaking which emails have accounts. We defend by:
 *   - ALWAYS returning the same response + similar timing, account or not.
 *   - Issuing single-use, short-lived, HASHED tokens (only the hash is stored).
 *   - Revoking ALL sessions when the password actually changes.
 * (OWASP Forgot Password Cheat Sheet.)
 * ===================================================================== */

export interface ResetTokenStore {
  /** Store the token HASH with a per-user binding and short TTL. */
  put(hashedToken: string, userId: string, ttlSec: number): Promise<void>;
  /** Atomically fetch AND delete (single-use). Returns userId or null. */
  consume(hashedToken: string): Promise<string | null>;
}

export interface Mailer {
  send(to: string, subject: string, body: string): Promise<void>;
}

export interface AccountLookup {
  findByEmail(email: string): Promise<{ userId: string } | null>;
}

export class PasswordReset {
  constructor(
    private readonly store: ResetTokenStore,
    private readonly mailer: Mailer,
    private readonly accounts: AccountLookup,
    private readonly pepper: Buffer,
    private readonly ttlSec = 30 * 60,
  ) {}

  /**
   * Begin a reset. ALWAYS returns void with the same observable behavior whether
   * or not the account exists — the response and timing must not reveal it.
   * The email is only sent if the account exists.
   *
   * Timing-side-channel note: the dangerous enumeration leak is awaiting a
   * variable-latency mailer (a network call) ONLY in the account-exists branch,
   * which makes that branch observably slower. We defend two ways:
   *   1. The token write + email send are dispatched WITHOUT being awaited on the
   *      request path (fire-and-forget), so the existent branch does not block on
   *      mail/network latency.
   *   2. BOTH branches await the same fixed-cost busy-work, so the observable
   *      request time is dominated by a constant, not by which branch ran.
   * The caller MUST also return an identical body/status in both cases.
   */
  async request(email: string, resetUrlBase: string): Promise<void> {
    const normalized = normalizeEmail(email);
    const account = await this.accounts.findByEmail(normalized).catch(() => null);

    if (account) {
      const token = generateToken(32);
      // Persist the hash, then dispatch mail off the request path. Errors are
      // swallowed so they cannot change the enumeration (or error) profile.
      void this.store
        .put(hashToken(token, this.pepper), account.userId, this.ttlSec)
        .then(() => {
          const link = `${resetUrlBase}?token=${encodeURIComponent(token)}`;
          return this.mailer.send(
            normalized,
            'Reset your password',
            `Use this link within ${Math.round(this.ttlSec / 60)} minutes: ${link}\n` +
              `If you did not request this, you can ignore this email.`,
          );
        })
        .catch(() => {
          /* swallow: mail/store errors must not alter the enumeration profile */
        });
    }
    // Burn the SAME fixed-cost work in BOTH branches so the observable request
    // latency does not reveal whether the account exists.
    await constantTimeBusyWork();
    // Caller MUST respond identically in both branches, e.g.:
    //   "If an account exists for that address, we've sent reset instructions."
  }

  /**
   * Complete a reset. Consumes the token (single-use), updates the password via
   * the provided callback, and revokes all sessions. Returns success/failure
   * WITHOUT revealing token specifics.
   */
  async complete(
    rawToken: string,
    newPassword: string,
    setPassword: (userId: string, newPassword: string) => Promise<void>,
    onPasswordChanged: (userId: string) => Promise<void>,
  ): Promise<{ ok: boolean }> {
    if (!rawToken || newPassword.length < 12) return { ok: false }; // boundary check
    const userId = await this.store.consume(hashToken(rawToken, this.pepper)).catch(() => null);
    if (!userId) return { ok: false }; // unknown/expired/used => deny by default

    await setPassword(userId, newPassword);
    // Revoke every session: a reset implies possible compromise of the old one.
    await onPasswordChanged(userId);
    return { ok: true };
  }
}

/** A small, fixed-cost delay so non-existent-account paths match in timing. */
async function constantTimeBusyWork(): Promise<void> {
  // A real impl might run a dummy HMAC; here a short randomized jitter window
  // bounded so the two branches are statistically indistinguishable.
  await new Promise((r) => setTimeout(r, 25 + crypto.randomInt(0, 25)));
}

/* =========================================================================
 * 6. Email-change confirmation (double opt-in + undo window)
 *
 * Changing the login email is an account-takeover vector. We require:
 *   - Verification of the NEW address (so a typo/attacker address can't stick).
 *   - A notification to the OLD address with an "undo" link, so a hijacker who
 *     changes the email is caught and the legitimate owner can revert.
 *   - The change does NOT commit until the new address is verified.
 * ===================================================================== */

export interface EmailChangeStore {
  putPending(hashedToken: string, userId: string, newEmail: string, ttlSec: number): Promise<void>;
  consume(hashedToken: string): Promise<{ userId: string; newEmail: string } | null>;
  putUndo(hashedToken: string, userId: string, oldEmail: string, ttlSec: number): Promise<void>;
  consumeUndo(hashedToken: string): Promise<{ userId: string; oldEmail: string } | null>;
}

export class EmailChange {
  constructor(
    private readonly store: EmailChangeStore,
    private readonly mailer: Mailer,
    private readonly pepper: Buffer,
    private readonly confirmTtlSec = 60 * 60,
    private readonly undoTtlSec = 7 * 24 * 60 * 60,
  ) {}

  /**
   * Step 1: user requests a new email. Send a confirm link to the NEW address.
   *
   * `isEmailTaken` MUST return true if the address already belongs to ANOTHER
   * account. We refuse to even start the flow for a taken address — both to
   * prevent two accounts colliding on one login identity (an account-takeover
   * vector) and so we never mint a confirm token for an address we can't grant.
   * Pass a function that fails closed (treat lookup errors as "taken").
   */
  async request(
    userId: string,
    newEmailRaw: string,
    confirmUrlBase: string,
    isEmailTaken: (email: string, byUserId: string) => Promise<boolean>,
  ): Promise<{ ok: boolean }> {
    const newEmail = normalizeEmail(newEmailRaw);
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(newEmail)) {
      throw new Error('invalid email'); // validate at the boundary
    }
    // Fail closed: a lookup error counts as "taken", never as "free".
    const taken = await isEmailTaken(newEmail, userId).catch(() => true);
    if (taken) {
      // Do NOT reveal which address is taken to the requester beyond this generic
      // failure; the caller should surface a neutral "couldn't start the change".
      return { ok: false };
    }
    const token = generateToken(32);
    await this.store.putPending(hashToken(token, this.pepper), userId, newEmail, this.confirmTtlSec);
    const link = `${confirmUrlBase}?token=${encodeURIComponent(token)}`;
    await this.mailer.send(
      newEmail,
      'Confirm your new email address',
      `Confirm this address to finish the change: ${link}`,
    );
    return { ok: true };
  }

  /**
   * Step 2: the NEW address is confirmed. Commit the change, then notify the
   * OLD address with an undo link in case the request was malicious.
   */
  async confirm(
    rawToken: string,
    getOldEmail: (userId: string) => Promise<string>,
    /**
     * MUST commit the change atomically AND uniquely. Re-check uniqueness HERE
     * (a TOCTOU window exists between request and confirm — another account may
     * have claimed the address in between). Return false (or throw) on collision
     * or any failure; we treat that as a denied change and do NOT notify/undo.
     * The recommended implementation is a single DB statement with a UNIQUE
     * constraint on the (normalized) email so the database is the source of truth.
     */
    commitNewEmail: (userId: string, newEmail: string) => Promise<boolean>,
    undoUrlBase: string,
  ): Promise<{ ok: boolean }> {
    const pending = await this.store.consume(hashToken(rawToken, this.pepper)).catch(() => null);
    if (!pending) return { ok: false }; // deny by default

    const oldEmail = await getOldEmail(pending.userId);
    const committed = await commitNewEmail(pending.userId, pending.newEmail).catch(() => false);
    if (!committed) return { ok: false }; // collision / store error => fail closed, no undo issued

    // Issue an undo token bound to the OLD address; long-ish window.
    const undoToken = generateToken(32);
    await this.store.putUndo(hashToken(undoToken, this.pepper), pending.userId, oldEmail, this.undoTtlSec);
    const undoLink = `${undoUrlBase}?token=${encodeURIComponent(undoToken)}`;
    await this.mailer
      .send(
        oldEmail,
        'Your account email was changed',
        `Your account email was changed to ${maskEmail(pending.newEmail)}.\n` +
          `If this wasn't you, revert it here within 7 days: ${undoLink}`,
      )
      .catch(() => {
        /* notification failure must not roll back a confirmed change */
      });
    return { ok: true };
  }

  /** Step 3 (optional): the OLD owner clicks "undo" to revert the change. */
  async undo(
    rawToken: string,
    revertEmail: (userId: string, oldEmail: string) => Promise<void>,
    onReverted: (userId: string) => Promise<void>,
  ): Promise<{ ok: boolean }> {
    const undo = await this.store.consumeUndo(hashToken(rawToken, this.pepper)).catch(() => null);
    if (!undo) return { ok: false };
    await revertEmail(undo.userId, undo.oldEmail);
    // A malicious change implies compromise: kill sessions on revert too.
    await onReverted(undo.userId);
    return { ok: true };
  }
}

/** Mask an email for display in notifications: j***@example.com */
function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!domain) return '***';
  const head = local.slice(0, 1);
  return `${head}${'*'.repeat(Math.max(1, local.length - 1))}@${domain}`;
}

/* =========================================================================
 * 7. Trusted client-IP resolution — NEVER trust a raw forwarded header.
 *
 * Behind N trusted proxies, the real client IP is the (N+1)-th from the right
 * of X-Forwarded-For. Anything to the LEFT of that is attacker-controllable.
 * Configure `trustedProxyCount` to your actual infrastructure; default 0 means
 * "use the socket address" (no proxy).
 * ===================================================================== */

export function resolveClientIp(
  xForwardedFor: string | undefined,
  socketRemoteAddress: string | undefined,
  trustedProxyCount = 0,
): string {
  if (trustedProxyCount > 0 && xForwardedFor) {
    const chain = xForwardedFor.split(',').map((s) => s.trim()).filter(Boolean);
    const idx = chain.length - trustedProxyCount - 1;
    if (idx >= 0 && chain[idx]) return chain[idx];
  }
  return socketRemoteAddress ?? 'unknown';
}

/* =========================================================================
 * 8. Express glue (illustrative). The same core works in Fastify hooks and
 *    Next.js route handlers — just adapt how you read IP/cookies and respond.
 * ===================================================================== */

/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * Example Express login handler wiring throttle -> password -> risk -> MFA.
 * `deps` is your composition root; nothing is hardcoded here.
 */
export function makeLoginHandler(deps: {
  throttle: LoginThrottle;
  sessions: SessionManager;
  trustedProxyCount: number;
  verifyPassword: (email: string, password: string) => Promise<{ userId: string } | null>;
  buildRiskContext: (userId: string, ip: string, req: any) => Promise<LoginContext>;
  requireStepUp: (userId: string, req: any) => Promise<boolean>; // true if MFA satisfied
}) {
  return async function loginHandler(req: any, res: any): Promise<void> {
    const ip = resolveClientIp(
      req.headers?.['x-forwarded-for'],
      req.socket?.remoteAddress,
      deps.trustedProxyCount,
    );
    const email = normalizeEmail(String(req.body?.email ?? ''));
    const password = String(req.body?.password ?? '');

    // 1. Throttle (per-IP pre-check using email as the account key surrogate).
    const pre = await deps.throttle.check(email, ip);
    if (!pre.allowed) {
      res.setHeader('Retry-After', String(pre.retryAfterSec));
      // Generic message — do not reveal whether the account exists or is locked.
      res.status(429).json({ error: 'Too many attempts. Try again later.' });
      return;
    }

    // 2. Verify password (your store; parameterized queries / hashing elsewhere).
    const user = await deps.verifyPassword(email, password).catch(() => null);
    if (!user) {
      await deps.throttle.recordFailure(email, ip);
      // Identical generic error for "no such user" and "wrong password".
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    await deps.throttle.recordSuccess(email);

    // 3. Risk assessment -> step-up or block.
    const risk = assessLoginRisk(await deps.buildRiskContext(user.userId, ip, req));
    if (risk.action === 'block') {
      res.status(403).json({ error: 'Sign-in blocked. Check your email to verify it was you.' });
      return;
    }
    if (risk.action === 'step_up') {
      const satisfied = await deps.requireStepUp(user.userId, req);
      if (!satisfied) {
        res.status(401).json({ error: 'Additional verification required.', mfaRequired: true });
        return;
      }
    }

    // 4. Create a device-bound session; set it in an HttpOnly, Secure cookie.
    const deviceLabel = String(req.headers?.['user-agent'] ?? 'unknown').slice(0, 120);
    const sessionId = await deps.sessions.create(user.userId, deviceLabel, ip);
    res.setHeader(
      'Set-Cookie',
      `__Host-sid=${sessionId}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${8 * 60 * 60}`,
    );
    res.status(200).json({ ok: true });
  };
}
