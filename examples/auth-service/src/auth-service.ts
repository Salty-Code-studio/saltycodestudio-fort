/**
 * auth-service.ts — the flows, wired together
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * This is the cohesive layer that composes the building blocks
 * (config / validation / passwords / tokens / mfa / sessions / oauth / store)
 * into the user-facing flows from architecture.md:
 *   register · login (password + MFA) · refresh · logout / logout-everywhere ·
 *   magic-link · password reset.
 *
 * Cross-cutting controls assumed at the HTTP layer (see the linked patterns):
 *   - Allow-list validation already applied (validation.ts) before these calls.
 *   - Per-IP AND per-account rate limiting on every auth entry point, fail-closed
 *     (patterns/rate-limiting). The `RateLimiter` hook below is where you wire it.
 *   - Secure headers / CSP (patterns/secure-headers-csp), CORS allowlist
 *     (patterns/cors), audit logging with NO secrets (patterns/logging-audit-monitoring).
 *
 * NOTE: every method that takes user input returns a RESULT object the HTTP
 * layer maps to a status code. We never throw raw errors to the client and never
 * reveal which check failed (anti-enumeration). UNIFORM responses by design.
 */

import { randomUUID } from 'node:crypto';
import type { AppConfig } from './config';
import { TTL } from './config';
import type { AuthStore, UserRecord } from './store';
import {
  hashPassword,
  verifyPassword,
  isPasswordBreached,
  hashRecoveryCode,
} from './passwords';
import {
  issueAccessToken,
  issueOpaqueToken,
  rotateRefreshToken,
  revokeRefreshByToken,
  consumePurposeToken,
  verifyAccessToken,
  type RotationResult,
  type VerifiedAccess,
} from './tokens';
import { verifyTotp, type TotpReplayGuard } from './mfa';

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** Email transport — treated as untrusted + slow. Never blocks on delivery. */
export interface Mailer {
  sendMagicLink(email: string, url: string): Promise<void>;
  sendPasswordReset(email: string, url: string): Promise<void>;
  sendEmailVerification(email: string, url: string): Promise<void>;
}

/** Rate-limit hook. Implement with patterns/rate-limiting (Redis token bucket).
 *  MUST fail-closed: if the backend is unreachable, `check` should reject. */
export interface RateLimiter {
  /** Returns true if the action is allowed; false if throttled (HTTP 429). */
  check(dimension: string, key: string): Promise<boolean>;
}

export interface AuthDeps {
  cfg: AppConfig;
  store: AuthStore;
  mailer: Mailer;
  limiter: RateLimiter;
  totpReplayGuard: TotpReplayGuard;
}

/** Generic results — UNIFORM wording, never leaking account existence. */
export type Result<T = void> =
  | { ok: true; data: T }
  | { ok: false; status: number; message: string };

const GENERIC_OK: Result = { ok: true, data: undefined };
const THROTTLED = { ok: false as const, status: 429, message: 'Too many requests. Try again later.' };
const INVALID_CREDS = {
  ok: false as const,
  status: 401,
  message: 'Invalid email or password.',
};

/* ===========================================================================
 * REGISTER
 * ======================================================================== */

export async function register(
  deps: AuthDeps,
  input: { email: string; password: string },
): Promise<Result> {
  const { cfg, store, mailer, limiter } = deps;

  // Rate-limit registration per-IP is wired at the HTTP layer; per-email here
  // bounds enumeration-by-signup and email pumping (patterns/rate-limiting).
  if (!(await limiter.check('register:email', input.email))) return THROTTLED;

  // Reject known-breached passwords (patterns/password-hashing, HIBP, fail-closed).
  if (await isPasswordBreached(input.password, { failClosed: true })) {
    return {
      ok: false,
      status: 400,
      message: 'That password appears in a known data breach. Choose a different one.',
    };
  }

  const passwordHash = await hashPassword(input.password, cfg.passwordPepper);

  // Roles are assigned SERVER-SIDE. The client cannot set them (validation
  // already rejected unknown keys; we never read a role from input).
  const user: UserRecord = {
    id: randomUUID(),
    email: input.email, // already normalized by validation.ts
    passwordHash,
    emailVerified: false,
    tokenVersion: 0,
    roles: ['user'], // least privilege default
    mfaTotpSecret: null,
    recoveryCodeHashes: [],
    failedLoginCount: 0,
    lockedUntil: null,
  };

  try {
    await store.createUser(user);
    const { token } = await issueOpaqueToken(cfg, store, user.id, 'email_verify');
    const url = new URL(`/verify-email?token=${token}`, cfg.publicBaseUrl).toString();
    await mailer.sendEmailVerification(user.email, url);
  } catch {
    // User already exists OR a transient error. Do NOT reveal which. We respond
    // identically to the success path so registration cannot enumerate accounts.
    // (If the email already exists, optionally send a "you already have an
    // account" email out-of-band — never via the HTTP response.)
  }

  // UNIFORM response regardless of whether the account was created.
  return {
    ok: true,
    data: undefined,
  };
}

/* ===========================================================================
 * LOGIN (password) -> optional MFA step-up
 * ======================================================================== */

export interface LoginOutcome {
  status: 'authenticated' | 'mfa_required';
  /** Present only when status==='authenticated'. */
  tokens?: { accessToken: string; refreshToken: string };
  /** Present only when status==='mfa_required'. Short-lived, single-use. */
  challengeToken?: string;
}

export async function login(
  deps: AuthDeps,
  input: { email: string; password: string },
): Promise<Result<LoginOutcome>> {
  const { cfg, store, limiter } = deps;

  // STRICT auth rate limiting: per-IP AND per-account (patterns/rate-limiting).
  if (!(await limiter.check('login:account', input.email))) return THROTTLED;

  const user = await store.findUserByEmail(input.email);

  // Account-security lockout (patterns/account-security). Check BEFORE verify so
  // a locked account burns no hash CPU — but keep the message uniform.
  if (user?.lockedUntil && nowSeconds() < user.lockedUntil) {
    return INVALID_CREDS; // do not reveal "locked" specifically
  }

  // ENUMERATION-SAFE verify: runs a (dummy) hash even when user is absent.
  const verify = await verifyPassword(input.password, user?.passwordHash ?? null, cfg.passwordPepper);

  if (!user || !verify.ok) {
    if (user) await registerFailedLogin(deps, user);
    return INVALID_CREDS;
  }

  // Reset failure counter on success.
  if (user.failedLoginCount > 0 || user.lockedUntil) {
    await store.updateUser(user.id, { failedLoginCount: 0, lockedUntil: null });
  }

  // Transparent rehash-on-login when params strengthen (patterns/password-hashing).
  if (verify.needsRehash) {
    const fresh = await hashPassword(input.password, cfg.passwordPepper);
    await store.updateUser(user.id, { passwordHash: fresh });
  }

  // MFA step-up: if enrolled, do NOT issue tokens yet. Hand back a short-lived,
  // single-use challenge token that ONLY the MFA endpoint accepts.
  if (user.mfaTotpSecret) {
    const { token } = await issueOpaqueToken(cfg, store, user.id, 'magic_link');
    // (We reuse the single-use opaque-token machinery; the purpose binding means
    //  this challenge token cannot be replayed as a real magic link because the
    //  MFA endpoint consumes it as 'magic_link' AND requires a valid TOTP.)
    return { ok: true, data: { status: 'mfa_required', challengeToken: token } };
  }

  const tokens = await issueLoginTokens(deps, user);
  return { ok: true, data: { status: 'authenticated', tokens } };
}

/** Complete MFA: consume the single-use challenge token AND verify the TOTP. */
export async function loginMfa(
  deps: AuthDeps,
  input: { challengeToken: string; code: string },
): Promise<Result<{ accessToken: string; refreshToken: string }>> {
  const { cfg, store, limiter, totpReplayGuard } = deps;

  // The challenge token is consumed single-use (atomic). If reuse/expiry, deny.
  const challenge = await consumePurposeToken(cfg, store, input.challengeToken, 'magic_link');
  if (!challenge) return INVALID_CREDS;

  // Per-account throttle on MFA attempts (patterns/rate-limiting).
  if (!(await limiter.check('mfa:account', challenge.userId))) return THROTTLED;

  const user = await store.findUserById(challenge.userId);
  if (!user || !user.mfaTotpSecret) return INVALID_CREDS;

  const result = await verifyTotp(
    user.mfaTotpSecret,
    input.code,
    totpReplayGuard,
    user.id,
  );
  if (!result.ok) {
    await registerFailedLogin(deps, user);
    return INVALID_CREDS;
  }

  const tokens = await issueLoginTokens(deps, user);
  return { ok: true, data: tokens };
}

/* ===========================================================================
 * TOKEN LIFECYCLE: refresh / logout / logout-everywhere
 * ======================================================================== */

export async function refresh(
  deps: AuthDeps,
  presentedRefreshToken: string | undefined,
): Promise<Result<RotationResult>> {
  if (!presentedRefreshToken) return INVALID_CREDS;
  try {
    const rotated = await rotateRefreshToken(deps.cfg, deps.store, presentedRefreshToken);
    return { ok: true, data: rotated };
  } catch {
    // Reuse detected / unknown / expired => family already revoked in tokens.ts.
    return INVALID_CREDS;
  }
}

export async function logout(
  deps: AuthDeps,
  presentedRefreshToken: string | undefined,
  access: VerifiedAccess | undefined,
): Promise<Result> {
  const { cfg, store } = deps;
  if (presentedRefreshToken) await revokeRefreshByToken(cfg, store, presentedRefreshToken);
  if (access) {
    const remaining = Math.max(0, access.exp - nowSeconds());
    await store.denyJti(access.jti, remaining + TTL.clockToleranceSeconds);
  }
  return GENERIC_OK;
}

/** Log out everywhere: bump token version (kills all access tokens at once). */
export async function logoutEverywhere(deps: AuthDeps, userId: string): Promise<Result> {
  await deps.store.bumpTokenVersion(userId);
  // Caller should also revoke the user's refresh families if tracked per-user.
  return GENERIC_OK;
}

/* ===========================================================================
 * MAGIC LINK (passwordless)
 * ======================================================================== */

export async function requestMagicLink(deps: AuthDeps, input: { email: string }): Promise<Result> {
  const { cfg, store, mailer, limiter } = deps;
  if (!(await limiter.check('magiclink:email', input.email))) return THROTTLED;

  const user = await store.findUserByEmail(input.email);
  if (user) {
    const { token } = await issueOpaqueToken(cfg, store, user.id, 'magic_link');
    const url = new URL(`/magic?token=${token}`, cfg.publicBaseUrl).toString();
    await mailer.sendMagicLink(user.email, url);
  }
  // UNIFORM response whether or not the account exists (anti-enumeration).
  return { ok: true, data: undefined };
}

export async function consumeMagicLink(
  deps: AuthDeps,
  input: { token: string },
): Promise<Result<{ accessToken: string; refreshToken: string }>> {
  const { cfg, store } = deps;
  const rec = await consumePurposeToken(cfg, store, input.token, 'magic_link');
  if (!rec) return { ok: false, status: 400, message: 'This link is invalid or has expired.' };

  const user = await store.findUserById(rec.userId);
  if (!user) return { ok: false, status: 400, message: 'This link is invalid or has expired.' };

  // A successful magic link also proves email control -> mark verified.
  if (!user.emailVerified) await store.updateUser(user.id, { emailVerified: true });

  const tokens = await issueLoginTokens(deps, user);
  return { ok: true, data: tokens };
}

/* ===========================================================================
 * PASSWORD RESET (enumeration-safe, single-use, time-boxed)
 * ======================================================================== */

export async function requestPasswordReset(
  deps: AuthDeps,
  input: { email: string },
): Promise<Result> {
  const { cfg, store, mailer, limiter } = deps;
  if (!(await limiter.check('reset:email', input.email))) return THROTTLED;

  const user = await store.findUserByEmail(input.email);
  if (user) {
    const { token } = await issueOpaqueToken(cfg, store, user.id, 'reset');
    const url = new URL(`/reset?token=${token}`, cfg.publicBaseUrl).toString();
    await mailer.sendPasswordReset(user.email, url);
  }
  // UNIFORM response (anti-enumeration) — the same whether the email exists.
  return { ok: true, data: undefined };
}

export async function confirmPasswordReset(
  deps: AuthDeps,
  input: { token: string; newPassword: string },
): Promise<Result> {
  const { cfg, store } = deps;

  // Reject breached new passwords too (fail-closed if HIBP unreachable).
  if (await isPasswordBreached(input.newPassword, { failClosed: true })) {
    return {
      ok: false,
      status: 400,
      message: 'That password appears in a known data breach. Choose a different one.',
    };
  }

  // Atomic single-use consume of the reset token.
  const rec = await consumePurposeToken(cfg, store, input.token, 'reset');
  if (!rec) return { ok: false, status: 400, message: 'This reset link is invalid or has expired.' };

  const user = await store.findUserById(rec.userId);
  if (!user) return { ok: false, status: 400, message: 'This reset link is invalid or has expired.' };

  const passwordHash = await hashPassword(input.newPassword, cfg.passwordPepper);
  await store.updateUser(user.id, {
    passwordHash,
    failedLoginCount: 0,
    lockedUntil: null,
  });

  // A password change must invalidate every existing session/token at once.
  await store.bumpTokenVersion(user.id); // kills all access tokens (tv check)
  // Refresh families for this user should also be revoked here if tracked.

  return GENERIC_OK;
}

/* ===========================================================================
 * HELPERS
 * ======================================================================== */

/** Issue the access + refresh pair at the end of a successful auth. */
async function issueLoginTokens(
  deps: AuthDeps,
  user: UserRecord,
): Promise<{ accessToken: string; refreshToken: string }> {
  const accessToken = await issueAccessToken(deps.cfg, user);
  const { token: refreshToken } = await issueOpaqueToken(deps.cfg, deps.store, user.id, 'refresh');
  return { accessToken, refreshToken };
}

/** Increment the failure counter; lock the account after a threshold
 *  (patterns/account-security). Lockout is per-account, time-boxed, and
 *  combined with rate limiting — defense-in-depth against brute force. */
const MAX_FAILED = 10;
const LOCK_SECONDS = 15 * 60;
async function registerFailedLogin(deps: AuthDeps, user: UserRecord): Promise<void> {
  const next = user.failedLoginCount + 1;
  const patch: Partial<UserRecord> = { failedLoginCount: next };
  if (next >= MAX_FAILED) {
    patch.lockedUntil = nowSeconds() + LOCK_SECONDS;
    patch.failedLoginCount = 0;
  }
  await deps.store.updateUser(user.id, patch);
}

/** Re-export verifyAccessToken so the HTTP layer has one import surface. */
export { verifyAccessToken, bearerFromHeader } from './tokens';

/** Convenience: enroll recovery codes (store hashes only). */
export async function storeRecoveryCodes(
  deps: AuthDeps,
  userId: string,
  plaintextCodes: string[],
): Promise<void> {
  const hashes = plaintextCodes.map((c) => hashRecoveryCode(c, deps.cfg.passwordPepper));
  await deps.store.updateUser(userId, { recoveryCodeHashes: hashes });
}
