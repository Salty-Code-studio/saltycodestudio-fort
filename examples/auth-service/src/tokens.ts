/**
 * tokens.ts — JWT access tokens + opaque single-use tokens
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * Two credential kinds, by design (patterns/authn-jwt):
 *   A. ACCESS TOKEN  — short-lived JWT, signed with a PINNED algorithm, with
 *      `iss`/`aud`/`exp`/`jti`/`tv` validated on every verify. Revocable via a
 *      per-user token version (`tv`) and a short-TTL `jti` denylist.
 *   B. OPAQUE TOKEN  — high-entropy random string (refresh / reset / magic-link
 *      / email-verify). NOT a JWT. Stored ONLY as an HMAC hash, single-use, time
 *      boxed, bound to one purpose. Refresh tokens add FAMILY reuse detection
 *      (RFC 9700 §4.14): a replayed refresh token revokes the whole lineage.
 *
 * Dependency: `jose`.  npm i jose
 * Refs: RFC 7519 (JWT), RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP),
 *       OWASP A07:2021, OWASP Authentication / Session Management Cheat Sheets.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { SignJWT, jwtVerify, type JWTHeaderParameters } from 'jose';
import { SIGNING_ALG, TTL, type AppConfig, type VerificationKey } from './config';
import type { AuthStore, OpaqueTokenRecord, TokenPurpose } from './store';

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/* ===========================================================================
 * A. ACCESS TOKENS (JWT)
 * ======================================================================== */

export interface AccessClaims {
  sub: string; // user id
  roles: string[]; // MINIMAL claims only — no PII/secrets (least privilege)
  tv: number; // token version captured at issue (revocation layer)
}

export interface VerifiedAccess {
  userId: string;
  roles: string[];
  jti: string;
  exp: number;
}

/** Mint a short-lived access JWT. `jti` enables single-token revocation. */
export async function issueAccessToken(
  cfg: AppConfig,
  user: { id: string; roles: string[]; tokenVersion: number },
): Promise<string> {
  return new SignJWT({ roles: user.roles, tv: user.tokenVersion })
    .setProtectedHeader({ alg: SIGNING_ALG, kid: cfg.activeKid, typ: 'JWT' })
    .setSubject(user.id)
    .setIssuer(cfg.issuer)
    .setAudience(cfg.audience)
    .setJti(randomBytes(16).toString('hex'))
    .setIssuedAt()
    .setNotBefore('0s')
    .setExpirationTime(`${TTL.accessSeconds}s`)
    .sign(cfg.privateKey);
}

/**
 * Verify an access token. FAIL-CLOSED: any problem throws => caller returns 401.
 *   - `algorithms` pinned to our one algorithm (kills `alg:none` + confusion),
 *   - `iss`/`aud`/`exp`/`nbf` validated (no cross-service/tenant replay),
 *   - verification key resolved ONLY from our server-side `kid` allowlist
 *     (never a token-controlled path/URL — kills `kid` injection),
 *   - `tv` checked against the live user value (revocation),
 *   - `jti` checked against the denylist (single-token logout).
 */
export async function verifyAccessToken(
  cfg: AppConfig,
  store: AuthStore,
  token: string,
): Promise<VerifiedAccess> {
  const { payload, protectedHeader } = await jwtVerify(
    token,
    async (header: JWTHeaderParameters): Promise<VerificationKey> => {
      const kid = header.kid;
      if (!kid || !Object.prototype.hasOwnProperty.call(cfg.publicKeysByKid, kid)) {
        throw new Error('Unknown or missing kid');
      }
      // Non-null: presence was just asserted via the allowlist check above.
      return cfg.publicKeysByKid[kid] as VerificationKey;
    },
    {
      algorithms: [SIGNING_ALG], // <-- the load-bearing allowlist
      issuer: cfg.issuer,
      audience: cfg.audience,
      clockTolerance: TTL.clockToleranceSeconds,
      requiredClaims: ['sub', 'exp', 'jti', 'tv'],
    },
  );

  // Defense-in-depth: re-assert the header alg even though jose pinned it.
  if (protectedHeader.alg !== SIGNING_ALG) throw new Error('Unexpected alg');

  // jose has already verified signature + iss/aud/exp/required-claims; we narrow
  // through `unknown` because the runtime shape is broader than our claim type.
  const claims = payload as unknown as AccessClaims & { jti: string; exp: number };
  const user = await store.findUserById(claims.sub);
  if (!user) throw new Error('Unknown subject'); // fail-closed

  // Revocation layer 1: token version superseded (logout-all / pw change).
  if (typeof claims.tv !== 'number' || claims.tv !== user.tokenVersion) {
    throw new Error('Token version superseded');
  }
  // Revocation layer 2: explicit jti denylist (single-session logout).
  if (await store.isJtiDenied(claims.jti)) throw new Error('Token denylisted');

  return {
    userId: claims.sub,
    roles: Array.isArray(claims.roles) ? claims.roles : [],
    jti: claims.jti,
    exp: claims.exp,
  };
}

/** Extract a Bearer token; returns null (caller decides response) — deny on miss. */
export function bearerFromHeader(authorization: string | undefined | null): string | null {
  if (!authorization) return null;
  const [scheme, token] = authorization.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || !token) return null;
  return token.trim();
}

/* ===========================================================================
 * B. OPAQUE SINGLE-USE TOKENS (refresh / reset / magic-link / email-verify)
 * ======================================================================== */

/** 256 bits of CSPRNG entropy, URL-safe. This IS the bearer secret. */
function newOpaqueToken(): string {
  return randomBytes(32).toString('base64url');
}

/** HMAC the opaque token with a server-held pepper before storage. Even a full
 *  DB read does not yield usable tokens without the pepper. Compare via the DB
 *  lookup key (the hash itself), which is constant-time at the index level; we
 *  also do an explicit constant-time recheck below. */
function hashOpaque(token: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(token, 'utf8').digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

interface IssuedOpaque {
  token: string; // plaintext — returned to client ONCE, never stored
  familyId: string | null;
}

/** Time-box per purpose, secure-by-default. */
function ttlForPurpose(purpose: TokenPurpose): number {
  switch (purpose) {
    case 'refresh':
      return TTL.refreshAbsoluteSeconds;
    case 'reset':
      return TTL.passwordResetSeconds;
    case 'magic_link':
      return TTL.magicLinkSeconds;
    case 'email_verify':
      return TTL.emailVerifySeconds;
    default: {
      // Exhaustiveness guard: a new purpose without a TTL fails closed at compile
      // time (never silently issues a token with an undefined lifetime).
      const _exhaustive: never = purpose;
      throw new Error(`Unhandled token purpose: ${String(_exhaustive)}`);
    }
  }
}

/**
 * Issue an opaque single-use token of a given purpose. For `refresh`, pass an
 * existing `familyId` to continue a lineage (rotation), or omit to start a new
 * family (login).
 */
export async function issueOpaqueToken(
  cfg: AppConfig,
  store: AuthStore,
  userId: string,
  purpose: TokenPurpose,
  familyId?: string,
): Promise<IssuedOpaque> {
  const token = newOpaqueToken();
  const now = nowSeconds();
  const family = purpose === 'refresh' ? (familyId ?? randomBytes(16).toString('hex')) : null;
  const rec: OpaqueTokenRecord = {
    tokenHash: hashOpaque(token, cfg.tokenHashPepper),
    purpose,
    userId,
    familyId: family,
    consumedAt: null,
    createdAt: now,
    expiresAt: now + ttlForPurpose(purpose),
  };
  await store.saveToken(rec);
  return { token, familyId: family };
}

/**
 * Consume a single-use, NON-refresh opaque token (reset / magic-link / verify).
 * Atomic single-use via the store; returns the record only if THIS call won the
 * race and the purpose matches. FAIL-CLOSED: any mismatch => null (deny).
 */
export async function consumePurposeToken(
  cfg: AppConfig,
  store: AuthStore,
  presented: string,
  expectedPurpose: Exclude<TokenPurpose, 'refresh'>,
): Promise<OpaqueTokenRecord | null> {
  const hash = hashOpaque(presented, cfg.tokenHashPepper);
  // Peek first to constant-time recheck the hash, then atomically consume.
  const peek = await store.findTokenByHash(hash);
  if (!peek || peek.purpose !== expectedPurpose) return null; // deny, no leak
  if (!constantTimeHexEqual(peek.tokenHash, hash)) return null;
  const consumed = await store.consumeSingleUseToken(hash, nowSeconds());
  if (!consumed || consumed.purpose !== expectedPurpose) return null;
  return consumed;
}

export interface RotationResult {
  accessToken: string;
  refreshToken: string;
}

/**
 * Rotate a refresh token (RFC 9700 reuse detection). The single-use consume is
 * ATOMIC in the store layer, so a replay loses the race and returns null. We
 * then check: was that null because the token was already CONSUMED (i.e. a
 * replay of a rotated-out token == theft signal)? If so, REVOKE THE FAMILY.
 *
 *   - Unknown token              -> deny.
 *   - Lost the consume race AND the record exists+consumed -> THEFT: revoke
 *     family, deny. (A rotated-out refresh token came back.)
 *   - Won the consume race       -> mint a NEW refresh in the same family + a
 *     fresh access token.
 */
export async function rotateRefreshToken(
  cfg: AppConfig,
  store: AuthStore,
  presented: string,
): Promise<RotationResult> {
  const hash = hashOpaque(presented, cfg.tokenHashPepper);
  const peek = await store.findTokenByHash(hash);

  if (!peek || peek.purpose !== 'refresh') {
    throw new Error('Invalid refresh token'); // unknown -> deny
  }
  if (!constantTimeHexEqual(peek.tokenHash, hash)) {
    throw new Error('Invalid refresh token');
  }

  // REUSE DETECTION: a token that was already consumed (rotated out) is being
  // replayed -> assume theft, revoke the entire family lineage.
  if (peek.consumedAt !== null) {
    if (peek.familyId) await store.revokeRefreshFamily(peek.familyId);
    throw new Error('Refresh token reuse detected — family revoked');
  }

  // Atomic single-use consume. If we lose the race, treat as reuse (fail-closed).
  const consumed = await store.consumeSingleUseToken(hash, nowSeconds());
  if (!consumed) {
    if (peek.familyId) await store.revokeRefreshFamily(peek.familyId);
    throw new Error('Refresh token reuse or expiry — family revoked');
  }

  const user = await store.findUserById(consumed.userId);
  if (!user) throw new Error('Unknown user'); // fail-closed

  const next = await issueOpaqueToken(cfg, store, user.id, 'refresh', consumed.familyId ?? undefined);
  const accessToken = await issueAccessToken(cfg, user);
  return { accessToken, refreshToken: next.token };
}

/** Revoke a refresh family by presenting any token in it (logout). */
export async function revokeRefreshByToken(
  cfg: AppConfig,
  store: AuthStore,
  presented: string,
): Promise<void> {
  const rec = await store.findTokenByHash(hashOpaque(presented, cfg.tokenHashPepper));
  if (rec?.familyId) await store.revokeRefreshFamily(rec.familyId);
}
