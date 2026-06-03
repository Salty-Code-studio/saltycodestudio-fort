/**
 * authn-jwt.ts — JWT authentication done right (TypeScript / node-ts)
 * =============================================================================
 * Framework-agnostic core, usable in Express, Fastify, or Next.js route
 * handlers. (Adapters at the bottom show how to wire each.)
 *
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * What this file implements:
 *   1. Short-lived ACCESS tokens (JWT, 5–15 min) — the per-request credential.
 *   2. Opaque, high-entropy, single-use, *rotating* REFRESH tokens — NOT JWTs,
 *      stored server-side as a HASH only, with family-based reuse detection
 *      (RFC 9700 §4.14). A replayed refresh token revokes the whole family.
 *   3. Algorithm PINNING — verification uses an explicit allowlist, so the
 *      attacker-controlled `alg` header is never honored. Kills `alg:none`
 *      (RFC 8725 §3.1) and RS256<->HS256 confusion.
 *   4. Audience + issuer + expiry validation on EVERY verify (RFC 7519 §4.1).
 *   5. Revocation: a per-user token-version claim (`tv`) + a short-TTL `jti`
 *      denylist, both checked fail-closed on every request.
 *
 * Dependency: `jose` (RFC-compliant, actively maintained).
 *   npm i jose
 *
 * NEVER claim this is "unhackable." It is hardened/best-practice and raises the
 * bar. Pair it with TLS, CSRF defense for cookie auth (see patterns/csrf-protection),
 * rate limiting on the refresh endpoint, monitoring, and the repo README program.
 *
 * Refs: OWASP A07:2021, OWASP Authentication / Session Management Cheat Sheets,
 *       RFC 7519 (JWT), RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP).
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  SignJWT,
  jwtVerify,
  importPKCS8,
  importSPKI,
  type JWTPayload,
  type JWTHeaderParameters,
} from 'jose';

// `jose` v5/v6 use the standard Web Crypto `CryptoKey` as the key type
// (the older `KeyLike` alias is deprecated). importPKCS8/importSPKI resolve to it.
type SigningKey = CryptoKey;

/* ===========================================================================
 * 1. CONFIGURATION — secure-by-default, secrets from the environment only.
 *    NEVER hardcode keys/secrets. (Repo code standard; OWASP Secrets Mgmt.)
 * ======================================================================== */

/**
 * We pin to a single asymmetric algorithm. ES256 (ECDSA P-256) is a strong,
 * compact default; RS256 and EdDSA are equally fine. Asymmetric signing means
 * verifiers hold only the PUBLIC key, so a compromised verifier cannot mint
 * tokens (least privilege). Use HS256 only inside one trust boundary.
 *
 * This constant is the ONLY algorithm any verify() call will accept. The
 * attacker-supplied `alg` header is therefore irrelevant — `none` and
 * algorithm-confusion attacks both fail closed here.
 */
const SIGNING_ALG = 'ES256' as const;

/** Short access-token lifetime keeps the blast radius of a leak minutes-long. */
const ACCESS_TTL_SECONDS = 10 * 60; // 10 minutes
/** Refresh family absolute lifetime — a session cannot outlive this. */
const REFRESH_ABSOLUTE_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
/** Idle window: a refresh token rotated-out longer ago than this is dead. */
const REFRESH_IDLE_TTL_SECONDS = 24 * 60 * 60; // 24 hours
/** Small leeway absorbs clock skew between issuer and verifier. Keep it tiny. */
const CLOCK_TOLERANCE_SECONDS = 30;

interface JwtConfig {
  issuer: string; // who mints tokens, e.g. "https://auth.example.com"
  audience: string; // THIS service, e.g. "api://example-service"
  keyId: string; // `kid` of the active signing key (key rotation)
  privateKey: SigningKey; // active signing key (issuer side only)
  /**
   * Verification keys keyed by `kid`. Holding multiple supports zero-downtime
   * key rotation. We ONLY ever resolve a key from this server-side allowlist,
   * never from a path/URL the token controls (prevents `kid` injection).
   */
  publicKeysByKid: Record<string, SigningKey>;
}

/**
 * Load config from the environment / a secrets manager. Keys are PEM strings.
 * Throws (fail-closed) if anything required is missing — we will not boot an
 * auth service with a half-configured signing setup.
 */
export async function loadJwtConfig(env: NodeJS.ProcessEnv = process.env): Promise<JwtConfig> {
  const issuer = required(env.JWT_ISSUER, 'JWT_ISSUER');
  const audience = required(env.JWT_AUDIENCE, 'JWT_AUDIENCE');
  const keyId = required(env.JWT_ACTIVE_KID, 'JWT_ACTIVE_KID');
  const privatePem = required(env.JWT_PRIVATE_KEY_PEM, 'JWT_PRIVATE_KEY_PEM');
  const publicPem = required(env.JWT_PUBLIC_KEY_PEM, 'JWT_PUBLIC_KEY_PEM');

  // Optional: a previous public key still being honored during rotation.
  const prevKid = env.JWT_PREVIOUS_KID;
  const prevPublicPem = env.JWT_PREVIOUS_PUBLIC_KEY_PEM;

  const privateKey = await importPKCS8(privatePem, SIGNING_ALG);
  const publicKeysByKid: Record<string, SigningKey> = {
    [keyId]: await importSPKI(publicPem, SIGNING_ALG),
  };
  if (prevKid && prevPublicPem) {
    publicKeysByKid[prevKid] = await importSPKI(prevPublicPem, SIGNING_ALG);
  }

  return { issuer, audience, keyId, privateKey, publicKeysByKid };
}

function required(value: string | undefined, name: string): string {
  if (!value || value.trim() === '') {
    throw new Error(`Missing required env var ${name} (refusing to start fail-closed)`);
  }
  return value;
}

/* ===========================================================================
 * 2. STORE INTERFACE — pluggable. Reference impl is in-memory FOR READABILITY.
 *    In production use Redis/Postgres. Every method must be atomic enough that
 *    rotate() cannot be raced into accepting a token twice (see note in impl).
 * ======================================================================== */

/** Persisted state for one refresh token within a session family. */
interface RefreshRecord {
  familyId: string; // session lineage; reuse detection works at this level
  userId: string;
  tokenHash: string; // SHA-256 of the opaque token — NEVER the plaintext
  used: boolean; // single-use: flipped true the moment it is rotated
  createdAt: number; // epoch seconds
  familyExpiresAt: number; // absolute family deadline
}

export interface TokenStore {
  /** Persist a freshly-issued refresh token (by hash). */
  saveRefresh(record: RefreshRecord): Promise<void>;
  /** Look up by token hash. Returns null if unknown. */
  findRefreshByHash(tokenHash: string): Promise<RefreshRecord | null>;
  /** Mark a single refresh token used (idempotent). */
  markRefreshUsed(tokenHash: string): Promise<void>;
  /** Revoke an ENTIRE family (logout, reuse detected, password change). */
  revokeFamily(familyId: string): Promise<void>;

  /** Per-user token version. Bumping it invalidates all outstanding access tokens. */
  getUserTokenVersion(userId: string): Promise<number>;
  bumpUserTokenVersion(userId: string): Promise<number>;

  /** Short-TTL access-token denylist by `jti`. ttlSeconds = remaining token life. */
  denyJti(jti: string, ttlSeconds: number): Promise<void>;
  isJtiDenied(jti: string): Promise<boolean>;
}

/* ===========================================================================
 * 3. ACCESS TOKENS — sign + verify with pinned alg and full claim checks.
 * ======================================================================== */

export interface AccessClaims {
  sub: string; // user id
  roles?: string[]; // keep payload MINIMAL — least privilege; no PII/secrets
  tv: number; // token version captured at issue time (revocation)
}

/** Mint a short-lived access JWT. `jti` enables single-token revocation. */
export async function issueAccessToken(
  cfg: JwtConfig,
  store: TokenStore,
  userId: string,
  roles: string[] = [],
): Promise<string> {
  const tv = await store.getUserTokenVersion(userId);
  const jti = randomBytes(16).toString('hex');

  return new SignJWT({ roles, tv } satisfies Omit<AccessClaims, 'sub'>)
    .setProtectedHeader({ alg: SIGNING_ALG, kid: cfg.keyId, typ: 'JWT' })
    .setSubject(userId)
    .setIssuer(cfg.issuer)
    .setAudience(cfg.audience)
    .setJti(jti)
    .setIssuedAt()
    .setNotBefore('0s')
    .setExpirationTime(`${ACCESS_TTL_SECONDS}s`)
    .sign(cfg.privateKey);
}

export interface VerifiedAccess {
  userId: string;
  roles: string[];
  jti: string;
  exp: number;
}

/**
 * Verify an access token. FAIL-CLOSED: any problem throws, so callers treat a
 * thrown error as "deny / 401". We:
 *   - pin `algorithms` to our one algorithm (blocks `none` + confusion),
 *   - require + check `iss` and `aud` (no cross-service/tenant replay),
 *   - resolve the verification key ONLY from our server-side `kid` allowlist,
 *   - check the per-user token version (revocation),
 *   - check the `jti` denylist (single-token logout).
 */
export async function verifyAccessToken(
  cfg: JwtConfig,
  store: TokenStore,
  token: string,
): Promise<VerifiedAccess> {
  // jose resolves the key from the token's `kid`, but only via OUR allowlist:
  // an unknown `kid` makes this throw -> deny. Never load keys by token path/URL.
  const { payload, protectedHeader } = await jwtVerify(
    token,
    // Key-resolver form of jwtVerify: jose calls this with the (parsed) protected
    // header so we can pick the right key by `kid` — but ONLY from our allowlist.
    async (header: JWTHeaderParameters): Promise<SigningKey> => {
      const kid = header.kid;
      if (!kid || !Object.prototype.hasOwnProperty.call(cfg.publicKeysByKid, kid)) {
        throw new Error('Unknown or missing key id (kid)');
      }
      return cfg.publicKeysByKid[kid];
    },
    {
      algorithms: [SIGNING_ALG], // <-- the load-bearing allowlist
      issuer: cfg.issuer,
      audience: cfg.audience,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      requiredClaims: ['sub', 'exp', 'jti', 'tv'],
    },
  );

  // Defense-in-depth: even though jose checked, re-assert the header alg.
  if (protectedHeader.alg !== SIGNING_ALG) {
    throw new Error('Unexpected token algorithm');
  }

  const claims = payload as JWTPayload & AccessClaims;
  const userId = claims.sub as string;
  const jti = claims.jti as string;

  // Revocation layer 1: token version. If the user's version moved past what
  // this token carries, it was issued before a logout-all / password change.
  const currentTv = await store.getUserTokenVersion(userId);
  if (typeof claims.tv !== 'number' || claims.tv !== currentTv) {
    throw new Error('Token version superseded (revoked)');
  }

  // Revocation layer 2: per-token denylist (single-session logout / kill switch).
  if (await store.isJtiDenied(jti)) {
    throw new Error('Token jti is denylisted (revoked)');
  }

  return {
    userId,
    roles: Array.isArray(claims.roles) ? claims.roles : [],
    jti,
    exp: claims.exp as number,
  };
}

/* ===========================================================================
 * 4. REFRESH TOKENS — opaque, high-entropy, single-use, rotating, hashed.
 * ======================================================================== */

/** A new refresh token = opaque secret returned to the client + its DB record. */
interface IssuedRefresh {
  /** The plaintext token — sent to the client ONCE, never stored server-side. */
  token: string;
  familyId: string;
}

function newOpaqueToken(): string {
  // 256 bits of CSPRNG entropy, URL-safe. This is the bearer secret.
  return randomBytes(32).toString('base64url');
}

/** SHA-256 is sufficient for a high-entropy random token (not a low-entropy password). */
function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/** Constant-time string compare to avoid timing oracles on the hash. */
function safeEqualHex(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/** Start a brand-new session family (called at login). */
export async function issueRefreshToken(store: TokenStore, userId: string): Promise<IssuedRefresh> {
  const familyId = randomBytes(16).toString('hex');
  return mintRefreshInFamily(store, userId, familyId);
}

/** Internal: create one refresh token inside an existing (or new) family. */
async function mintRefreshInFamily(
  store: TokenStore,
  userId: string,
  familyId: string,
): Promise<IssuedRefresh> {
  const token = newOpaqueToken();
  const now = nowSeconds();
  await store.saveRefresh({
    familyId,
    userId,
    tokenHash: hashToken(token),
    used: false,
    createdAt: now,
    familyExpiresAt: now + REFRESH_ABSOLUTE_TTL_SECONDS,
  });
  return { token, familyId };
}

export interface RotationResult {
  accessToken: string;
  refreshToken: string;
}

/**
 * Rotate a refresh token: validate it, single-use it, and return a NEW refresh
 * token + a fresh access token. Implements RFC 9700 reuse detection:
 *   - Unknown token            -> deny (fail-closed).
 *   - Already-used token       -> THEFT signal: revoke the whole family, deny.
 *   - Expired family/idle      -> deny.
 *
 * Concurrency note: in production, `findRefreshByHash` + `markRefreshUsed` must
 * be a single atomic compare-and-set (e.g. `UPDATE ... WHERE used=false`
 * RETURNING, or a Redis Lua script). Otherwise two parallel refreshes could
 * both pass the `used` check. The interface is shaped to make that swap easy.
 */
export async function rotateRefreshToken(
  cfg: JwtConfig,
  store: TokenStore,
  presentedToken: string,
): Promise<RotationResult> {
  const presentedHash = hashToken(presentedToken);
  const record = await store.findRefreshByHash(presentedHash);

  // Unknown token -> deny. (Don't reveal which part failed.)
  if (!record) {
    throw new Error('Invalid refresh token');
  }

  // Defense-in-depth constant-time re-check of the stored hash.
  if (!safeEqualHex(record.tokenHash, presentedHash)) {
    throw new Error('Invalid refresh token');
  }

  const now = nowSeconds();

  // REUSE DETECTION: a rotated-out (used) token came back -> assume theft.
  // Revoke the entire family so neither the attacker nor the victim can refresh;
  // the user must re-authenticate. This converts silent theft into a contained,
  // detectable event. (RFC 9700 §4.14.2)
  if (record.used) {
    await store.revokeFamily(record.familyId);
    throw new Error('Refresh token reuse detected — family revoked');
  }

  // Absolute family + idle expiry.
  if (now >= record.familyExpiresAt) {
    await store.revokeFamily(record.familyId);
    throw new Error('Refresh family expired');
  }
  if (now - record.createdAt >= REFRESH_IDLE_TTL_SECONDS) {
    await store.revokeFamily(record.familyId);
    throw new Error('Refresh token idle-expired');
  }

  // Single-use: burn the presented token BEFORE issuing replacements.
  await store.markRefreshUsed(presentedHash);

  // Mint the replacements within the same family lineage.
  const next = await mintRefreshInFamily(store, record.userId, record.familyId);
  const accessToken = await issueAccessToken(cfg, store, record.userId);

  return { accessToken, refreshToken: next.token };
}

/* ===========================================================================
 * 5. LOGOUT / REVOCATION — explicit, server-side, fail-closed.
 * ======================================================================== */

/** Log out ONE session: revoke its refresh family + denylist the access jti. */
export async function logout(
  store: TokenStore,
  refreshToken: string | undefined,
  access: VerifiedAccess | undefined,
): Promise<void> {
  if (refreshToken) {
    const record = await store.findRefreshByHash(hashToken(refreshToken));
    if (record) await store.revokeFamily(record.familyId);
  }
  if (access) {
    const remaining = Math.max(0, access.exp - nowSeconds());
    // Denylist auto-expires when the token would have anyway -> store stays small.
    await store.denyJti(access.jti, remaining + CLOCK_TOLERANCE_SECONDS);
  }
}

/**
 * Log out EVERYWHERE / invalidate all access tokens for a user at once
 * (use on password change, role change, suspected compromise). Bumping the
 * token version makes every outstanding access token fail the `tv` check.
 * Callers should also revoke the user's refresh families.
 */
export async function logoutEverywhere(store: TokenStore, userId: string): Promise<void> {
  await store.bumpUserTokenVersion(userId);
}

/* ===========================================================================
 * 6. SECURE COOKIE HELPERS — HttpOnly, Secure, SameSite; scoped refresh path.
 *    Cookie auth REQUIRES CSRF defense (see patterns/csrf-protection).
 * ======================================================================== */

export interface CookieAttrs {
  name: string;
  value: string;
  /** Serialized `Set-Cookie` header value. */
  header: string;
}

function serializeCookie(
  name: string,
  value: string,
  opts: { maxAge: number; path: string },
): string {
  // Secure-by-default attributes. SameSite=Strict for the refresh cookie since
  // it is only ever used by our own refresh endpoint.
  return [
    `${name}=${value}`,
    `Max-Age=${opts.maxAge}`,
    `Path=${opts.path}`,
    'HttpOnly', // not readable by JS -> XSS cannot exfiltrate it
    'Secure', // HTTPS only
    'SameSite=Strict', // mitigates CSRF; pair with a CSRF token regardless
  ].join('; ');
}

/** Refresh cookie scoped to ONLY the refresh endpoint (least privilege). */
export function refreshCookie(value: string, refreshPath = '/auth/refresh'): CookieAttrs {
  return {
    name: '__Host-refresh',
    value,
    header: serializeCookie('__Host-refresh', value, {
      maxAge: REFRESH_ABSOLUTE_TTL_SECONDS,
      // `__Host-` prefix REQUIRES Path=/ , so we scope by checking the path in
      // the handler instead; if you want Path scoping, drop the prefix and use
      // a plain name. The prefix guarantees Secure + Host-only, which we want.
      path: '/',
    }),
  };
}

/** Clears a cookie (logout). */
export function clearCookie(name: string, path = '/'): CookieAttrs {
  return {
    name,
    value: '',
    header: `${name}=; Max-Age=0; Path=${path}; HttpOnly; Secure; SameSite=Strict`,
  };
}

/* ===========================================================================
 * 7. HELPERS
 * ======================================================================== */

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * Extract a Bearer token from an Authorization header. Returns null (not throw)
 * so the caller decides the response; missing/!Bearer -> deny.
 */
export function bearerFromHeader(authorization: string | undefined | null): string | null {
  if (!authorization) return null;
  const [scheme, token] = authorization.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || !token) return null;
  return token.trim();
}

/* ===========================================================================
 * 8. REFERENCE IN-MEMORY STORE — FOR READABILITY/TESTS ONLY. NOT FOR PROD.
 *    Replace with Redis (denylist + atomic rotate via Lua) / Postgres.
 * ======================================================================== */

export class InMemoryTokenStore implements TokenStore {
  private refresh = new Map<string, RefreshRecord>(); // tokenHash -> record
  private tokenVersions = new Map<string, number>(); // userId -> version
  private deniedJti = new Map<string, number>(); // jti -> expiresAt(epoch s)

  async saveRefresh(record: RefreshRecord): Promise<void> {
    this.refresh.set(record.tokenHash, record);
  }

  async findRefreshByHash(tokenHash: string): Promise<RefreshRecord | null> {
    return this.refresh.get(tokenHash) ?? null;
  }

  async markRefreshUsed(tokenHash: string): Promise<void> {
    const r = this.refresh.get(tokenHash);
    if (r) r.used = true;
  }

  async revokeFamily(familyId: string): Promise<void> {
    for (const [hash, r] of this.refresh) {
      if (r.familyId === familyId) this.refresh.delete(hash);
    }
  }

  async getUserTokenVersion(userId: string): Promise<number> {
    return this.tokenVersions.get(userId) ?? 0;
  }

  async bumpUserTokenVersion(userId: string): Promise<number> {
    const next = (this.tokenVersions.get(userId) ?? 0) + 1;
    this.tokenVersions.set(userId, next);
    return next;
  }

  async denyJti(jti: string, ttlSeconds: number): Promise<void> {
    this.deniedJti.set(jti, nowSeconds() + ttlSeconds);
  }

  async isJtiDenied(jti: string): Promise<boolean> {
    const expiresAt = this.deniedJti.get(jti);
    if (expiresAt === undefined) return false;
    if (nowSeconds() >= expiresAt) {
      this.deniedJti.delete(jti); // lazy expiry; Redis does this for you via TTL
      return false;
    }
    return true;
  }
}

/* ===========================================================================
 * 9. FRAMEWORK ADAPTERS (illustrative)
 * ======================================================================== */

/**
 * --- Express middleware ---
 * Fails closed: anything unverifiable -> 401, never next() with a partial auth.
 *
 *   import type { Request, Response, NextFunction } from 'express';
 *
 *   export function requireAuth(cfg: JwtConfig, store: TokenStore) {
 *     return async (req: Request, res: Response, next: NextFunction) => {
 *       try {
 *         const token = bearerFromHeader(req.header('authorization'));
 *         if (!token) return res.status(401).json({ error: 'unauthenticated' });
 *         const auth = await verifyAccessToken(cfg, store, token);
 *         (req as any).auth = auth;     // attach verified identity
 *         next();
 *       } catch {
 *         // Do not leak which check failed.
 *         res.status(401).json({ error: 'unauthenticated' });
 *       }
 *     };
 *   }
 *
 *   // Refresh endpoint (reads HttpOnly cookie, rotates, sets new cookie):
 *   app.post('/auth/refresh', async (req, res) => {
 *     try {
 *       const presented = req.cookies['__Host-refresh'];
 *       if (!presented) return res.status(401).json({ error: 'unauthenticated' });
 *       const { accessToken, refreshToken } = await rotateRefreshToken(cfg, store, presented);
 *       res.setHeader('Set-Cookie', refreshCookie(refreshToken).header);
 *       res.json({ accessToken });      // access token to memory, not localStorage
 *     } catch {
 *       res.status(401).json({ error: 'unauthenticated' });
 *     }
 *   });
 *
 * --- Fastify ---
 *   fastify.addHook('preHandler', async (req, reply) => {
 *     try {
 *       const token = bearerFromHeader(req.headers.authorization);
 *       if (!token) return reply.code(401).send({ error: 'unauthenticated' });
 *       (req as any).auth = await verifyAccessToken(cfg, store, token);
 *     } catch {
 *       reply.code(401).send({ error: 'unauthenticated' });
 *     }
 *   });
 *
 * --- Next.js (App Router route handler / middleware) ---
 *   export async function GET(req: Request) {
 *     try {
 *       const token = bearerFromHeader(req.headers.get('authorization'));
 *       if (!token) return new Response('unauthenticated', { status: 401 });
 *       const auth = await verifyAccessToken(cfg, store, token);
 *       return Response.json({ userId: auth.userId });
 *     } catch {
 *       return new Response('unauthenticated', { status: 401 });
 *     }
 *   }
 */
