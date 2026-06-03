/**
 * JWT issuance & verification (access + refresh).
 *
 * Security decisions:
 *  - HS256 with distinct secrets per token type (key separation). Swap to RS256
 *    if you need asymmetric verification across services.
 *  - `aud`/`iss` claims are set and VERIFIED so a token minted for another
 *    purpose/audience cannot be replayed here.
 *  - Refresh tokens carry a random `jti` so they can be tracked/revoked. This
 *    starter validates structure; a production system should persist a
 *    server-side allowlist/denylist of `jti`s for true revocation.
 *  - Access tokens are short-lived (default 15m) to bound the blast radius of
 *    a leaked token.
 *
 * OWASP API2:2023 Broken Authentication.
 */
import jwt, { type SignOptions, type JwtPayload } from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { env } from '../config/env';

const ISSUER = 'fort-express-ts';
const AUD_ACCESS = 'fort:access';
const AUD_REFRESH = 'fort:refresh';

/**
 * Normalize a TTL string from env into a value `jsonwebtoken` accepts.
 * A bare numeric string ("3600") is treated as seconds; anything else is a
 * vercel/ms duration ("15m", "7d"). `@types/jsonwebtoken` types the string form
 * as a branded `ms` template literal, so a plain `string` needs a deliberate
 * cast — done here in one audited place rather than at every call site.
 */
function ttl(value: string): SignOptions['expiresIn'] {
  const asNumber = Number(value);
  if (Number.isFinite(asNumber) && value.trim() !== '') {
    return asNumber; // seconds
  }
  return value as unknown as SignOptions['expiresIn'];
}

export interface AccessClaims extends JwtPayload {
  sub: string; // user id
  type: 'access';
}

export interface RefreshClaims extends JwtPayload {
  sub: string; // user id
  type: 'refresh';
  jti: string; // unique token id (for revocation tracking)
}

export function signAccessToken(userId: string): string {
  const opts: SignOptions = {
    algorithm: 'HS256',
    expiresIn: ttl(env.ACCESS_TOKEN_TTL),
    issuer: ISSUER,
    audience: AUD_ACCESS,
    subject: userId,
  };
  return jwt.sign({ type: 'access' }, env.JWT_ACCESS_SECRET, opts);
}

export function signRefreshToken(userId: string): { token: string; jti: string } {
  const jti = randomUUID();
  const opts: SignOptions = {
    algorithm: 'HS256',
    expiresIn: ttl(env.REFRESH_TOKEN_TTL),
    issuer: ISSUER,
    audience: AUD_REFRESH,
    subject: userId,
    jwtid: jti,
  };
  return { token: jwt.sign({ type: 'refresh' }, env.JWT_REFRESH_SECRET, opts), jti };
}

export function verifyAccessToken(token: string): AccessClaims {
  const decoded = jwt.verify(token, env.JWT_ACCESS_SECRET, {
    algorithms: ['HS256'], // pin algorithm — never accept "none" or attacker-chosen alg
    issuer: ISSUER,
    audience: AUD_ACCESS,
  }) as AccessClaims;
  if (decoded.type !== 'access' || !decoded.sub) {
    throw new jwt.JsonWebTokenError('Invalid access token claims');
  }
  return decoded;
}

export function verifyRefreshToken(token: string): RefreshClaims {
  const decoded = jwt.verify(token, env.JWT_REFRESH_SECRET, {
    algorithms: ['HS256'],
    issuer: ISSUER,
    audience: AUD_REFRESH,
  }) as RefreshClaims;
  if (decoded.type !== 'refresh' || !decoded.sub || !decoded.jti) {
    throw new jwt.JsonWebTokenError('Invalid refresh token claims');
  }
  return decoded;
}
