import { SignJWT, jwtVerify, type JWTPayload } from "jose";
import { env } from "@/env";

/**
 * JWT access + refresh tokens using `jose` (HS256).
 *
 * Security choices:
 *   - SEPARATE secrets for access vs refresh tokens, so leaking one type can't
 *     mint the other.
 *   - `typ` claim distinguishes access vs refresh; verification REQUIRES the
 *     expected type (prevents using a refresh token as an access token).
 *   - `iss`/`aud` are pinned and REQUIRED on verify (token confusion defense).
 *   - Short-lived access tokens; longer refresh tokens with rotation expected at
 *     the /refresh endpoint.
 *   - `jwtVerify` enforces `exp`/`nbf`; we set a small clock tolerance.
 *
 * Production notes:
 *   - For multi-service setups consider RS256/EdDSA (asymmetric) so verifiers
 *     never hold the signing key. The interface here stays the same.
 *   - Implement refresh-token REVOCATION (store a jti allowlist/denylist) for
 *     true logout-everywhere. The starter rotates but does not persist a denylist.
 */

const accessKey = new TextEncoder().encode(env.JWT_ACCESS_SECRET);
const refreshKey = new TextEncoder().encode(env.JWT_REFRESH_SECRET);

type TokenType = "access" | "refresh";

export interface AccessClaims {
  sub: string; // user id
  email: string;
}

const CLOCK_TOLERANCE = "5s";

async function sign(
  type: TokenType,
  subject: string,
  ttlSeconds: number,
  extra: Record<string, unknown> = {},
): Promise<string> {
  const key = type === "access" ? accessKey : refreshKey;
  return new SignJWT({ typ: type, ...extra })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setSubject(subject)
    .setIssuer(env.JWT_ISSUER)
    .setAudience(env.JWT_AUDIENCE)
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .setExpirationTime(`${ttlSeconds}s`)
    .sign(key);
}

export function signAccessToken(claims: AccessClaims): Promise<string> {
  return sign("access", claims.sub, env.JWT_ACCESS_TTL_SECONDS, { email: claims.email });
}

export function signRefreshToken(userId: string): Promise<string> {
  return sign("refresh", userId, env.JWT_REFRESH_TTL_SECONDS);
}

async function verify(type: TokenType, token: string): Promise<JWTPayload> {
  const key = type === "access" ? accessKey : refreshKey;
  const { payload } = await jwtVerify(token, key, {
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE,
    algorithms: ["HS256"], // pin algorithm — reject `alg: none` & confusion attacks
    clockTolerance: CLOCK_TOLERANCE,
  });
  if (payload.typ !== type) {
    throw new Error(`Unexpected token type: wanted ${type}`);
  }
  return payload;
}

/** Returns claims if the access token is valid, else null (caller maps to 401). */
export async function verifyAccessToken(token: string): Promise<AccessClaims | null> {
  try {
    const p = await verify("access", token);
    if (typeof p.sub !== "string" || typeof p.email !== "string") return null;
    return { sub: p.sub, email: p.email };
  } catch {
    return null;
  }
}

/** Returns the subject (user id) if the refresh token is valid, else null. */
export async function verifyRefreshToken(token: string): Promise<string | null> {
  try {
    const p = await verify("refresh", token);
    return typeof p.sub === "string" ? p.sub : null;
  } catch {
    return null;
  }
}

export const TTL = {
  access: env.JWT_ACCESS_TTL_SECONDS,
  refresh: env.JWT_REFRESH_TTL_SECONDS,
};
