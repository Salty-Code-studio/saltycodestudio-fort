/**
 * Access-token helpers built on the @fastify/jwt instance (configured in
 * plugins/security.ts). We do NOT import a JWT library directly here so the
 * dependency tree stays honest -- @fastify/jwt owns signing/verification.
 *
 * Design choices (OWASP JWT best practice):
 *  - Algorithm pinned to HS256 in the plugin verify options; "alg":"none" and
 *    algorithm-confusion are rejected.
 *  - A `type: 'access'` claim is asserted so a refresh artifact can never be
 *    replayed on access-protected routes.
 *  - Refresh tokens are intentionally OPAQUE + server-stored (token.service),
 *    NOT JWTs, because stateless JWTs cannot be revoked before expiry. This
 *    enables rotation + "log out everywhere".
 */
import type { FastifyInstance, FastifyRequest } from 'fastify';

export interface AccessPayload {
  sub: string;
  role: 'user' | 'admin';
  type: 'access';
}

/** Sign a short-lived access token for a user. */
export function signAccessToken(
  app: FastifyInstance,
  userId: string,
  role: 'user' | 'admin',
): string {
  return app.jwt.sign({ sub: userId, role, type: 'access' });
}

/**
 * Verify the Bearer access token on a request. Throws on any failure
 * (expired, bad signature, wrong iss/aud, wrong type). Callers should let the
 * auth guard translate the throw into a generic 401.
 */
export async function verifyAccessToken(
  req: FastifyRequest,
): Promise<AccessPayload> {
  // jwtVerify reads the Authorization: Bearer header and applies the verify
  // options (algorithms/iss/aud) configured on the plugin.
  const claims = await req.jwtVerify<AccessPayload>();
  if (claims.type !== 'access' || typeof claims.sub !== 'string') {
    throw new Error('invalid token type');
  }
  return claims;
}
