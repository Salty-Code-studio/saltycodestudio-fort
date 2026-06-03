/**
 * JWT auth flow: register, login, refresh (with rotation), logout.
 *
 * Tokens:
 *   - access  : short-lived JWT (Authorization: Bearer ...)
 *   - refresh : OPAQUE random token, server-stored as a hash, ROTATED on use
 *
 * Hardening:
 *   - Stricter rate limit on this whole route group (brute-force defense).
 *   - Generic failure messages (no user enumeration).
 *   - Refresh rotation: each refresh invalidates the previous refresh token.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { env } from '../config/env.js';
import { query } from '../db/pool.js';
import { Errors } from '../lib/errors.js';
import { signAccessToken } from '../services/jwt.service.js';
import {
  issueToken,
  revokeToken,
  rotateRefreshToken,
} from '../services/token.service.js';
import {
  createUser,
  emailExists,
  verifyCredentials,
} from '../services/user.service.js';
import { loginBody, refreshBody, registerBody } from './schemas.js';

export default async function jwtAuthRoutes(app: FastifyInstance): Promise<void> {
  // Auth responses carry tokens/credentials. Forbid any caching by browsers and
  // intermediary proxies so secrets never linger in a shared cache (CWE-525).
  app.addHook('onSend', async (_req, reply, payload) => {
    void reply.header('Cache-Control', 'no-store');
    void reply.header('Pragma', 'no-cache');
    return payload;
  });

  // Stricter, per-IP rate limit for credential endpoints (OWASP brute force).
  const authLimit = {
    rateLimit: {
      max: env.RATE_LIMIT_AUTH_MAX,
      timeWindow: env.RATE_LIMIT_AUTH_WINDOW,
    },
  } as const;

  // POST /auth/jwt/register
  app.post(
    '/register',
    { config: authLimit },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const { email, password } = registerBody.parse(req.body);

      // Pre-check is best-effort; the UNIQUE constraint is the real guard.
      if (await emailExists(email)) {
        // Generic conflict; do not confirm which field collided beyond email.
        throw Errors.conflict('Unable to register with the provided details');
      }

      const user = await createUser(email, password);
      const accessToken = signAccessToken(app, user.id, user.role);
      const refresh = await issueToken(user.id, 'refresh', env.JWT_REFRESH_TTL);

      req.log.info({ userId: user.id }, 'user registered');
      return reply.status(201).send({
        user,
        accessToken,
        refreshToken: refresh.token,
        tokenType: 'Bearer',
        expiresIn: env.JWT_ACCESS_TTL,
      });
    },
  );

  // POST /auth/jwt/login
  app.post(
    '/login',
    { config: authLimit },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const { email, password } = loginBody.parse(req.body);
      const user = await verifyCredentials(email, password);
      if (!user) {
        // Single generic message for all credential failures.
        throw Errors.unauthorized('Invalid email or password');
      }

      const accessToken = signAccessToken(app, user.id, user.role);
      const refresh = await issueToken(user.id, 'refresh', env.JWT_REFRESH_TTL);

      req.log.info({ userId: user.id, via: 'jwt' }, 'login success');
      return reply.send({
        user,
        accessToken,
        refreshToken: refresh.token,
        tokenType: 'Bearer',
        expiresIn: env.JWT_ACCESS_TTL,
      });
    },
  );

  // POST /auth/jwt/refresh  -- rotate the refresh token, issue a new access.
  app.post(
    '/refresh',
    { config: authLimit },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const { refreshToken } = refreshBody.parse(req.body);
      const rotated = await rotateRefreshToken(refreshToken, env.JWT_REFRESH_TTL);
      if (!rotated) {
        // Invalid/expired/revoked/replayed -> generic 401.
        throw Errors.unauthorized('Invalid refresh token');
      }

      // Re-issue an access token, resolving the user's current role.
      const accessToken = await issueAccessForUser(app, rotated.userId);
      return reply.send({
        accessToken,
        refreshToken: rotated.next.token,
        tokenType: 'Bearer',
        expiresIn: env.JWT_ACCESS_TTL,
      });
    },
  );

  // POST /auth/jwt/logout  -- revoke a presented refresh token.
  app.post(
    '/logout',
    { config: authLimit },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const { refreshToken } = refreshBody.parse(req.body);
      await revokeToken(refreshToken);
      // Always 204 regardless of whether the token existed (no oracle).
      return reply.status(204).send();
    },
  );
}

/** Issue an access token for a user id by resolving their current role. */
async function issueAccessForUser(
  app: FastifyInstance,
  userId: string,
): Promise<string> {
  const rows = await query<{ role: 'user' | 'admin' }>(
    `SELECT role FROM users WHERE id = $1`,
    [userId],
  );
  const role = rows[0]?.role ?? 'user';
  return signAccessToken(app, userId, role);
}
