/**
 * Authentication guards + cookie helpers (decorators on the app instance).
 *
 * Two auth schemes are supported, both fail-closed:
 *   1. JWT Bearer  (Authorization: Bearer <access token>)
 *   2. Session cookie (signed, httpOnly) -> looked up in the server-side store
 *
 * Guards never trust client-supplied identity beyond a verified token/session.
 * `requireRole` enforces least-privilege on top of authentication.
 *
 * OWASP A07:2021 Identification & Authentication Failures, A01 Broken Access
 * Control, Session Management Cheat Sheet (cookie flags below).
 */
import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
  preHandlerHookHandler,
} from 'fastify';
import fp from 'fastify-plugin';
import { env, IS_PRODUCTION } from '../config/env.js';
import { Errors } from '../lib/errors.js';
import { verifyAccessToken } from '../services/jwt.service.js';
import { resolveToken } from '../services/token.service.js';
import { query } from '../db/pool.js';
import type { AuthPrincipal } from '../types/fastify.js';

export const SESSION_COOKIE = 'sid';

/** Set the signed, httpOnly session cookie. */
export function setSessionCookie(
  reply: FastifyReply,
  rawSessionToken: string,
  maxAgeSeconds: number,
): void {
  void reply.setCookie(SESSION_COOKIE, rawSessionToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: IS_PRODUCTION,
    signed: true,
    path: '/',
    // Only emit a Domain attribute when explicitly configured. Omitting it
    // yields a host-only cookie -- not shared with any subdomain (safer).
    ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {}),
    maxAge: maxAgeSeconds,
  });
}

export function clearSessionCookie(reply: FastifyReply): void {
  void reply.clearCookie(SESSION_COOKIE, {
    path: '/',
    // Domain on clear must match the domain used to set it (or be omitted for
    // host-only cookies) for the browser to actually expire the cookie.
    ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {}),
  });
}

/** Resolve a role for a user id (kept tiny; cache in real apps). */
async function roleForUser(userId: string): Promise<'user' | 'admin' | null> {
  const rows = await query<{ role: 'user' | 'admin' }>(
    `SELECT role FROM users WHERE id = $1`,
    [userId],
  );
  return rows[0]?.role ?? null;
}

async function authPlugin(app: FastifyInstance): Promise<void> {
  /**
   * requireAuth: accept EITHER a valid Bearer access token OR a valid session
   * cookie. Attaches `req.principal` on success; otherwise throws 401.
   */
  const requireAuth: preHandlerHookHandler = async (
    req: FastifyRequest,
    _reply: FastifyReply,
  ): Promise<void> => {
    const authz = req.headers.authorization;

    // --- Path 1: JWT Bearer -------------------------------------------------
    if (authz?.startsWith('Bearer ')) {
      try {
        const claims = await verifyAccessToken(req);
        req.principal = {
          userId: claims.sub,
          role: claims.role,
          via: 'jwt',
        };
        return;
      } catch {
        // Fall through to generic 401 -- do not reveal why.
        throw Errors.unauthorized();
      }
    }

    // --- Path 2: session cookie --------------------------------------------
    const unsigned = req.unsignCookie(req.cookies[SESSION_COOKIE] ?? '');
    if (unsigned.valid && unsigned.value) {
      const session = await resolveToken(unsigned.value, 'session');
      if (session) {
        const role = await roleForUser(session.userId);
        if (role) {
          req.principal = { userId: session.userId, role, via: 'session' };
          return;
        }
      }
    }

    throw Errors.unauthorized();
  };

  /**
   * requireRole: must run AFTER requireAuth. Enforces least privilege.
   */
  const requireRole = (
    ...roles: ReadonlyArray<AuthPrincipal['role']>
  ): preHandlerHookHandler => {
    return async (req: FastifyRequest): Promise<void> => {
      const principal = req.principal;
      if (!principal) throw Errors.unauthorized();
      if (!roles.includes(principal.role)) throw Errors.forbidden();
    };
  };

  app.decorate('requireAuth', requireAuth);
  app.decorate('requireRole', requireRole);
}

declare module 'fastify' {
  interface FastifyInstance {
    requireAuth: preHandlerHookHandler;
    requireRole: (
      ...roles: ReadonlyArray<AuthPrincipal['role']>
    ) => preHandlerHookHandler;
  }
}

export default fp(authPlugin, { name: 'auth', dependencies: ['security'] });
