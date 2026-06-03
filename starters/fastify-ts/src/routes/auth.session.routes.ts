/**
 * Session-cookie auth flow (the alternative to JWT Bearer).
 *
 * Cookie hardening (OWASP Session Management Cheat Sheet):
 *   - httpOnly  : JS cannot read the session cookie (mitigates XSS theft)
 *   - signed    : tamper-evident (HMAC via COOKIE_SECRET)
 *   - sameSite=strict + CSRF token : layered CSRF defense (A01)
 *   - secure    : true in production (HTTPS only)
 * The session value is an OPAQUE token; only its hash is stored server-side,
 * so sessions are revocable (logout / log-out-everywhere).
 *
 * CSRF: state-changing cookie routes require a matching X-CSRF-Token header,
 * obtained from GET /auth/session/csrf. JWT Bearer routes do NOT use cookies
 * and are therefore not CSRF-applicable.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { env } from '../config/env.js';
import { Errors } from '../lib/errors.js';
import {
  clearSessionCookie,
  SESSION_COOKIE,
  setSessionCookie,
} from '../plugins/auth.js';
import { issueToken, revokeToken } from '../services/token.service.js';
import { verifyCredentials } from '../services/user.service.js';
import { loginBody } from './schemas.js';

export default async function sessionAuthRoutes(
  app: FastifyInstance,
): Promise<void> {
  // Session/CSRF responses carry credentials. Forbid caching everywhere so the
  // Set-Cookie / CSRF token never lands in a shared or browser cache (CWE-525).
  app.addHook('onSend', async (_req, reply, payload) => {
    void reply.header('Cache-Control', 'no-store');
    void reply.header('Pragma', 'no-cache');
    return payload;
  });

  const authLimit = {
    rateLimit: {
      max: env.RATE_LIMIT_AUTH_MAX,
      timeWindow: env.RATE_LIMIT_AUTH_WINDOW,
    },
  } as const;

  // GET /auth/session/csrf -- issue a CSRF token (also sets the CSRF cookie).
  // Clients call this before any mutating cookie-authenticated request and
  // echo the returned token in the X-CSRF-Token header.
  app.get('/csrf', async (_req: FastifyRequest, reply: FastifyReply) => {
    const token = await reply.generateCsrf();
    return reply.send({ csrfToken: token });
  });

  // POST /auth/session/login -- establish a session cookie.
  app.post(
    '/login',
    { config: authLimit },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const { email, password } = loginBody.parse(req.body);
      const user = await verifyCredentials(email, password);
      if (!user) throw Errors.unauthorized('Invalid email or password');

      const session = await issueToken(user.id, 'session', env.SESSION_TTL);
      setSessionCookie(reply, session.token, env.SESSION_TTL);

      req.log.info({ userId: user.id, via: 'session' }, 'login success');
      return reply.send({ user });
    },
  );

  // POST /auth/session/logout -- revoke session + clear cookie.
  // CSRF-protected (mutating, cookie-authenticated).
  app.post(
    '/logout',
    { preHandler: app.csrfProtection },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const unsigned = req.unsignCookie(req.cookies[SESSION_COOKIE] ?? '');
      if (unsigned.valid && unsigned.value) {
        await revokeToken(unsigned.value);
      }
      clearSessionCookie(reply);
      return reply.status(204).send();
    },
  );
}
