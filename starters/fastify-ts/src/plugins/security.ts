/**
 * Security middleware bundle (defense-in-depth, secure-by-default).
 *
 * Registers, in order:
 *  - @fastify/sensible    : httpErrors helpers
 *  - @fastify/helmet      : secure headers + strict CSP  (OWASP A05, headers)
 *  - @fastify/cors        : strict origin allowlist        (deny by default)
 *  - @fastify/cookie      : signed cookies
 *  - @fastify/csrf-protection : double-submit CSRF for the cookie path (A01)
 *  - @fastify/jwt         : access/refresh token verification
 *  - @fastify/rate-limit  : global limiter (auth routes add a stricter one)
 *
 * This plugin is NOT wrapped with fastify-plugin on purpose for some pieces;
 * we use fp so decorators/hooks apply app-wide.
 */
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import csrf from '@fastify/csrf-protection';
import helmet from '@fastify/helmet';
import jwt from '@fastify/jwt';
import rateLimit from '@fastify/rate-limit';
import sensible from '@fastify/sensible';
import type { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import { env, IS_PRODUCTION } from '../config/env.js';

async function securityPlugin(app: FastifyInstance): Promise<void> {
  await app.register(sensible);

  // --- Secure headers + Content-Security-Policy ---------------------------
  // This is an API; we lock the CSP down hard (no inline, deny everything not
  // needed). Adjust only if you serve HTML/assets from this origin.
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'none'"],
        'frame-ancestors': ["'none'"],
        'base-uri': ["'none'"],
        'form-action': ["'none'"],
        'connect-src': ["'self'"],
        'img-src': ["'none'"],
        'script-src': ["'none'"],
        'style-src': ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: true,
    crossOriginOpenerPolicy: { policy: 'same-origin' },
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
    // HSTS only meaningful over HTTPS; safe to send, browsers ignore on http.
    hsts: IS_PRODUCTION
      ? { maxAge: 15_552_000, includeSubDomains: true, preload: false }
      : false,
    // X-Frame-Options/X-Content-Type-Options/etc. are on by helmet defaults.
  });

  // --- CORS: strict allowlist, deny by default ----------------------------
  await app.register(cors, {
    // Reflect ONLY explicitly allowlisted origins. No origin (same-origin /
    // server-to-server / curl) is allowed through; "*" is never emitted.
    origin: (origin, cb) => {
      if (!origin) return cb(null, true); // non-browser callers
      const allowed = env.CORS_ALLOWED_ORIGINS.includes(origin);
      // Do NOT throw -- that surfaces as a 500. Just don't set the CORS header.
      cb(null, allowed);
    },
    credentials: true, // required for the cookie/session path
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    maxAge: 600,
  });

  // --- Signed cookies ------------------------------------------------------
  await app.register(cookie, {
    secret: env.COOKIE_SECRET,
    parseOptions: {
      httpOnly: true,
      sameSite: 'strict',
      secure: IS_PRODUCTION,
      path: '/',
    },
  });

  // --- CSRF (double-submit token) for the cookie/session path -------------
  // Mutating cookie-authenticated requests must present a matching X-CSRF-Token
  // (issued by GET /auth/session/csrf). JWT-Bearer routes are not cookie-based
  // and are not subject to CSRF.
  await app.register(csrf, {
    cookieOpts: {
      httpOnly: false, // the CSRF cookie is read by JS to echo into the header
      sameSite: 'strict',
      secure: IS_PRODUCTION,
      path: '/',
      signed: true,
    },
    getToken: (req) => {
      const header = req.headers['x-csrf-token'];
      return Array.isArray(header) ? header[0] : header;
    },
  });

  // --- JWT (access + refresh share the plugin; we sign per-secret manually
  //     via namespaces). Here we configure the ACCESS verifier as default. ---
  await app.register(jwt, {
    secret: env.JWT_ACCESS_SECRET,
    sign: {
      algorithm: 'HS256',
      expiresIn: env.JWT_ACCESS_TTL,
      iss: env.JWT_ISSUER,
      aud: env.JWT_AUDIENCE,
    },
    verify: {
      algorithms: ['HS256'], // pin algorithm; reject "alg":"none" / confusion
      allowedIss: env.JWT_ISSUER,
      allowedAud: env.JWT_AUDIENCE,
    },
  });

  // --- Global rate limit ---------------------------------------------------
  // Per-IP token bucket. Auth routes register their own STRICTER limiter.
  // For multi-instance deploys, back this with a shared Redis store.
  await app.register(rateLimit, {
    global: true,
    max: env.RATE_LIMIT_GLOBAL_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW,
    allowList: [], // do not exempt anyone by default
    hook: 'onRequest',
  });
}

export default fp(securityPlugin, { name: 'security' });
