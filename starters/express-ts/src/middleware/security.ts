/**
 * Secure HTTP headers + CORS + body limits.
 *
 * - helmet sets a hardened default header set (HSTS, X-Content-Type-Options,
 *   Referrer-Policy, etc.) and a strict Content-Security-Policy.
 * - CORS is an explicit allowlist (deny-by-default). No `*` with credentials.
 * - Body size limits cap a trivial DoS vector (OWASP API4:2023 Unrestricted
 *   Resource Consumption).
 *
 * OWASP A05:2021 Security Misconfiguration, A07 cross-origin concerns.
 */
import type { Express } from 'express';
import express from 'express';
import helmet from 'helmet';
import cors, { type CorsOptions } from 'cors';
import { env, isProd } from '../config/env';
import { forbidden } from '../utils/errors';

export function applySecurity(app: Express): void {
  // Trust only the number of proxy hops the operator declares. Default 0 means
  // we do NOT trust X-Forwarded-* (prevents IP/proto spoofing affecting rate
  // limiting and `secure` cookie detection).
  app.set('trust proxy', env.TRUST_PROXY_HOPS);

  // Remove the framework fingerprint.
  app.disable('x-powered-by');

  app.use(
    helmet({
      // Strict CSP. This is an API that returns JSON, so we lock everything to
      // 'self' and disable inline/eval entirely. Tighten/loosen per your needs
      // if you ever serve HTML. OWASP A03 (XSS) defense-in-depth.
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'none'"],
          frameAncestors: ["'none'"], // clickjacking protection
          connectSrc: ["'self'"],
          imgSrc: ["'self'"],
          objectSrc: ["'none'"],
          scriptSrc: ["'none'"],
          styleSrc: ["'none'"],
          upgradeInsecureRequests: isProd ? [] : null,
        },
      },
      // HSTS only meaningful over HTTPS; enable in prod.
      hsts: isProd ? { maxAge: 63_072_000, includeSubDomains: true, preload: true } : false,
      crossOriginResourcePolicy: { policy: 'same-site' },
      referrerPolicy: { policy: 'no-referrer' },
    }),
  );

  // Explicit-allowlist CORS. Requests with no Origin (curl, server-to-server,
  // same-origin) are allowed; cross-origin requests must match the allowlist.
  const corsOptions: CorsOptions = {
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (env.CORS_ORIGINS.includes(origin)) return callback(null, true);
      // Do NOT reflect the attacker-controlled Origin value back in the error
      // message (avoids echoing untrusted input). The rejected origin is logged
      // server-side by the error handler via the request context instead.
      return callback(forbidden('Origin not allowed by CORS'));
    },
    credentials: true, // required for cookie-auth path
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    maxAge: 600,
  };
  app.use(cors(corsOptions));

  // Body parsers with hard size caps. JSON only (no urlencoded by default).
  app.use(express.json({ limit: '16kb' }));
}
