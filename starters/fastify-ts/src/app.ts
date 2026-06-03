/**
 * App factory -- builds and wires the Fastify instance. Kept separate from
 * server bootstrap so tests can build an app without binding a port.
 */
import { randomBytes } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import { env } from './config/env.js';
import { loggerOptions } from './config/logger.js';
import { registerErrorHandlers } from './lib/error-handler.js';
import authPlugin from './plugins/auth.js';
import securityPlugin from './plugins/security.js';
import jwtAuthRoutes from './routes/auth.jwt.routes.js';
import sessionAuthRoutes from './routes/auth.session.routes.js';
import healthRoutes from './routes/health.routes.js';
import notesRoutes from './routes/notes.routes.js';

export async function buildApp(): Promise<FastifyInstance> {
  const app = Fastify({
    logger: loggerOptions,
    // Bound request body size -- shrink the DoS / abuse surface.
    bodyLimit: env.BODY_LIMIT_BYTES,
    // Trust proxy only if you terminate TLS at a known proxy. Leaving this
    // false means req.ip is the socket peer (correct behind no proxy). Set to
    // the proxy hop count / CIDR in production to get the real client IP for
    // rate limiting. NEVER blindly trust X-Forwarded-For from the internet.
    trustProxy: false,
    // Generate an unguessable request id for correlation in logs + responses.
    // Uses a CSPRNG (not Math.random) since this value is reflected to clients
    // in every error envelope and used to correlate server-side logs.
    genReqId: () => `req_${randomBytes(12).toString('hex')}`,
    // Disable the default "x-powered-by"-style fingerprinting where possible.
    disableRequestLogging: false,
  });

  // Centralized error + 404 handlers FIRST so everything below is covered.
  registerErrorHandlers(app);

  // Security middleware (headers, CORS, cookies, CSRF, JWT, rate limit).
  await app.register(securityPlugin);
  // Auth guards (depends on security: jwt + cookie must be registered).
  await app.register(authPlugin);

  // Routes. Auth groups get their own prefixes; notes is the protected demo.
  await app.register(healthRoutes);
  await app.register(jwtAuthRoutes, { prefix: '/auth/jwt' });
  await app.register(sessionAuthRoutes, { prefix: '/auth/session' });
  await app.register(notesRoutes, { prefix: '/notes' });

  return app;
}
