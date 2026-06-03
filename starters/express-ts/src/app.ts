/**
 * Express app assembly. Order matters — security middleware runs first, the
 * 404 + centralized error handler run last.
 */
import express, { type Express, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import { pinoHttp } from 'pino-http';
import { env } from './config/env';
import { logger } from './config/logger';
import { applySecurity } from './middleware/security';
import { globalLimiter } from './middleware/rateLimit';
import { notFoundHandler, errorHandler } from './middleware/errorHandler';
import { authRouter } from './modules/auth/auth.routes';
import { notesRouter } from './modules/notes/notes.routes';
import { pingDb } from './db';
import { asyncHandler } from './utils/asyncHandler';

export function createApp(): Express {
  const app = express();

  // 1) Security headers, CORS, body limits, trust-proxy.
  applySecurity(app);

  // 2) Signed-cookie parsing (SESSION_SECRET signs cookies -> tamper-evident).
  app.use(cookieParser(env.SESSION_SECRET));

  // 3) Structured request logging with auto-generated request ids. Secrets are
  //    redacted by the logger config.
  app.use(
    pinoHttp({
      logger,
      // Lower noise: don't log successful health checks at info.
      autoLogging: {
        ignore: (req) => req.url === '/health' || req.url === '/healthz',
      },
    }),
  );

  // 4) Global rate limit (per-IP). Auth routes add a tighter limiter on top.
  app.use(globalLimiter);

  // 5) Health endpoints (liveness + readiness). No auth — but no secrets either.
  app.get('/health', (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok', uptime: process.uptime() });
  });
  app.get(
    '/healthz',
    asyncHandler(async (_req: Request, res: Response) => {
      const dbOk = await pingDb();
      res.status(dbOk ? 200 : 503).json({
        status: dbOk ? 'ok' : 'degraded',
        checks: { database: dbOk ? 'up' : 'down' },
      });
    }),
  );

  // 6) Feature routers.
  app.use('/api/auth', authRouter);
  app.use('/api/notes', notesRouter);

  // 7) 404 for anything unmatched.
  app.use(notFoundHandler);

  // 8) Centralized error handler (must be last, 4-arg signature).
  app.use(errorHandler);

  return app;
}
