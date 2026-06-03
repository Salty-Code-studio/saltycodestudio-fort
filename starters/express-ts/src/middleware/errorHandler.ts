/**
 * Centralized error handler — does NOT leak internals.
 *
 * Contract:
 *  - Operational AppErrors -> their status + safe message (+ safe details).
 *  - Everything else (bugs, unexpected throws) -> generic 500 with NO message,
 *    NO stack, NO internal identifiers returned to the client. The real error
 *    is logged server-side (with redaction) for debugging.
 *  - A correlation id is returned so a client can quote it when reporting an
 *    issue, without exposing internals.
 *
 * OWASP A04:2021 / improper error handling, A09 logging.
 */
import type { Request, Response, NextFunction } from 'express';
import { randomUUID } from 'node:crypto';
import { AppError } from '../utils/errors';
import { isProd } from '../config/env';
import { logger } from '../config/logger';

// csrf-csrf throws an error with this code/name on CSRF failure.
function isCsrfError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: string }).code === 'EBADCSRFTOKEN'
  );
}

export function notFoundHandler(_req: Request, res: Response): void {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Resource not found' } });
}

// Express identifies error handlers by arity (4 args) — keep `next` even if unused.
// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  const correlationId = randomUUID();

  if (err instanceof AppError) {
    // Operational: safe to surface message + details.
    if (!err.isOperational || err.statusCode >= 500) {
      logger.error({ err, correlationId, path: req.path }, 'Operational error (5xx)');
    } else {
      logger.warn({ code: err.code, statusCode: err.statusCode, correlationId, path: req.path }, err.message);
    }
    res.status(err.statusCode).json({
      error: {
        code: err.code,
        message: err.message,
        ...(err.details !== undefined ? { details: err.details } : {}),
        correlationId,
      },
    });
    return;
  }

  if (isCsrfError(err)) {
    logger.warn({ correlationId, path: req.path }, 'CSRF token validation failed');
    res.status(403).json({
      error: { code: 'CSRF_INVALID', message: 'Invalid or missing CSRF token', correlationId },
    });
    return;
  }

  // Unknown / unexpected error: log full detail server-side, return nothing
  // sensitive to the client. NEVER echo err.message or the stack in prod.
  logger.error({ err, correlationId, path: req.path }, 'Unhandled error');
  res.status(500).json({
    error: {
      code: 'INTERNAL',
      // Generic message only. In dev we add a hint but still no stack to client.
      message: isProd ? 'An unexpected error occurred' : 'An unexpected error occurred (see server logs)',
      correlationId,
    },
  });
}
