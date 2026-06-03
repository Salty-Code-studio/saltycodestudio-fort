/**
 * Centralized error + 404 handlers.
 *
 * Contract: clients ALWAYS receive a stable JSON shape
 *   { error: { code, message, requestId, details? } }
 * Internal details (stack, DB driver errors, validation internals) are logged
 * server-side and NEVER serialized to the client. (OWASP A05, CWE-209.)
 */
import type {
  FastifyError,
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import { ZodError } from 'zod';
import { AppError, type ErrorCode } from './errors.js';

interface PublicErrorBody {
  error: {
    code: ErrorCode;
    message: string;
    requestId: string;
    details?: unknown;
  };
}

function send(
  reply: FastifyReply,
  status: number,
  code: ErrorCode,
  message: string,
  requestId: string,
  details?: unknown,
): void {
  const body: PublicErrorBody = { error: { code, message, requestId } };
  if (details !== undefined) body.error.details = details;
  void reply.status(status).send(body);
}

export function registerErrorHandlers(app: FastifyInstance): void {
  // 404 in the same envelope (don't leak route table via default page).
  app.setNotFoundHandler((req: FastifyRequest, reply: FastifyReply) => {
    send(reply, 404, 'NOT_FOUND', 'Resource not found', req.id);
  });

  app.setErrorHandler(
    (err: FastifyError | Error, req: FastifyRequest, reply: FastifyReply) => {
      const requestId = req.id;

      // 1) Our own typed errors -> use their safe public message.
      if (err instanceof AppError) {
        if (err.statusCode >= 500) {
          req.log.error({ err, requestId }, 'application error (5xx)');
        } else {
          req.log.warn({ code: err.code, requestId }, 'handled app error');
        }
        return send(
          reply,
          err.statusCode,
          err.code,
          err.publicMessage,
          requestId,
          err.details,
        );
      }

      // 2) Zod validation errors -> field-level details are safe to return.
      if (err instanceof ZodError) {
        const details = err.issues.map((i) => ({
          path: i.path.join('.'),
          message: i.message,
        }));
        req.log.warn({ requestId }, 'request validation failed');
        return send(
          reply,
          400,
          'VALIDATION_ERROR',
          'Request validation failed',
          requestId,
          details,
        );
      }

      // 3) Fastify built-ins (schema validation, body limit, rate limit, etc.)
      const fe = err as FastifyError;
      if (typeof fe.statusCode === 'number' && fe.statusCode < 500) {
        // Map known classes to our taxonomy with generic messages.
        if (fe.statusCode === 429) {
          req.log.warn({ requestId }, 'rate limit exceeded');
          return send(reply, 429, 'RATE_LIMITED', 'Too many requests', requestId);
        }
        if (fe.statusCode === 413) {
          return send(
            reply,
            413,
            'PAYLOAD_TOO_LARGE',
            'Request body too large',
            requestId,
          );
        }
        if (fe.validation) {
          req.log.warn({ requestId }, 'schema validation failed');
          return send(
            reply,
            400,
            'VALIDATION_ERROR',
            'Request validation failed',
            requestId,
          );
        }
        // Other 4xx: pass through status but use a generic message.
        return send(
          reply,
          fe.statusCode,
          'BAD_REQUEST',
          'Bad request',
          requestId,
        );
      }

      // 4) Anything else == unexpected. Log full detail; return opaque 500.
      req.log.error({ err, requestId }, 'unhandled error');
      return send(
        reply,
        500,
        'INTERNAL',
        'An unexpected error occurred',
        requestId,
      );
    },
  );
}
