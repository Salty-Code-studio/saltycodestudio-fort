/**
 * Application error taxonomy.
 *
 * Every error that reaches a client is mapped to a SAFE, public message + code.
 * Internal detail (stack traces, DB errors, etc.) is logged server-side only.
 * This is the core of "do not leak internals" (OWASP A05 / improper error
 * handling, CWE-209: Information Exposure Through an Error Message).
 */

export type ErrorCode =
  | 'BAD_REQUEST'
  | 'VALIDATION_ERROR'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'RATE_LIMITED'
  | 'PAYLOAD_TOO_LARGE'
  | 'INTERNAL';

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: ErrorCode;
  /** Safe to expose to the client. */
  public readonly publicMessage: string;
  /** Optional structured detail safe for clients (e.g. field errors). */
  public readonly details?: unknown;

  constructor(opts: {
    statusCode: number;
    code: ErrorCode;
    publicMessage: string;
    /** Internal-only message for logs; defaults to publicMessage. */
    internalMessage?: string;
    details?: unknown;
    cause?: unknown;
  }) {
    super(opts.internalMessage ?? opts.publicMessage);
    this.name = 'AppError';
    this.statusCode = opts.statusCode;
    this.code = opts.code;
    this.publicMessage = opts.publicMessage;
    if (opts.details !== undefined) this.details = opts.details;
    if (opts.cause !== undefined) this.cause = opts.cause;
  }
}

export const Errors = {
  badRequest: (msg = 'Bad request', details?: unknown) =>
    new AppError({ statusCode: 400, code: 'BAD_REQUEST', publicMessage: msg, details }),

  validation: (details: unknown, msg = 'Request validation failed') =>
    new AppError({ statusCode: 400, code: 'VALIDATION_ERROR', publicMessage: msg, details }),

  // 401 with a deliberately generic message: never reveal which factor failed.
  unauthorized: (msg = 'Authentication required') =>
    new AppError({ statusCode: 401, code: 'UNAUTHORIZED', publicMessage: msg }),

  forbidden: (msg = 'You do not have access to this resource') =>
    new AppError({ statusCode: 403, code: 'FORBIDDEN', publicMessage: msg }),

  notFound: (msg = 'Resource not found') =>
    new AppError({ statusCode: 404, code: 'NOT_FOUND', publicMessage: msg }),

  conflict: (msg = 'Resource conflict') =>
    new AppError({ statusCode: 409, code: 'CONFLICT', publicMessage: msg }),
} as const;
