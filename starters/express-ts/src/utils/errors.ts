/**
 * Typed application errors.
 *
 * Distinguishes "operational" errors (expected, safe to surface a message) from
 * unexpected errors (bugs — the centralized handler must NOT leak their details
 * to clients). OWASP A04:2021 Insecure Design / improper error handling.
 */

export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'RATE_LIMITED'
  | 'CSRF_INVALID'
  | 'INTERNAL';

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: ErrorCode;
  public readonly isOperational: boolean;
  /** Optional safe-to-return details (e.g. field validation issues). */
  public readonly details?: unknown;

  constructor(opts: {
    statusCode: number;
    code: ErrorCode;
    message: string;
    isOperational?: boolean;
    details?: unknown;
  }) {
    super(opts.message);
    this.name = 'AppError';
    this.statusCode = opts.statusCode;
    this.code = opts.code;
    this.isOperational = opts.isOperational ?? true;
    if (opts.details !== undefined) this.details = opts.details;
    Error.captureStackTrace?.(this, AppError);
  }
}

export const badRequest = (message: string, details?: unknown) =>
  new AppError({ statusCode: 400, code: 'VALIDATION_ERROR', message, details });

export const unauthorized = (message = 'Authentication required') =>
  new AppError({ statusCode: 401, code: 'UNAUTHORIZED', message });

export const forbidden = (message = 'You do not have access to this resource') =>
  new AppError({ statusCode: 403, code: 'FORBIDDEN', message });

export const notFound = (message = 'Resource not found') =>
  new AppError({ statusCode: 404, code: 'NOT_FOUND', message });

export const conflict = (message = 'Resource already exists') =>
  new AppError({ statusCode: 409, code: 'CONFLICT', message });
