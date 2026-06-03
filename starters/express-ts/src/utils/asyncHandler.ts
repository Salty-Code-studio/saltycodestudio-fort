/**
 * Wraps an async route handler so rejected promises are forwarded to Express's
 * error pipeline instead of producing an unhandled rejection (which could crash
 * the process or hang the request). Fail-closed: every async handler must be
 * wrapped so errors reliably reach the centralized handler.
 */
import type { Request, Response, NextFunction, RequestHandler } from 'express';

type AsyncRequestHandler = (req: Request, res: Response, next: NextFunction) => Promise<unknown>;

export const asyncHandler =
  (fn: AsyncRequestHandler): RequestHandler =>
  (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
