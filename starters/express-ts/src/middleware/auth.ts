/**
 * Authentication guards.
 *
 * Two independent paths, both attaching `req.auth = { userId }`:
 *  1. `requireBearer`  — JWT access token in `Authorization: Bearer <token>`.
 *                        For SPAs/native clients that store the access token in
 *                        memory and send it explicitly (no ambient credentials,
 *                        so CSRF does not apply to this path).
 *  2. `requireSession` — opaque session id in a signed httpOnly cookie. For
 *                        browser/cookie flows. Because cookies are ambient,
 *                        these routes are additionally protected by CSRF.
 *
 * Deny-by-default: missing/invalid credentials => 401, never a silent pass.
 * OWASP API2:2023 Broken Authentication.
 */
import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { verifyAccessToken } from '../utils/tokens';
import { touchSession } from '../modules/auth/session.store';
import { SESSION_COOKIE } from '../utils/cookies';
import { unauthorized } from '../utils/errors';

// Augment Express Request with our auth context.
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      auth?: { userId: string; method: 'bearer' | 'session' };
    }
  }
}

export function requireBearer(req: Request, _res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return next(unauthorized('Missing bearer token'));
  }
  const token = header.slice('Bearer '.length).trim();
  try {
    const claims = verifyAccessToken(token);
    req.auth = { userId: claims.sub, method: 'bearer' };
    next();
  } catch (err) {
    // Map known JWT failures to a generic 401 — do NOT leak whether it was
    // expired vs. malformed vs. wrong-audience beyond a coarse message.
    if (err instanceof jwt.TokenExpiredError) return next(unauthorized('Access token expired'));
    if (err instanceof jwt.JsonWebTokenError) return next(unauthorized('Invalid access token'));
    next(err);
  }
}

export function requireSession(req: Request, _res: Response, next: NextFunction): void {
  const sid = req.signedCookies?.[SESSION_COOKIE];
  if (!sid || typeof sid !== 'string') {
    return next(unauthorized('No active session'));
  }
  const userId = touchSession(sid);
  if (!userId) {
    return next(unauthorized('Session expired or invalid'));
  }
  req.auth = { userId, method: 'session' };
  next();
}

/**
 * Accept EITHER auth method. Useful for shared protected resources reachable by
 * both client types. Tries bearer first, falls back to session.
 */
export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (header?.startsWith('Bearer ')) return requireBearer(req, res, next);
  return requireSession(req, res, next);
}
