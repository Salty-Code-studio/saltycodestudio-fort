/**
 * Rate limiting (per-IP token buckets).
 *
 * Two tiers:
 *  - `globalLimiter`: broad cap on every request (blunt DoS / scraping).
 *  - `authLimiter`: a much tighter cap on auth endpoints (login/register/refresh)
 *    to slow credential stuffing & brute force. OWASP API4:2023 Unrestricted
 *    Resource Consumption + API2 Broken Authentication.
 *
 * Production note: in-memory counters are per-process. Behind multiple
 * instances, back the limiter with a shared store (e.g. Redis via
 * rate-limit-redis) so limits are enforced cluster-wide.
 */
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import type { Request, Response } from 'express';
import { AppError } from '../utils/errors';

const onLimit = (_req: Request, _res: Response, next: (err: unknown) => void) => {
  next(new AppError({ statusCode: 429, code: 'RATE_LIMITED', message: 'Too many requests — slow down.' }));
};

export const globalLimiter = rateLimit({
  windowMs: 60_000, // 1 minute
  limit: 100, // 100 req/min/IP
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: onLimit,
});

export const authLimiter = rateLimit({
  windowMs: 15 * 60_000, // 15 minutes
  limit: 10, // 10 attempts / 15 min / IP
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  // Successful logins still count — we want to cap total attempts regardless.
  skipSuccessfulRequests: false,
  // `ipKeyGenerator` normalizes IPv6 properly (avoids per-address bypass).
  keyGenerator: (req) => ipKeyGenerator(req.ip ?? 'unknown'),
  handler: onLimit,
});
