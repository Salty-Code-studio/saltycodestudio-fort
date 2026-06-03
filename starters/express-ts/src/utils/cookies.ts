/**
 * Centralized secure cookie options.
 *
 * Every auth-related cookie is:
 *  - httpOnly  → not readable by JS (mitigates token theft via XSS)
 *  - secure    → only sent over HTTPS (in production)
 *  - sameSite  → 'strict'/'lax' to blunt CSRF on the cookie path
 *  - signed    → tamper-evident via cookie-parser secret
 *  - scoped    → path + optional domain to limit exposure
 *
 * OWASP Session Management Cheat Sheet.
 */
import type { CookieOptions } from 'express';
import { isProd, env } from '../config/env';

const base: CookieOptions = {
  httpOnly: true,
  secure: isProd, // HTTPS-only in prod; allow http on localhost in dev
  signed: true,
  sameSite: 'strict',
  path: '/',
  ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {}),
};

export const SESSION_COOKIE = 'sid';
export const REFRESH_COOKIE = 'rt';

/** Session id cookie — strict same-site (no cross-site sends at all). */
export const sessionCookieOptions = (maxAgeMs: number): CookieOptions => ({
  ...base,
  sameSite: 'strict',
  maxAge: maxAgeMs,
});

/** Refresh-token cookie — scoped tightly to the refresh endpoint path. */
export const refreshCookieOptions = (maxAgeMs: number): CookieOptions => ({
  ...base,
  sameSite: 'strict',
  path: '/api/auth', // only ever sent to auth routes, not the whole API
  maxAge: maxAgeMs,
});

export const clearCookieOptions = (path = '/'): CookieOptions => ({
  ...base,
  path,
  maxAge: 0,
});
