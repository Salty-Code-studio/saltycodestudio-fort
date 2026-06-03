/**
 * CSRF protection for the cookie-auth path (double-submit, signed).
 *
 * Why only the cookie path? CSRF exploits *ambient* credentials — cookies the
 * browser attaches automatically. The bearer-token path sends its credential in
 * an explicit header the attacker's site cannot set cross-origin, so it is not
 * CSRF-susceptible. We therefore guard state-changing cookie routes (and the
 * session login/logout) with a CSRF token.
 *
 * Uses `csrf-csrf` (the maintained successor to the deprecated `csurf`):
 * signed double-submit cookie + a token the SPA echoes in `X-CSRF-Token`.
 *
 * OWASP A01:2021 (Broken Access Control) / CSRF Prevention Cheat Sheet.
 */
import { doubleCsrf } from 'csrf-csrf';
import type { Request, Response, NextFunction } from 'express';
import { env, isProd } from '../config/env';
import { SESSION_COOKIE } from '../utils/cookies';

const { doubleCsrfProtection, generateCsrfToken } = doubleCsrf({
  getSecret: () => env.CSRF_SECRET,
  // Stateless double-submit binding.
  //
  // The CSRF token's HMAC is bound to whatever this returns. It is read at BOTH
  // token-generation time (`GET /csrf`, while the user is still anonymous) and
  // validation time (`/session/login` while anonymous, but `/password` /
  // `/session/logout` while authenticated). If this value FLIPS across that
  // anonymous->authenticated transition (e.g. returning the `sid` cookie once it
  // exists), every authenticated request fails CSRF validation. Binding to
  // `req.ip` is also unsafe behind a proxy with TRUST_PROXY_HOPS=0: all clients
  // share the proxy IP, so tokens become interchangeable across users.
  //
  // We therefore use a stable, constant identifier and rely on the signed,
  // __Host- / httpOnly / sameSite=strict double-submit cookie (the random secret
  // half of the pair) for protection. The cookie cannot be read or forged by a
  // cross-site attacker, which is what stops CSRF here.
  getSessionIdentifier: (_req: Request) => 'fort-csrf',
  cookieName: isProd ? '__Host-csrf' : 'csrf', // __Host- prefix locks scope in prod
  cookieOptions: {
    httpOnly: true,
    sameSite: 'strict',
    secure: isProd,
    path: '/',
  },
  size: 32,
  // Token is read from this header (set by the SPA). GET/HEAD/OPTIONS are
  // ignored (safe methods) by the library automatically.
  getCsrfTokenFromRequest: (req) => req.headers['x-csrf-token'] as string | undefined,
});

export const csrfProtection = doubleCsrfProtection;
export const issueCsrfToken = generateCsrfToken;

/**
 * CSRF guard for routes that accept EITHER a bearer token OR an ambient session
 * cookie (e.g. the notes API via `requireAuth`).
 *
 * The danger: a state-changing route that also accepts the `sid` cookie is
 * CSRF-susceptible even if it "supports" bearer auth, because a browser attaches
 * the cookie automatically on a cross-site request. A bearer-only client, by
 * contrast, sends no ambient credential and cannot be ridden cross-site.
 *
 * Policy (fail-closed):
 *  - Request presents a real `Authorization: Bearer …` header  -> no ambient
 *    credential is in play, skip CSRF.
 *  - Otherwise (relying on the session cookie, or anonymous)    -> enforce CSRF.
 *
 * This keeps pure-bearer SPA/native clients frictionless while closing the CSRF
 * hole on the cookie path for shared "bearer OR session" endpoints.
 */
export function csrfForCookieAuth(req: Request, res: Response, next: NextFunction): void {
  const auth = req.headers.authorization;
  const usesBearer = typeof auth === 'string' && auth.startsWith('Bearer ');
  const hasSessionCookie = typeof req.signedCookies?.[SESSION_COOKIE] === 'string';

  // Pure bearer request (and no session cookie riding along): not CSRF-susceptible.
  if (usesBearer && !hasSessionCookie) {
    next();
    return;
  }
  // Ambient-credential path (or anonymous): require a valid CSRF token.
  csrfProtection(req, res, next);
}
