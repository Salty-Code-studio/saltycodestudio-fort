/**
 * Auth routes — demonstrates BOTH auth strategies side by side.
 *
 *  JWT path (stateless, for SPAs/native clients):
 *    POST /api/auth/register
 *    POST /api/auth/login        -> { accessToken } + sets httpOnly refresh cookie
 *    POST /api/auth/refresh      -> new access token from refresh cookie/body
 *
 *  Session-cookie path (stateful, for classic browser apps, CSRF-protected):
 *    GET  /api/auth/csrf         -> issues a CSRF token for the SPA to echo
 *    POST /api/auth/session/login   (CSRF) -> sets signed httpOnly session cookie
 *    POST /api/auth/session/logout  (CSRF) -> destroys the session
 *    POST /api/auth/password        (CSRF, requires session) -> change password
 *
 * Auth endpoints are wrapped with the tight `authLimiter` (anti brute force).
 */
import { Router, type Request, type Response } from 'express';
import { asyncHandler } from '../../utils/asyncHandler';
import { validate } from '../../middleware/validate';
import { authLimiter } from '../../middleware/rateLimit';
import { csrfProtection, issueCsrfToken } from '../../middleware/csrf';
import { requireSession } from '../../middleware/auth';
import {
  registerBody,
  loginBody,
  refreshBody,
  changePasswordBody,
} from './auth.schema';
import { registerUser, authenticate, changeUserPassword } from './auth.service';
import { signAccessToken, signRefreshToken, verifyRefreshToken } from '../../utils/tokens';
import {
  REFRESH_COOKIE,
  SESSION_COOKIE,
  refreshCookieOptions,
  sessionCookieOptions,
  clearCookieOptions,
} from '../../utils/cookies';
import { createSession, destroySession, destroyUserSessions } from './session.store';
import jwt from 'jsonwebtoken';
import { unauthorized } from '../../utils/errors';

const REFRESH_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000; // mirror REFRESH_TOKEN_TTL default

export const authRouter = Router();

// All auth routes are rate-limited.
authRouter.use(authLimiter);

/* ----------------------------- JWT path ----------------------------------- */

authRouter.post(
  '/register',
  validate({ body: registerBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const { email, password } = req.body;
    const user = await registerUser(email, password);
    // Do not auto-login on register here; return minimal, non-sensitive data.
    res.status(201).json({ user: { id: user.id, email: user.email } });
  }),
);

authRouter.post(
  '/login',
  validate({ body: loginBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const { email, password } = req.body;
    const user = await authenticate(email, password);

    const accessToken = signAccessToken(user.id);
    const { token: refreshToken } = signRefreshToken(user.id);

    // Refresh token goes into an httpOnly, path-scoped cookie (not returned in
    // the body — keeps it out of JS-accessible storage).
    res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions(REFRESH_MAX_AGE_MS));

    res.status(200).json({
      accessToken,
      tokenType: 'Bearer',
      user: { id: user.id, email: user.email },
    });
  }),
);

authRouter.post(
  '/refresh',
  validate({ body: refreshBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const fromCookie = req.signedCookies?.[REFRESH_COOKIE] as string | undefined;
    const fromBody = (req.body as { refreshToken?: string }).refreshToken;
    const token = fromCookie ?? fromBody;
    if (!token) throw unauthorized('Missing refresh token');

    try {
      const claims = verifyRefreshToken(token);
      // NOTE: production should check claims.jti against a server-side
      // allowlist/denylist here to support real revocation + rotation reuse
      // detection. The starter validates structure & signature only.
      const accessToken = signAccessToken(claims.sub);

      // Rotate the refresh token (one-time use reduces replay window).
      const { token: newRefresh } = signRefreshToken(claims.sub);
      res.cookie(REFRESH_COOKIE, newRefresh, refreshCookieOptions(REFRESH_MAX_AGE_MS));

      res.status(200).json({ accessToken, tokenType: 'Bearer' });
    } catch (err) {
      if (err instanceof jwt.JsonWebTokenError) throw unauthorized('Invalid refresh token');
      throw err;
    }
  }),
);

authRouter.post(
  '/logout',
  asyncHandler(async (_req: Request, res: Response) => {
    // Clear the refresh cookie. (Access tokens are short-lived & stateless.)
    res.clearCookie(REFRESH_COOKIE, clearCookieOptions('/api/auth'));
    res.status(204).end();
  }),
);

/* --------------------------- Session path --------------------------------- */

// SPA fetches a CSRF token first; the token is also set as a cookie by the lib.
authRouter.get('/csrf', (req: Request, res: Response) => {
  const csrfToken = issueCsrfToken(req, res);
  res.status(200).json({ csrfToken });
});

authRouter.post(
  '/session/login',
  csrfProtection,
  validate({ body: loginBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const { email, password } = req.body;
    const user = await authenticate(email, password);

    // Regenerate session on login (fixation defense — never reuse a pre-auth id).
    const { id, maxAgeMs } = createSession(user.id);
    res.cookie(SESSION_COOKIE, id, sessionCookieOptions(maxAgeMs));

    res.status(200).json({ user: { id: user.id, email: user.email } });
  }),
);

authRouter.post(
  '/session/logout',
  csrfProtection,
  asyncHandler(async (req: Request, res: Response) => {
    const sid = req.signedCookies?.[SESSION_COOKIE] as string | undefined;
    if (sid) destroySession(sid);
    res.clearCookie(SESSION_COOKIE, clearCookieOptions('/'));
    res.status(204).end();
  }),
);

authRouter.post(
  '/password',
  csrfProtection, // cookie/session path -> CSRF required
  requireSession,
  validate({ body: changePasswordBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const userId = req.auth!.userId;
    const { currentPassword, newPassword } = req.body;
    await changeUserPassword(userId, currentPassword, newPassword);

    // Invalidate all sessions on password change (forces re-auth everywhere).
    destroyUserSessions(userId);
    res.clearCookie(SESSION_COOKIE, clearCookieOptions('/'));
    res.status(204).end();
  }),
);
