import { cookies } from "next/headers";
import { withRoute } from "@/lib/http/handler";
import { json } from "@/lib/http/respond";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { verifyRefreshToken, signAccessToken, signRefreshToken, TTL } from "@/lib/auth/jwt";
import { REFRESH_COOKIE, refreshCookieAttributes } from "@/lib/auth/cookies";
import { db } from "@/lib/db";
import { Errors } from "@/lib/http/errors";
import { logger } from "@/lib/logger";

/**
 * POST /api/auth/jwt/refresh — rotate tokens using the refresh cookie.
 *
 * Controls:
 *   - Auth-tier rate limiting.
 *   - Refresh token read ONLY from the HttpOnly cookie (never the body/query),
 *     so it isn't exposed to JS or logged in URLs.
 *   - REFRESH TOKEN ROTATION: every refresh issues a NEW refresh token and
 *     overwrites the cookie. Combined with short access TTLs this limits the
 *     window of a stolen token.
 *
 * Production hardening (documented, not implemented in the in-memory starter):
 *   - Persist issued refresh-token JTIs and DENY reuse of a rotated token. Reuse
 *     detection => revoke the whole token family (theft response). See OWASP
 *     "Refresh Token Rotation".
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const POST = withRoute(async (req, { requestId }) => {
  enforceRateLimit(req, "auth", "refresh");

  const cookieStore = await cookies();
  const token = cookieStore.get(REFRESH_COOKIE)?.value;
  if (!token) throw Errors.unauthorized("Missing refresh token");

  const userId = await verifyRefreshToken(token);
  if (!userId) throw Errors.unauthorized("Invalid or expired refresh token");

  const user = db.users.findById(userId);
  if (!user) throw Errors.unauthorized("Account no longer exists");

  const [accessToken, newRefresh] = await Promise.all([
    signAccessToken({ sub: user.id, email: user.email }),
    signRefreshToken(user.id),
  ]);

  cookieStore.set(REFRESH_COOKIE, newRefresh, refreshCookieAttributes(TTL.refresh));

  logger.info("token_refreshed", { requestId, userId: user.id });
  return json({ accessToken, tokenType: "Bearer", expiresIn: TTL.access }, req);
});
