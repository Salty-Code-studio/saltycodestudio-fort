import { cookies } from "next/headers";
import { withRoute } from "@/lib/http/handler";
import { json } from "@/lib/http/respond";
import { parseJsonBody } from "@/lib/http/validate";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { loginSchema } from "@/lib/schemas";
import { verifyPassword, hashPassword } from "@/lib/auth/password";
import { signAccessToken, signRefreshToken, TTL } from "@/lib/auth/jwt";
import { REFRESH_COOKIE, refreshCookieAttributes } from "@/lib/auth/cookies";
import { db } from "@/lib/db";
import { Errors } from "@/lib/http/errors";
import { logger } from "@/lib/logger";

/**
 * POST /api/auth/jwt/login — exchange credentials for an access token.
 *
 * Controls:
 *   - Strict auth-tier rate limiting (brute-force / credential stuffing — A07).
 *   - Constant-ish work whether or not the user exists: we ALWAYS run an argon2
 *     verify (against a dummy hash when the user is missing) to blunt
 *     username-enumeration via timing.
 *   - GENERIC failure message ("invalid email or password") for both branches.
 *   - Access token returned in the body (Bearer); refresh token set as a
 *     HttpOnly, SameSite=Strict, path-scoped cookie (not readable by JS).
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Pre-computed dummy hash so the missing-user branch still does real work.
// (Recomputed lazily once per process.)
let dummyHashPromise: Promise<string> | null = null;
function dummyHash(): Promise<string> {
  dummyHashPromise ??= hashPassword("invalid-placeholder-password-do-not-use");
  return dummyHashPromise;
}

export const POST = withRoute(async (req, { requestId }) => {
  enforceRateLimit(req, "auth", "login");

  const { email, password } = await parseJsonBody(req, loginSchema);

  const user = db.users.findByEmail(email);
  const hashToCheck = user?.passwordHash ?? (await dummyHash());
  const ok = await verifyPassword(hashToCheck, password);

  if (!user || !ok) {
    logger.warn("login_failed", { requestId, email });
    throw Errors.unauthorized("Invalid email or password");
  }

  const [accessToken, refreshToken] = await Promise.all([
    signAccessToken({ sub: user.id, email: user.email }),
    signRefreshToken(user.id),
  ]);

  const cookieStore = await cookies();
  cookieStore.set(REFRESH_COOKIE, refreshToken, refreshCookieAttributes(TTL.refresh));

  logger.info("login_success", { requestId, userId: user.id });
  return json(
    { accessToken, tokenType: "Bearer", expiresIn: TTL.access, user: { id: user.id, email: user.email } },
    req,
  );
});
