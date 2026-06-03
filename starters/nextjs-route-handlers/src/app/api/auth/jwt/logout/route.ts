import { cookies } from "next/headers";
import { withRoute } from "@/lib/http/handler";
import { noContent } from "@/lib/http/respond";
import { REFRESH_COOKIE, refreshCookieAttributes, clearedAttributes } from "@/lib/auth/cookies";

/**
 * POST /api/auth/jwt/logout — clear the refresh cookie.
 *
 * NOTE: With stateless JWTs, already-issued ACCESS tokens remain valid until
 * they expire (that's why access TTL is short). True "logout everywhere" needs a
 * server-side refresh-token denylist (see refresh route notes). Here we clear
 * the refresh cookie so no new access tokens can be minted from this browser.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const POST = withRoute(async (req) => {
  const cookieStore = await cookies();
  cookieStore.set(REFRESH_COOKIE, "", clearedAttributes(refreshCookieAttributes(0)));
  return noContent(req);
});
