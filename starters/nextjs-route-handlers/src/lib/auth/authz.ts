import { cookies } from "next/headers";
import { verifyAccessToken } from "@/lib/auth/jwt";
import { resolveSession } from "@/lib/auth/session";
import { enforceCsrf } from "@/lib/auth/csrf";
import { SESSION_COOKIE } from "@/lib/auth/cookies";
import { db, type SessionRecord, type UserRecord } from "@/lib/db";
import { Errors } from "@/lib/http/errors";

/**
 * Authentication + authorization helpers.
 *
 * Two ways to authenticate, both producing the same `AuthContext`:
 *   - "bearer": Authorization: Bearer <JWT access token>
 *   - "session": signed session cookie (+ CSRF on unsafe methods)
 *
 * DENY BY DEFAULT: `requireUser` throws 401 unless a valid credential is found.
 * Authorization (ownership) is a SEPARATE, explicit step — see `assertOwnership`.
 * This separates authn (who you are) from authz (what you may touch), per OWASP
 * A01:2021 (Broken Access Control).
 */

export type AuthMethod = "bearer" | "session";

export interface AuthContext {
  user: UserRecord;
  method: AuthMethod;
  session?: SessionRecord;
}

function bearerToken(req: Request): string | null {
  const header = req.headers.get("authorization");
  if (!header) return null;
  const [scheme, token] = header.split(" ");
  if (!scheme || scheme.toLowerCase() !== "bearer" || !token) return null;
  return token.trim();
}

/**
 * Resolve the authenticated user or throw 401.
 *
 * Order: try Bearer (stateless, CSRF-immune) first; then session cookie. For the
 * session path on unsafe methods we ENFORCE CSRF before trusting the request.
 */
export async function requireUser(req: Request): Promise<AuthContext> {
  // --- Bearer / JWT path ---
  const token = bearerToken(req);
  if (token) {
    const claims = await verifyAccessToken(token);
    if (!claims) throw Errors.unauthorized("Invalid or expired access token");
    const user = db.users.findById(claims.sub);
    if (!user) throw Errors.unauthorized("Account no longer exists");
    return { user, method: "bearer" };
  }

  // --- Session cookie path ---
  const cookieStore = await cookies();
  const sidValue = cookieStore.get(SESSION_COOKIE)?.value;
  const session = resolveSession(sidValue);
  if (session) {
    // CSRF check BEFORE acting on a cookie-authenticated, state-changing request.
    await enforceCsrf(req, session);
    const user = db.users.findById(session.userId);
    if (!user) throw Errors.unauthorized("Account no longer exists");
    return { user, method: "session", session };
  }

  throw Errors.unauthorized();
}

/**
 * Ownership/authorization check. Throw 404 (not 403) when the requester does not
 * own the resource, so we don't reveal that the id EXISTS to a non-owner
 * (avoids resource enumeration / IDOR information leakage). Use `forbidden`
 * instead only when the existence of the resource is already known to the user.
 */
export function assertOwnership(ownerId: string, ctx: AuthContext): void {
  if (ownerId !== ctx.user.id) {
    throw Errors.notFound();
  }
}
