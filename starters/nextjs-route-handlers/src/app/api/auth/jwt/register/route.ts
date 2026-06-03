import { withRoute } from "@/lib/http/handler";
import { json } from "@/lib/http/respond";
import { parseJsonBody } from "@/lib/http/validate";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { credentialsSchema } from "@/lib/schemas";
import { hashPassword } from "@/lib/auth/password";
import { db } from "@/lib/db";
import { Errors } from "@/lib/http/errors";
import { logger } from "@/lib/logger";

/**
 * POST /api/auth/jwt/register — create an account.
 *
 * Controls:
 *   - Strict auth-tier rate limiting (anti-abuse / enumeration throttling).
 *   - Schema validation (strict object; rejects unknown fields).
 *   - Password stored as Argon2id hash, never plaintext.
 *   - Generic conflict message so we don't confirm which emails are registered.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const POST = withRoute(async (req, { requestId }) => {
  enforceRateLimit(req, "auth", "register");

  const { email, password } = await parseJsonBody(req, credentialsSchema);

  if (db.users.findByEmail(email)) {
    // Same shape/timing posture as success; do not reveal that the email exists
    // beyond the generic 409. (For stronger anti-enumeration, return 201 and
    // send a "confirm or notify" email out-of-band instead.)
    throw Errors.conflict("Unable to register with the provided details");
  }

  const passwordHash = await hashPassword(password);
  const user = db.users.create({
    id: crypto.randomUUID(),
    email,
    passwordHash,
    createdAt: new Date().toISOString(),
  });

  logger.info("user_registered", { requestId, userId: user.id });
  // Never echo the password or hash back.
  return json({ id: user.id, email: user.email }, req, { status: 201 });
});
