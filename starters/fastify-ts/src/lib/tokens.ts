/**
 * Opaque token + hashing helpers for the session/refresh-token store.
 *
 * Refresh tokens and session IDs are HIGH-VALUE secrets. We:
 *  - generate them with a CSPRNG (crypto.randomBytes), and
 *  - store only a SHA-256 hash server-side, so a DB leak does not yield usable
 *    tokens (defense-in-depth; the raw token lives only with the client).
 *
 * SHA-256 (not Argon2) is correct here: these are high-entropy random tokens,
 * not low-entropy user passwords, so no slow KDF is needed.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/** 256 bits of CSPRNG entropy, URL-safe. */
export function generateOpaqueToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/** Deterministic hash used as the DB lookup key for an opaque token. */
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/** Constant-time comparison of two hex digests of equal length. */
export function safeEqualHex(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'hex');
  const bb = Buffer.from(b, 'hex');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}
