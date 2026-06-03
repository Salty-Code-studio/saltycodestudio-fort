/**
 * Password hashing with Argon2id.
 *
 * OWASP Password Storage Cheat Sheet: Argon2id is the recommended algorithm.
 * We use parameters at/above OWASP's minimum (memoryCost 19 MiB, timeCost 2,
 * parallelism 1). argon2 embeds a per-hash random salt in the encoded output,
 * so we never manage salts manually.
 *
 * `verify` uses a constant-time comparison internally (argon2 handles this),
 * mitigating timing side-channels on password checks.
 */
import argon2 from 'argon2';

const ARGON_OPTS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 19_456, // 19 MiB (OWASP minimum)
  timeCost: 2,
  parallelism: 1,
};

export async function hashPassword(plain: string): Promise<string> {
  return argon2.hash(plain, ARGON_OPTS);
}

export async function verifyPassword(encodedHash: string, plain: string): Promise<boolean> {
  try {
    return await argon2.verify(encodedHash, plain);
  } catch {
    // A malformed stored hash should fail-closed (treat as non-match) rather
    // than throw and reveal internal state.
    return false;
  }
}
