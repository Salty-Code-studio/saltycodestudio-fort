/**
 * Password hashing with Argon2id.
 *
 * OWASP Password Storage Cheat Sheet: Argon2id is the preferred algorithm.
 * Parameters below meet/exceed OWASP minimums (m=19 MiB, t=2, p=1). Tune
 * upward to your hardware. argon2 embeds salt + params in the encoded hash,
 * so verification needs no extra bookkeeping.
 */
import argon2 from 'argon2';

const ARGON_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 19_456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
};

export function hashPassword(plain: string): Promise<string> {
  return argon2.hash(plain, ARGON_OPTIONS);
}

/**
 * Verify a password against an encoded hash. Returns false (never throws) on a
 * malformed/legacy hash so callers can treat it as an auth failure -- fail
 * closed. argon2.verify is constant-time w.r.t. the hash comparison.
 */
export async function verifyPassword(
  encodedHash: string,
  plain: string,
): Promise<boolean> {
  try {
    return await argon2.verify(encodedHash, plain, ARGON_OPTIONS);
  } catch {
    return false;
  }
}

/** True if the stored hash should be re-hashed with current parameters. */
export function needsRehash(encodedHash: string): boolean {
  try {
    return argon2.needsRehash(encodedHash, ARGON_OPTIONS);
  } catch {
    return true;
  }
}
