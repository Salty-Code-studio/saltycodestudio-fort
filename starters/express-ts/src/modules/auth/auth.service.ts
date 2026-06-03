/**
 * Auth business logic.
 *
 * Security highlights:
 *  - Registration does not reveal whether an email already exists in a way that
 *    aids enumeration beyond the unavoidable 409 (documented tradeoff). Login
 *    failures are uniform ("Invalid credentials") regardless of cause.
 *  - We run a dummy Argon2 verify when the user is not found so the response
 *    timing for "unknown user" matches "wrong password" (mitigates user
 *    enumeration via timing). OWASP API2:2023.
 *  - Passwords are hashed with Argon2id; plaintext is never stored or logged.
 */
import { users, type UserRecord } from '../../db';
import { hashPassword, verifyPassword } from '../../utils/password';
import { conflict, unauthorized } from '../../utils/errors';

// A pre-computed Argon2id hash of a random throwaway string, used only to burn
// equivalent CPU time on the "user not found" path (constant-time-ish login).
// Generated once at module load so we don't hash on every miss.
let decoyHashPromise: Promise<string> | null = null;
function decoyHash(): Promise<string> {
  if (!decoyHashPromise) decoyHashPromise = hashPassword('decoy-' + Math.random().toString(36));
  return decoyHashPromise;
}

export async function registerUser(email: string, password: string): Promise<UserRecord> {
  const existing = await users.findByEmail(email);
  if (existing) {
    throw conflict('An account with that email already exists');
  }
  const passwordHash = await hashPassword(password);
  return users.create(email, passwordHash);
}

export async function authenticate(email: string, password: string): Promise<UserRecord> {
  const user = await users.findByEmail(email);
  if (!user) {
    // Burn equivalent time, then fail with a uniform message.
    await verifyPassword(await decoyHash(), password);
    throw unauthorized('Invalid credentials');
  }
  const ok = await verifyPassword(user.passwordHash, password);
  if (!ok) {
    throw unauthorized('Invalid credentials');
  }
  return user;
}

export async function changeUserPassword(
  userId: string,
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  const user = await users.findById(userId);
  if (!user) throw unauthorized('Invalid credentials');
  const ok = await verifyPassword(user.passwordHash, currentPassword);
  if (!ok) throw unauthorized('Current password is incorrect');
  const newHash = await hashPassword(newPassword);
  await users.updatePassword(userId, newHash);
}
