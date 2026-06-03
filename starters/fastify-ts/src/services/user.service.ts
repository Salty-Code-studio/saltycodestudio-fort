/**
 * User persistence + credential verification.
 *
 * All queries are PARAMETERIZED. Login uses a uniform failure path to resist
 * user-enumeration and timing oracles (OWASP Authentication Cheat Sheet).
 */
import { query } from '../db/pool.js';
import { hashPassword, needsRehash, verifyPassword } from '../lib/password.js';

export interface UserRow {
  id: string;
  email: string;
  password_hash: string;
  role: 'user' | 'admin';
  created_at: string;
}

export interface PublicUser {
  id: string;
  email: string;
  role: 'user' | 'admin';
}

function toPublic(u: UserRow): PublicUser {
  return { id: u.id, email: u.email, role: u.role };
}

export async function createUser(
  email: string,
  plainPassword: string,
): Promise<PublicUser> {
  const password_hash = await hashPassword(plainPassword);
  const rows = await query<UserRow>(
    `INSERT INTO users (email, password_hash)
     VALUES ($1, $2)
     RETURNING id, email, password_hash, role, created_at`,
    [email.toLowerCase(), password_hash],
  );
  // Non-null: INSERT ... RETURNING always yields exactly one row on success.
  return toPublic(rows[0]!);
}

export async function findByEmail(email: string): Promise<UserRow | null> {
  const rows = await query<UserRow>(
    `SELECT id, email, password_hash, role, created_at
     FROM users WHERE email = $1`,
    [email.toLowerCase()],
  );
  return rows[0] ?? null;
}

export async function emailExists(email: string): Promise<boolean> {
  const rows = await query<{ exists: boolean }>(
    `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1) AS exists`,
    [email.toLowerCase()],
  );
  return rows[0]?.exists ?? false;
}

/**
 * Verify credentials. Returns the public user on success, otherwise null.
 *
 * To blunt user-enumeration timing differences we ALWAYS run a password
 * verification: against the real hash if the user exists, or against a dummy
 * hash if not, so both branches take comparable time. We still fail closed.
 */
const DUMMY_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$' +
  'RdescudvJCsgt3ub+b+dWRWJTmaaJObG';

export async function verifyCredentials(
  email: string,
  plainPassword: string,
): Promise<PublicUser | null> {
  const user = await findByEmail(email);
  const hash = user?.password_hash ?? DUMMY_HASH;
  const ok = await verifyPassword(hash, plainPassword);
  if (!user || !ok) return null;

  // Opportunistic rehash if parameters have been hardened since signup.
  if (needsRehash(user.password_hash)) {
    const fresh = await hashPassword(plainPassword);
    await query(`UPDATE users SET password_hash = $1 WHERE id = $2`, [
      fresh,
      user.id,
    ]);
  }
  return toPublic(user);
}
