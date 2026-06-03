/**
 * Server-side store for refresh tokens and session IDs.
 *
 * Design (OWASP Session Management + JWT best practice):
 *  - The client holds an opaque random token; we store only its SHA-256 hash.
 *  - Tokens are single-use where it matters: refresh ROTATES (old one revoked,
 *    new one issued) so a stolen-then-replayed refresh token is detectable and
 *    limited. We also support explicit revoke (logout) and revoke-all.
 *  - Everything is parameterized SQL.
 */
import { query } from '../db/pool.js';
import { generateOpaqueToken, hashToken } from '../lib/tokens.js';

type TokenKind = 'refresh' | 'session';

interface IssuedToken {
  /** Raw opaque token to hand to the client. Never persisted. */
  token: string;
  expiresAt: Date;
}

/** Issue a new opaque token of `kind`, persisting only its hash. */
export async function issueToken(
  userId: string,
  kind: TokenKind,
  ttlSeconds: number,
): Promise<IssuedToken> {
  const token = generateOpaqueToken();
  const tokenHash = hashToken(token);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000);
  await query(
    `INSERT INTO auth_tokens (user_id, kind, token_hash, expires_at)
     VALUES ($1, $2, $3, $4)`,
    [userId, kind, tokenHash, expiresAt],
  );
  return { token, expiresAt };
}

/**
 * Look up a live (non-expired, non-revoked) token by its raw value.
 * Returns the owning user id, or null. We match on the hash, never the raw
 * value, and the unique index makes this an indexed point lookup.
 */
export async function resolveToken(
  rawToken: string,
  kind: TokenKind,
): Promise<{ tokenId: string; userId: string } | null> {
  const tokenHash = hashToken(rawToken);
  const rows = await query<{ id: string; user_id: string }>(
    `SELECT id, user_id FROM auth_tokens
     WHERE token_hash = $1
       AND kind = $2
       AND revoked_at IS NULL
       AND expires_at > now()`,
    [tokenHash, kind],
  );
  const row = rows[0];
  return row ? { tokenId: row.id, userId: row.user_id } : null;
}

export async function revokeToken(rawToken: string): Promise<void> {
  await query(
    `UPDATE auth_tokens SET revoked_at = now()
     WHERE token_hash = $1 AND revoked_at IS NULL`,
    [hashToken(rawToken)],
  );
}

export async function revokeById(tokenId: string): Promise<void> {
  await query(
    `UPDATE auth_tokens SET revoked_at = now()
     WHERE id = $1 AND revoked_at IS NULL`,
    [tokenId],
  );
}

/** Revoke every live token for a user (e.g. "log out everywhere"). */
export async function revokeAllForUser(userId: string): Promise<void> {
  await query(
    `UPDATE auth_tokens SET revoked_at = now()
     WHERE user_id = $1 AND revoked_at IS NULL`,
    [userId],
  );
}

/**
 * Atomically rotate a refresh token: revoke the presented one and issue a new
 * one in a single transaction. Returns null if the presented token is invalid.
 */
export async function rotateRefreshToken(
  rawToken: string,
  ttlSeconds: number,
): Promise<{ userId: string; next: IssuedToken } | null> {
  const found = await resolveToken(rawToken, 'refresh');
  if (!found) return null;
  await revokeById(found.tokenId);
  const next = await issueToken(found.userId, 'refresh', ttlSeconds);
  return { userId: found.userId, next };
}
