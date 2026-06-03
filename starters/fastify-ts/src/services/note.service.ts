/**
 * Notes: the sample OWNED resource used to demonstrate authorization.
 *
 * OWASP A01:2021 Broken Access Control / IDOR: every read & write is scoped by
 * `owner_id` IN THE QUERY. We never fetch-by-id-then-compare-in-app as the only
 * control; the WHERE clause enforces ownership at the data layer (deny by
 * default). Admins get an explicit, separate path.
 */
import { query } from '../db/pool.js';

export interface Note {
  id: string;
  owner_id: string;
  title: string;
  body: string;
  created_at: string;
}

export async function createNote(
  ownerId: string,
  title: string,
  body: string,
): Promise<Note> {
  const rows = await query<Note>(
    `INSERT INTO notes (owner_id, title, body)
     VALUES ($1, $2, $3)
     RETURNING id, owner_id, title, body, created_at`,
    [ownerId, title, body],
  );
  return rows[0]!;
}

export async function listOwnNotes(ownerId: string): Promise<Note[]> {
  return query<Note>(
    `SELECT id, owner_id, title, body, created_at
     FROM notes WHERE owner_id = $1
     ORDER BY created_at DESC`,
    [ownerId],
  );
}

/**
 * Fetch a single note ONLY if it belongs to `ownerId`. Returns null otherwise
 * -- callers map null to 404 so existence isn't leaked to non-owners.
 */
export async function getOwnNote(
  ownerId: string,
  noteId: string,
): Promise<Note | null> {
  const rows = await query<Note>(
    `SELECT id, owner_id, title, body, created_at
     FROM notes WHERE id = $1 AND owner_id = $2`,
    [noteId, ownerId],
  );
  return rows[0] ?? null;
}

/** Delete scoped by owner. Returns true if a row was actually removed. */
export async function deleteOwnNote(
  ownerId: string,
  noteId: string,
): Promise<boolean> {
  const rows = await query<{ id: string }>(
    `DELETE FROM notes WHERE id = $1 AND owner_id = $2 RETURNING id`,
    [noteId, ownerId],
  );
  return rows.length > 0;
}

/** Admin-only: fetch any note regardless of owner. */
export async function getNoteAsAdmin(noteId: string): Promise<Note | null> {
  const rows = await query<Note>(
    `SELECT id, owner_id, title, body, created_at FROM notes WHERE id = $1`,
    [noteId],
  );
  return rows[0] ?? null;
}
