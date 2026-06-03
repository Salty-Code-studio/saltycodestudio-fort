import { withRoute } from "@/lib/http/handler";
import { json, noContent } from "@/lib/http/respond";
import { parseJsonBody, parseParams } from "@/lib/http/validate";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { requireUser, assertOwnership } from "@/lib/auth/authz";
import { noteIdParamSchema, updateNoteSchema } from "@/lib/schemas";
import { db, type NoteRecord } from "@/lib/db";
import { Errors } from "@/lib/http/errors";

/**
 * /api/notes/[id] — single resource with OWNERSHIP enforcement.
 *
 *   GET    -> read one owned note
 *   PATCH  -> update one owned note
 *   DELETE -> delete one owned note
 *
 * Defense-in-depth authorization (OWASP A01 — Broken Access Control / IDOR):
 *   1. The id is validated as a UUID (parseParams) before touching the data layer.
 *   2. `db.notes.findOwned(id, ownerId)` scopes the lookup to the owner IN THE
 *      QUERY — a non-owner gets `undefined`.
 *   3. We additionally call `assertOwnership` as a redundant explicit check.
 *   4. Not-found and not-owned both return 404, so we never reveal that an id
 *      belongs to someone else (no resource enumeration).
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function toDto(n: NoteRecord) {
  return { id: n.id, title: n.title, body: n.body, createdAt: n.createdAt, updatedAt: n.updatedAt };
}

export const GET = withRoute<{ id: string }>(async (req, { params }) => {
  enforceRateLimit(req, "global", "note");
  const ctx = await requireUser(req);
  const { id } = parseParams(params, noteIdParamSchema);

  const note = db.notes.findOwned(id, ctx.user.id);
  if (!note) throw Errors.notFound();
  assertOwnership(note.ownerId, ctx); // redundant by design (defense-in-depth)

  return json({ note: toDto(note) }, req);
});

export const PATCH = withRoute<{ id: string }>(async (req, { params }) => {
  enforceRateLimit(req, "global", "note");
  const ctx = await requireUser(req);
  const { id } = parseParams(params, noteIdParamSchema);

  const existing = db.notes.findOwned(id, ctx.user.id);
  if (!existing) throw Errors.notFound();
  assertOwnership(existing.ownerId, ctx);

  const patch = await parseJsonBody(req, updateNoteSchema);
  const updated = db.notes.update({
    ...existing,
    title: patch.title ?? existing.title,
    body: patch.body ?? existing.body,
    updatedAt: new Date().toISOString(),
  });

  return json({ note: toDto(updated) }, req);
});

export const DELETE = withRoute<{ id: string }>(async (req, { params }) => {
  enforceRateLimit(req, "global", "note");
  const ctx = await requireUser(req);
  const { id } = parseParams(params, noteIdParamSchema);

  // deleteOwned is itself owner-scoped; returns false if missing or not owned.
  const removed = db.notes.deleteOwned(id, ctx.user.id);
  if (!removed) throw Errors.notFound();

  return noContent(req);
});
