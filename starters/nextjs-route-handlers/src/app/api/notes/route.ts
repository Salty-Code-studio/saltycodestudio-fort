import { withRoute } from "@/lib/http/handler";
import { json } from "@/lib/http/respond";
import { parseJsonBody } from "@/lib/http/validate";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { requireUser } from "@/lib/auth/authz";
import { createNoteSchema } from "@/lib/schemas";
import { db, type NoteRecord } from "@/lib/db";

/**
 * /api/notes — collection.
 *
 *   GET  -> list notes OWNED BY the authenticated user only.
 *   POST -> create a note owned by the authenticated user.
 *
 * Authorization model: every query is scoped by `ctx.user.id`, so a user can
 * never see or create resources outside their own scope (OWASP A01 — Broken
 * Access Control). Works with EITHER auth method (Bearer JWT or session cookie);
 * CSRF is enforced inside requireUser() for the cookie path on POST.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function toDto(n: NoteRecord) {
  return { id: n.id, title: n.title, body: n.body, createdAt: n.createdAt, updatedAt: n.updatedAt };
}

export const GET = withRoute(async (req) => {
  enforceRateLimit(req, "global", "notes");
  const ctx = await requireUser(req);
  const notes = db.notes.listByOwner(ctx.user.id).map(toDto);
  return json({ notes }, req);
});

export const POST = withRoute(async (req) => {
  enforceRateLimit(req, "global", "notes");
  const ctx = await requireUser(req);

  const input = await parseJsonBody(req, createNoteSchema);
  const now = new Date().toISOString();
  const note = db.notes.create({
    id: crypto.randomUUID(),
    ownerId: ctx.user.id, // ownership is set from the authenticated identity, NOT the body
    title: input.title,
    body: input.body,
    createdAt: now,
    updatedAt: now,
  });

  return json({ note: toDto(note) }, req, { status: 201 });
});
