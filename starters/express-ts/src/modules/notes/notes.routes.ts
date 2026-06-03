/**
 * Sample protected resource: "notes", owned by a user.
 *
 * Demonstrates per-object authorization (ownership check) — the #1 API risk:
 * OWASP API1:2023 Broken Object Level Authorization (BOLA/IDOR). Knowing a
 * note's UUID is NOT sufficient to read/delete it; the requester must own it.
 *
 * Authz is enforced in the handler AFTER authentication, fail-closed:
 *   - 404 (not 403) for notes the user doesn't own, so we don't confirm the
 *     existence of other users' resources (avoids resource enumeration).
 *
 * All routes require authentication via `requireAuth` (bearer OR session).
 *
 * CSRF: because these routes also accept the ambient `sid` session cookie, the
 * STATE-CHANGING routes (POST/DELETE) are guarded by `csrfForCookieAuth`, which
 * enforces a CSRF token on the cookie path while letting pure-bearer clients
 * through. GET routes are safe methods (no CSRF needed).
 */
import { Router, type Request, type Response } from 'express';
import { asyncHandler } from '../../utils/asyncHandler';
import { validate } from '../../middleware/validate';
import { requireAuth } from '../../middleware/auth';
import { csrfForCookieAuth } from '../../middleware/csrf';
import { createNoteBody, noteIdParam } from './notes.schema';
import { notes } from '../../db';
import { notFound } from '../../utils/errors';

export const notesRouter = Router();

// Every notes route requires an authenticated principal.
notesRouter.use(requireAuth);

notesRouter.get(
  '/',
  asyncHandler(async (req: Request, res: Response) => {
    // Scoped query: only the caller's notes ever leave the DB layer.
    const list = await notes.listByOwner(req.auth!.userId);
    res.status(200).json({ notes: list });
  }),
);

notesRouter.post(
  '/',
  csrfForCookieAuth, // state-changing + cookie path => CSRF required
  validate({ body: createNoteBody }),
  asyncHandler(async (req: Request, res: Response) => {
    const { title, body } = req.body;
    // Owner is taken from the authenticated principal, NEVER from client input
    // (prevents assigning a note to another user).
    const note = await notes.create(req.auth!.userId, title, body);
    res.status(201).json({ note });
  }),
);

notesRouter.get(
  '/:id',
  validate({ params: noteIdParam }),
  asyncHandler(async (req: Request, res: Response) => {
    const note = await notes.findById(req.params.id);
    // Ownership check: treat not-found and not-owned identically -> 404.
    if (!note || note.ownerId !== req.auth!.userId) {
      throw notFound('Note not found');
    }
    res.status(200).json({ note });
  }),
);

notesRouter.delete(
  '/:id',
  csrfForCookieAuth, // state-changing + cookie path => CSRF required
  validate({ params: noteIdParam }),
  asyncHandler(async (req: Request, res: Response) => {
    const note = await notes.findById(req.params.id);
    if (!note || note.ownerId !== req.auth!.userId) {
      throw notFound('Note not found');
    }
    await notes.delete(note.id);
    res.status(204).end();
  }),
);
