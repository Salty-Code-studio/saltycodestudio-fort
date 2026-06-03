/**
 * Protected sample resource: /notes. Demonstrates authentication +
 * OWNERSHIP-based authorization (OWASP A01:2021 Broken Access Control / IDOR).
 *
 * Rules:
 *   - All routes require authentication (`requireAuth`) -- JWT or session.
 *   - Reads/writes are scoped to req.principal.userId AT THE QUERY LEVEL.
 *   - A non-owner gets 404 (not 403) for a single note so we don't leak that
 *     the id exists. Admins have an explicit elevated read path.
 *   - Mutating routes also require CSRF when called via the cookie path. We
 *     apply csrfProtection only when the principal authenticated via session,
 *     since Bearer/JWT requests are not cookie-based.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { Errors } from '../lib/errors.js';
import {
  createNote,
  deleteOwnNote,
  getNoteAsAdmin,
  getOwnNote,
  listOwnNotes,
} from '../services/note.service.js';
import { createNoteBody, idParam } from './schemas.js';

export default async function notesRoutes(app: FastifyInstance): Promise<void> {
  // Every route in this scope requires a verified principal.
  app.addHook('preHandler', app.requireAuth);

  /**
   * Conditional CSRF: enforce only for cookie/session-authenticated mutations.
   * Bearer requests carry no ambient cookie credential, so CSRF does not apply.
   */
  const csrfIfSession = async (
    req: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> => {
    if (req.principal?.via === 'session') {
      await app.csrfProtection(req, reply);
    }
  };

  // GET /notes -- list the caller's own notes only.
  app.get('/', async (req: FastifyRequest, reply: FastifyReply) => {
    const principal = req.principal!; // guaranteed by requireAuth
    const notes = await listOwnNotes(principal.userId);
    return reply.send({ notes });
  });

  // POST /notes -- create a note owned by the caller.
  app.post(
    '/',
    { preHandler: csrfIfSession },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal!;
      const { title, body } = createNoteBody.parse(req.body);
      const note = await createNote(principal.userId, title, body);
      return reply.status(201).send({ note });
    },
  );

  // GET /notes/:id -- owner-only read; admins may read any note.
  app.get('/:id', async (req: FastifyRequest, reply: FastifyReply) => {
    const principal = req.principal!;
    const { id } = idParam.parse(req.params);

    const note =
      principal.role === 'admin'
        ? await getNoteAsAdmin(id)
        : await getOwnNote(principal.userId, id);

    // 404 (not 403) for non-owners: do not reveal existence of others' rows.
    if (!note) throw Errors.notFound();
    return reply.send({ note });
  });

  // DELETE /notes/:id -- owner-only delete (admins are NOT given delete here
  // by default; least privilege -- grant explicitly if your model needs it).
  app.delete(
    '/:id',
    { preHandler: csrfIfSession },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal!;
      const { id } = idParam.parse(req.params);
      const removed = await deleteOwnNote(principal.userId, id);
      if (!removed) throw Errors.notFound();
      return reply.status(204).send();
    },
  );
}
