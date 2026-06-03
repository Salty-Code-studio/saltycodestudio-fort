/**
 * Health + readiness endpoints.
 *
 * /health  : liveness -- cheap, no dependencies, never authenticated. Used by
 *            orchestrators (k8s livenessProbe, load balancers).
 * /ready   : readiness -- verifies the DB is reachable. We expose only
 *            up/down, never connection strings or driver errors.
 *
 * Neither endpoint leaks version/build details by default (avoid handing
 * attackers fingerprinting data). Add a guarded /version if you need it.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { pool } from '../db/pool.js';

export default async function healthRoutes(app: FastifyInstance): Promise<void> {
  app.get('/health', async (_req: FastifyRequest, reply: FastifyReply) => {
    return reply.send({ status: 'ok' });
  });

  app.get('/ready', async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      await pool.query('SELECT 1');
      return reply.send({ status: 'ready' });
    } catch (err) {
      app.log.error({ err }, 'readiness check failed');
      // Generic body; details only in server logs.
      return reply.status(503).send({ status: 'unavailable' });
    }
  });
}
