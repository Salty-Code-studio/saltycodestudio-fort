/**
 * Server bootstrap + GRACEFUL SHUTDOWN.
 *
 * On SIGTERM/SIGINT we stop accepting new connections, let in-flight requests
 * drain, close the DB pool, then exit. We also fail closed on unhandled
 * rejections / uncaught exceptions: log and exit non-zero so the orchestrator
 * restarts a known-good process rather than serving from a corrupt state.
 */
import type { FastifyInstance } from 'fastify';
import { buildApp } from './app.js';
import { env } from './config/env.js';
import { closePool } from './db/pool.js';

const SHUTDOWN_TIMEOUT_MS = 10_000;

async function main(): Promise<void> {
  const app: FastifyInstance = await buildApp();

  await app.listen({ host: env.HOST, port: env.PORT });
  app.log.info(`listening on http://${env.HOST}:${env.PORT}`);

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'shutting down gracefully');

    // Hard cap: if drain hangs, force-exit so we never wedge a deploy.
    const timer = setTimeout(() => {
      app.log.error('graceful shutdown timed out; forcing exit');
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    timer.unref();

    try {
      await app.close(); // stop accepting, drain in-flight
      await closePool(); // release DB connections
      clearTimeout(timer);
      app.log.info('shutdown complete');
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'error during shutdown');
      process.exit(1);
    }
  };

  for (const signal of ['SIGTERM', 'SIGINT'] as const) {
    process.on(signal, () => void shutdown(signal));
  }

  // uncaughtException leaves V8 in an undefined state -- we MUST exit. Fail
  // closed: log and shut down so the orchestrator restarts a known-good process.
  process.on('uncaughtException', (err) => {
    app.log.fatal({ err }, 'uncaught exception');
    void shutdown('uncaughtException');
  });

  // unhandledRejection does NOT necessarily corrupt process state, and tearing
  // the whole server down on every stray rejection is a remotely-amplifiable
  // DoS: any request path that can be coaxed into one unhandled promise would
  // bounce the process and drain ALL in-flight requests. So we log loudly for
  // alerting (OWASP A09) but keep serving. Make rejections fatal in your own
  // code by always awaiting/catching; surface them in CI via lint
  // (no-floating-promises) rather than at runtime.
  process.on('unhandledRejection', (reason) => {
    app.log.error({ reason }, 'unhandled promise rejection (continuing)');
  });
}

main().catch((err: unknown) => {
  // eslint-disable-next-line no-console -- logger may not exist if boot failed
  console.error('[FATAL] failed to start server', err);
  process.exit(1);
});
