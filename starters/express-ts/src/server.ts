/**
 * Process entrypoint: boot, listen, and shut down gracefully.
 *
 * Graceful shutdown closes the HTTP server (stop accepting new connections,
 * drain in-flight requests) then releases resources (DB pool) before exiting.
 * A hard timeout fail-closes if draining hangs. We also trap uncaught
 * exceptions / unhandled rejections — log them and exit non-zero so an
 * orchestrator restarts a process in an unknown state (fail-closed).
 *
 * Importing './config/env' first runs boot-time validation; if the env is
 * invalid the process exits before anything else loads.
 */
import { env } from './config/env'; // side-effect: validates env, may exit(1)
import { createApp } from './app';
import { logger } from './config/logger';
import { closeDb } from './db';
import type { Server } from 'node:http';

const app = createApp();

const server: Server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, 'fort-express-ts listening');
});

// Bound how long a single socket can stay idle / how long headers may take —
// blunts slowloris-style resource exhaustion.
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
server.requestTimeout = 30_000;

let shuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, 'Shutting down gracefully');

  // Force-exit if graceful drain takes too long.
  const forceTimer = setTimeout(() => {
    logger.error('Graceful shutdown timed out — forcing exit');
    process.exit(1);
  }, 10_000);
  forceTimer.unref();

  server.close(async (err) => {
    if (err) {
      logger.error({ err }, 'Error closing HTTP server');
    }
    try {
      await closeDb();
    } catch (dbErr) {
      logger.error({ err: dbErr }, 'Error closing database');
    }
    clearTimeout(forceTimer);
    logger.info('Shutdown complete');
    process.exit(err ? 1 : 0);
  });
}

process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('SIGINT', () => void shutdown('SIGINT'));

// Fail-closed on programming errors: log and exit; let the supervisor restart.
process.on('uncaughtException', (err) => {
  logger.fatal({ err }, 'Uncaught exception — exiting');
  process.exit(1);
});
process.on('unhandledRejection', (reason) => {
  logger.fatal({ err: reason }, 'Unhandled promise rejection — exiting');
  process.exit(1);
});
