/**
 * Structured logging with secret redaction.
 *
 * OWASP A09:2021 Security Logging and Monitoring Failures — we log structured
 * events but NEVER log credentials, tokens, cookies, or PII payloads. Pino's
 * `redact` strips known sensitive paths before serialization (fail-closed: even
 * if a dev accidentally logs `req.headers`, the auth/cookie values are masked).
 */
import { pino } from 'pino';
import { env, isProd } from './env';

export const logger = pino({
  level: env.LOG_LEVEL,
  // Pretty output is intentionally NOT enabled by default — structured JSON is
  // what log aggregators ingest. In dev you can pipe through `pino-pretty`.
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'res.headers["set-cookie"]',
      'password',
      'newPassword',
      'token',
      'accessToken',
      'refreshToken',
      'authorization',
      '*.password',
      '*.token',
      'req.body.password',
      'req.body.newPassword',
    ],
    censor: '[REDACTED]',
  },
  base: {
    service: 'fort-express-ts',
    env: env.NODE_ENV,
  },
  // In production, keep timestamps in ISO for aggregation.
  timestamp: pino.stdTimeFunctions.isoTime,
  // Never serialize raw error objects with internal stack to "msg"; pino's
  // std serializer keeps stacks in a dedicated field we can drop downstream.
  serializers: {
    err: pino.stdSerializers.err,
  },
});

if (!isProd) {
  logger.debug('Logger initialized in non-production mode');
}
