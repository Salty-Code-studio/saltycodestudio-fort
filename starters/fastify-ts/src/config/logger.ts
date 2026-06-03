/**
 * Structured logging config (pino).
 *
 * OWASP A09:2021 Security Logging & Monitoring Failures + A04 (sensitive data):
 * - Logs are structured (JSON) for ingestion.
 * - We REDACT known-sensitive fields so secrets/tokens/passwords never land in
 *   logs. Redaction is allow-by-omission: anything in `redact` is censored.
 * - Never log full request bodies of auth routes.
 */
import type { FastifyServerOptions } from 'fastify';
import { env, IS_PRODUCTION } from './env.js';

/** The object form of Fastify's `logger` option (pino options). */
type LoggerObjectOptions = Exclude<
  FastifyServerOptions['logger'],
  boolean | undefined
>;

const redactPaths = [
  // headers
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-csrf-token"]',
  'res.headers["set-cookie"]',
  // bodies (whole-object censor for known secret-bearing fields)
  'req.body.password',
  'req.body.currentPassword',
  'req.body.newPassword',
  'req.body.token',
  'req.body.refreshToken',
  '*.password',
  '*.refreshToken',
  '*.accessToken',
  '*.secret',
];

export const loggerOptions: LoggerObjectOptions = {
  level: env.LOG_LEVEL,
  redact: {
    paths: redactPaths,
    censor: '[REDACTED]',
  },
  // Avoid logging the full request object; pick only safe fields.
  serializers: {
    req(req) {
      return {
        method: req.method,
        url: req.url,
        // remoteAddress can be PII; keep it but be aware in your jurisdiction.
        remoteAddress: req.ip,
      };
    },
    res(res) {
      return { statusCode: res.statusCode };
    },
  },
  ...(IS_PRODUCTION
    ? {}
    : {
        transport: {
          target: 'pino-pretty',
          options: { translateTime: 'HH:MM:ss Z', ignore: 'pid,hostname' },
        },
      }),
};
