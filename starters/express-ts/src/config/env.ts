/**
 * Environment validation at boot — fail-closed.
 *
 * Defense-in-depth principle: the process must NOT start with a misconfigured
 * or insecure environment. We validate every variable against a strict schema
 * and `process.exit(1)` if anything is missing/weak. No defaults that weaken
 * security are silently applied in production.
 *
 * OWASP A05:2021 Security Misconfiguration — boot-time validation closes the
 * gap where an app starts with empty/placeholder secrets.
 */
import { z } from 'zod';
import * as dotenv from 'dotenv';

// Load .env only in non-production. In production, secrets must come from the
// orchestrator (Docker secrets, k8s, SSM, etc.) — never a committed file.
if (process.env.NODE_ENV !== 'production') {
  dotenv.config();
}

// Minimum entropy for signing secrets. 32 bytes (~256 bits) is the floor.
const MIN_SECRET_LEN = 32;

const secret = (label: string) =>
  z
    .string({ required_error: `${label} is required` })
    .min(MIN_SECRET_LEN, `${label} must be at least ${MIN_SECRET_LEN} chars of high-entropy randomness`)
    // Reject obvious placeholders to fail-closed against copy-pasted .env.example values.
    .refine(
      (v) => !/(change[-_]?me|placeholder|example|secret|password|123456)/i.test(v),
      `${label} looks like a placeholder — generate a real secret (e.g. \`openssl rand -base64 48\`)`,
    );

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),

    // Comma-separated allowlist of exact origins. No wildcards — deny by default.
    CORS_ORIGINS: z
      .string()
      .default('')
      .transform((v) =>
        v
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      ),

    // Cryptographic secrets — distinct keys per purpose (key separation).
    JWT_ACCESS_SECRET: secret('JWT_ACCESS_SECRET'),
    JWT_REFRESH_SECRET: secret('JWT_REFRESH_SECRET'),
    SESSION_SECRET: secret('SESSION_SECRET'),
    CSRF_SECRET: secret('CSRF_SECRET'),

    // Token lifetimes. Access tokens are short-lived; refresh tokens longer.
    // Validate the format at boot (fail-closed): either a bare number of seconds
    // ("3600") or a vercel/ms duration ("15m", "7d", "1h"). A malformed value
    // would otherwise blow up at first token issuance, not at startup.
    ACCESS_TOKEN_TTL: z
      .string()
      .regex(/^(\d+|\d+\s*(ms|s|m|h|d|w|y))$/i, 'ACCESS_TOKEN_TTL must be seconds ("900") or a duration ("15m")')
      .default('15m'),
    REFRESH_TOKEN_TTL: z
      .string()
      .regex(/^(\d+|\d+\s*(ms|s|m|h|d|w|y))$/i, 'REFRESH_TOKEN_TTL must be seconds ("604800") or a duration ("7d")')
      .default('7d'),

    // Database connection string (parameterized queries only downstream).
    DATABASE_URL: z
      .string()
      .url()
      .optional()
      .describe('Postgres connection URL. Optional: starter falls back to an in-memory store.'),

    // Cookie domain/security toggles.
    COOKIE_DOMAIN: z.string().optional(),

    // Trust proxy hops (behind a load balancer/reverse proxy). 0 = trust none.
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),

    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  })
  .superRefine((val, ctx) => {
    // In production, an HTTPS-fronted deployment is assumed; enforce that the
    // operator has thought about CORS rather than shipping an empty allowlist.
    if (val.NODE_ENV === 'production' && val.CORS_ORIGINS.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['CORS_ORIGINS'],
        message:
          'CORS_ORIGINS must list explicit allowed origins in production (deny-by-default). Set it or run a same-origin deployment.',
      });
    }
    // Defense-in-depth: the four secrets must be distinct (no key reuse).
    const secrets = [val.JWT_ACCESS_SECRET, val.JWT_REFRESH_SECRET, val.SESSION_SECRET, val.CSRF_SECRET];
    if (new Set(secrets).size !== secrets.length) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['JWT_ACCESS_SECRET'],
        message: 'Signing secrets must all be distinct (key separation — do not reuse one secret across purposes).',
      });
    }
  });

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  // Print actionable, non-sensitive errors then fail closed. We log only the
  // variable names and messages — never the offending values.
  const issues = parsed.error.issues
    .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
    .join('\n');
  // eslint-disable-next-line no-console
  console.error(`\n[boot] Invalid environment configuration — refusing to start:\n${issues}\n`);
  process.exit(1);
}

export const env = parsed.data;
export type Env = typeof env;

export const isProd = env.NODE_ENV === 'production';
export const isTest = env.NODE_ENV === 'test';
