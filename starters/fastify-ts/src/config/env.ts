/**
 * Environment schema validation -- runs at boot, FAILS CLOSED.
 *
 * OWASP ASVS V14.1 (Build) / A05:2021 Security Misconfiguration:
 * Validate all configuration at startup. If the process cannot prove it is
 * configured safely, it must refuse to start rather than run in an unknown
 * state. We never fall back to insecure defaults for secrets.
 */
import { z } from 'zod';

const isProd = process.env.NODE_ENV === 'production';

/**
 * A secret must be long enough to resist brute force (>= 32 chars) AND must not
 * be one of the public placeholders shipped in .env.example. Booting with a
 * committed placeholder secret means anyone can forge tokens / sign cookies, so
 * we fail closed on it -- in every environment, not just production.
 */
const secret = z
  .string()
  .min(32, 'secret must be at least 32 characters')
  .refine(
    (v) => !/CHANGE_ME|placeholder/i.test(v),
    'secret looks like a .env.example placeholder -- generate a real random value',
  );

/** Parse a comma-separated allowlist into a trimmed, de-duped array. */
const csvOrigins = z
  .string()
  .default('')
  .transform((raw) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0),
  )
  .pipe(z.array(z.string().url('CORS origin must be a valid URL')));

const numeric = (def: number) =>
  z.coerce.number().int().positive().default(def);

const EnvSchema = z
  .object({
    NODE_ENV: z
      .enum(['development', 'test', 'production'])
      .default('development'),
    HOST: z.string().min(1).default('127.0.0.1'),
    PORT: numeric(3000),
    LOG_LEVEL: z
      .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace'])
      .default('info'),

    CORS_ALLOWED_ORIGINS: csvOrigins,
    // Optional. When UNSET we emit host-only cookies (no Domain attribute),
    // which is the safest default: the cookie is not shared with any subdomain,
    // so a less-trusted or taken-over subdomain cannot read or clobber it. Only
    // set this if you deliberately need to share the cookie across subdomains.
    COOKIE_DOMAIN: z
      .string()
      .optional()
      .transform((v) => {
        const t = v?.trim();
        return t === undefined || t.length === 0 ? undefined : t;
      }),

    DATABASE_URL: z.string().url(),
    DATABASE_SSL: z
      .enum(['true', 'false'])
      .default('false')
      .transform((v) => v === 'true'),

    JWT_ACCESS_SECRET: secret,
    JWT_REFRESH_SECRET: secret,
    JWT_ACCESS_TTL: numeric(900),
    JWT_REFRESH_TTL: numeric(1_209_600),
    JWT_ISSUER: z.string().min(1).default('fastify-ts-fort'),
    JWT_AUDIENCE: z.string().min(1).default('fastify-ts-fort-clients'),

    COOKIE_SECRET: secret,
    SESSION_TTL: numeric(86_400),

    RATE_LIMIT_GLOBAL_MAX: numeric(300),
    RATE_LIMIT_WINDOW: numeric(60_000),
    RATE_LIMIT_AUTH_MAX: numeric(5),
    RATE_LIMIT_AUTH_WINDOW: numeric(60_000),

    BODY_LIMIT_BYTES: numeric(1_048_576),
  })
  // Defense-in-depth: refuse to reuse the same secret across token types or
  // between JWT and cookie signing. Secret reuse turns one leak into many.
  .refine((e) => e.JWT_ACCESS_SECRET !== e.JWT_REFRESH_SECRET, {
    message: 'JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must differ',
    path: ['JWT_REFRESH_SECRET'],
  })
  .refine((e) => e.COOKIE_SECRET !== e.JWT_ACCESS_SECRET, {
    message: 'COOKIE_SECRET must not equal JWT_ACCESS_SECRET',
    path: ['COOKIE_SECRET'],
  })
  // In production, require TLS to the database. Fail closed on plaintext DB.
  .refine((e) => !(e.NODE_ENV === 'production' && !e.DATABASE_SSL), {
    message: 'DATABASE_SSL must be true in production',
    path: ['DATABASE_SSL'],
  })
  // In production a CORS allowlist must be explicit. No browser origins is a
  // safe default; "*" is never accepted (schema validates each as a URL).
  .refine(
    (e) => !(isProd && e.CORS_ALLOWED_ORIGINS.includes('*')),
    {
      message: 'Wildcard CORS origin is not permitted',
      path: ['CORS_ALLOWED_ORIGINS'],
    },
  );

export type Env = z.infer<typeof EnvSchema>;

/**
 * Parse and freeze the environment ONCE. Throws (and we let the process exit)
 * if anything is missing/invalid. We print field paths but NEVER secret values.
 */
function loadEnv(): Env {
  const parsed = EnvSchema.safeParse(process.env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    // eslint-disable-next-line no-console -- logger not yet constructed at boot
    console.error(
      `\n[FATAL] Invalid environment configuration:\n${issues}\n` +
        `Refusing to start. See .env.example.\n`,
    );
    process.exit(1);
  }
  return Object.freeze(parsed.data);
}

export const env: Env = loadEnv();
export const IS_PRODUCTION = env.NODE_ENV === 'production';
