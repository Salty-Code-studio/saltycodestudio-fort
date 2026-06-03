/**
 * secrets-management.ts — saltycodestudio-fort
 * ---------------------------------------------------------------------------
 * Hardened secrets/config handling for Node/TypeScript.
 *
 * Works in: framework-agnostic. Call `loadConfig()` once at process start,
 *           before you build your Express app / Fastify server / Next.js
 *           server. Use the `SecretProvider` to fetch rotating secrets at
 *           runtime from a secret manager.
 *
 * What this gives you (see ./README.md and ../../PRINCIPLES.md):
 *   - Validate at boot : ALL config is parsed against a strict zod schema at
 *                        startup. Missing / malformed / placeholder values make
 *                        the process REFUSE TO START (fail closed). The config
 *                        store is an untrusted input until proven valid.
 *   - No hardcoding    : every secret comes from process.env or a secret
 *                        manager at runtime. There are zero secret literals
 *                        here. Insecure default fallbacks are rejected in prod.
 *   - Secret manager   : `SecretProvider` abstracts AWS Secrets Manager / GCP
 *                        Secret Manager / Vault. An env provider is included
 *                        for local dev; an AWS reference impl is included for
 *                        prod. Swap freely.
 *   - Rotation-aware   : secrets are cached with a short TTL and re-fetched, so
 *                        a rotation in the manager propagates WITHOUT a redeploy.
 *   - Least privilege  : the provider fetches only the named secret it needs;
 *                        give each service its own narrowly-scoped IAM role.
 *   - Safe in memory   : `redact()` keeps secrets out of logs/errors;
 *                        `safeEqual()` compares tokens in constant time.
 *
 * Mitigates (OWASP / CWE):
 *   - A05:2021 Security Misconfiguration (no default/empty creds, fail closed)
 *   - A07:2021 Identification and Authentication Failures (no weak/shared creds)
 *   - A02:2021 Cryptographic Failures (no hardcoded keys; rotation supported)
 *   - A04:2021 Insecure Design (rotation + least privilege by design)
 *   - CWE-798 Hard-coded Credentials / CWE-321 Hard-coded Crypto Key
 *   - CWE-532 Sensitive Info in Logs (redaction)
 *
 * Dependencies:
 *   npm i zod
 *   npm i @aws-sdk/client-secrets-manager   # only if you use AwsSecretsProvider
 *
 * Config / secrets come from the environment or a secret manager — NEVER source:
 *   NODE_ENV=production
 *   DATABASE_URL=postgres://user:pass@host:5432/db   (use sslmode=require)
 *   JWT_SIGNING_KEY=<>=32 random bytes, base64/hex>  (or fetched from manager)
 *   SECRET_PROVIDER=env | aws
 *   AWS_REGION=eu-west-1                             (for the aws provider)
 *
 * Keep a `.env.example` with DUMMY values in git; keep real `.env` OUT of git
 * (this repo's .gitignore already ignores .env / .env.* and keeps .env.example).
 *
 * NOTE: This raises the bar. It is not "unhackable." Pair with secret scanning
 * (gitleaks/trufflehog) pre-commit and in CI, least-privilege IAM, automated
 * rotation, environment separation, and monitoring on secret access.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

/* ===========================================================================
 * 1) BOOT-TIME CONFIG VALIDATION (fail closed)
 * ===========================================================================
 * Define a single schema for everything the app needs. Parse it ONCE at
 * startup. If anything is missing/malformed, the app must not start.
 *
 * `validate-at-the-trust-boundary`: env/secret-store input is untrusted until
 * it passes this schema.
 */

const isProd = (): boolean => process.env.NODE_ENV === 'production';

/**
 * Values we refuse to accept for any secret — common dev placeholders that
 * sometimes survive into production. Comparison is case-insensitive.
 */
const PLACEHOLDER_VALUES = new Set([
  'changeme',
  'change-me',
  'secret',
  'password',
  'placeholder',
  'your-key-here',
  'your-secret-here',
  'todo',
  'xxx',
  'xxxx',
  'example',
  'test',
  'dev-secret',
  'undefined',
  'null',
]);

/**
 * A reusable schema for a "real" secret string:
 *   - non-empty after trimming
 *   - meets a minimum length (entropy floor for keys)
 *   - is not an obvious placeholder
 * `minLen` defaults to 32, appropriate for signing/encryption keys; relax it
 * for non-key secrets (e.g. a short API token) where the provider mandates it.
 */
const secretString = (minLen = 32) =>
  z
    .string()
    .trim()
    .min(1, 'must not be empty')
    .refine((v) => !PLACEHOLDER_VALUES.has(v.toLowerCase()), {
      message: 'looks like a placeholder/default value — set a real secret',
    })
    .refine((v) => v.length >= minLen, {
      message: `must be at least ${minLen} characters (use a high-entropy value)`,
    });

/**
 * The application config schema. Extend this with whatever your app needs.
 * Note: we never define DEFAULT secret values here — defaults for secrets are
 * backdoors. Defaults are only for genuinely non-sensitive operational knobs.
 */
const ConfigSchema = z.object({
  // Operational (non-secret) — defaults are fine here.
  nodeEnv: z.enum(['development', 'test', 'production']).default('development'),
  port: z.coerce.number().int().min(1).max(65535).default(3000),
  logLevel: z.enum(['debug', 'info', 'warn', 'error']).default('info'),

  // Which secret backend to use. Default to env for local dev; require a real
  // manager in production (enforced by the superRefine below).
  secretProvider: z.enum(['env', 'aws']).default('env'),
  awsRegion: z.string().trim().optional(),

  // Secrets — no defaults, validated as real secrets.
  databaseUrl: z
    .string()
    .trim()
    .url('must be a valid connection URL')
    .refine((v) => /^postgres(ql)?:\/\//.test(v), {
      message: 'expected a postgres:// connection URL',
    }),
  // A signing key needs real entropy.
  jwtSigningKey: secretString(32),
});

export type AppConfig = Readonly<z.infer<typeof ConfigSchema>>;

/**
 * Load + validate config once, at boot. Throws (fail closed) on any problem.
 *
 * IMPORTANT: the error message lists WHICH keys failed and WHY, but never the
 * offending value — we don't want to leak a secret into a crash log/CI output.
 */
let cachedConfig: AppConfig | null = null;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  if (cachedConfig) return cachedConfig;

  const parsed = ConfigSchema.safeParse({
    nodeEnv: env.NODE_ENV,
    port: env.PORT,
    logLevel: env.LOG_LEVEL,
    secretProvider: env.SECRET_PROVIDER,
    awsRegion: env.AWS_REGION,
    databaseUrl: env.DATABASE_URL,
    jwtSigningKey: env.JWT_SIGNING_KEY,
  });

  if (!parsed.success) {
    // Flatten to "<path>: <message>" lines. zod messages are about shape, not
    // value, so this is safe to print. Never include the raw input value.
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    throw new Error(
      `Invalid configuration — refusing to start (fail closed):\n${issues}`,
    );
  }

  const cfg = parsed.data;

  // Cross-field production hardening: a god-mode env file is fine in dev, but
  // production must use a real manager and must not be in the default port-only
  // posture without explicit secrets present (already enforced by schema).
  if (cfg.nodeEnv === 'production') {
    if (cfg.secretProvider === 'env') {
      // Permitted only if you have deliberately chosen env injection from a
      // trusted orchestrator (e.g. ECS task secrets). Make it an explicit,
      // logged choice rather than a silent default.
      // Flip this to `throw` if your policy mandates a manager in prod.
      // eslint-disable-next-line no-console
      console.warn(
        '[config] SECRET_PROVIDER=env in production — ensure values are injected ' +
          'by a trusted orchestrator from a secret manager, not a committed file.',
      );
    }
    if (cfg.secretProvider === 'aws' && !cfg.awsRegion) {
      throw new Error(
        'Invalid configuration — refusing to start: AWS_REGION is required when SECRET_PROVIDER=aws.',
      );
    }
  }

  cachedConfig = Object.freeze(cfg);
  return cachedConfig;
}

/* ===========================================================================
 * 2) SECRET PROVIDER (pluggable secret manager / KMS access)
 * ===========================================================================
 * Abstraction so the app code never cares WHERE a secret comes from. Provide
 * the appropriate impl at boot based on config.secretProvider.
 *
 * Rotation: `getSecret` caches with a short TTL, so when you rotate a secret in
 * the manager, running instances pick up the new value within `ttlMs` — no
 * redeploy required. `getSecret(name, { forceRefresh: true })` busts the cache.
 */

export interface SecretProvider {
  /** Fetch a single named secret value. Throws (fail closed) if unavailable. */
  getSecret(name: string, opts?: { forceRefresh?: boolean }): Promise<string>;
}

interface CacheEntry {
  value: string;
  fetchedAt: number;
}

/** Wraps any provider with a short-TTL in-memory cache for rotation awareness. */
export class CachingSecretProvider implements SecretProvider {
  private readonly cache = new Map<string, CacheEntry>();

  constructor(
    private readonly inner: SecretProvider,
    private readonly ttlMs = 5 * 60_000, // 5 minutes: short enough for rotation.
  ) {}

  async getSecret(
    name: string,
    opts: { forceRefresh?: boolean } = {},
  ): Promise<string> {
    const now = Date.now();
    const hit = this.cache.get(name);
    if (!opts.forceRefresh && hit && now - hit.fetchedAt < this.ttlMs) {
      return hit.value;
    }
    const value = await this.inner.getSecret(name, opts);
    this.cache.set(name, { value, fetchedAt: now });
    return value;
  }
}

/**
 * Environment-backed provider. Appropriate for LOCAL DEVELOPMENT, or for
 * production only when a trusted orchestrator injects the values from a real
 * manager (e.g. ECS/K8s secret mounts). Never reads from a committed file.
 *
 * Maps a logical secret name to an env var via a whitelist so an attacker who
 * controls `name` cannot read arbitrary environment variables (deny by default).
 */
export class EnvSecretProvider implements SecretProvider {
  constructor(
    private readonly mapping: Readonly<Record<string, string>>,
    private readonly env: NodeJS.ProcessEnv = process.env,
  ) {}

  async getSecret(name: string): Promise<string> {
    const envVar = this.mapping[name];
    if (!envVar) {
      // Deny-by-default: only explicitly-mapped names are allowed.
      throw new Error(`Unknown secret "${name}" (not in env mapping).`);
    }
    const raw = this.env[envVar];
    const value = secretString(1).safeParse(raw);
    if (!value.success) {
      // Fail closed: do not return undefined/empty/placeholder secrets.
      throw new Error(
        `Secret "${name}" (env ${envVar}) is missing or invalid: ` +
          value.error.issues.map((i) => i.message).join(', '),
      );
    }
    return value.data;
  }
}

/**
 * AWS Secrets Manager reference implementation.
 *
 * Least privilege: the IAM role for this process should grant
 * `secretsmanager:GetSecretValue` on ONLY the specific secret ARNs this service
 * needs — not "*". Use a separate role per service/environment.
 *
 * The import is dynamic so the AWS SDK is only required when this provider is
 * actually used (keeps it optional for env-only deployments).
 */
export class AwsSecretsProvider implements SecretProvider {
  constructor(private readonly region: string) {}

  async getSecret(name: string): Promise<string> {
    // Dynamic import keeps @aws-sdk optional for non-AWS deployments.
    const { SecretsManagerClient, GetSecretValueCommand } = await import(
      '@aws-sdk/client-secrets-manager'
    );
    const client = new SecretsManagerClient({ region: this.region });
    // Request the current version explicitly; during rotation, AWS keeps both
    // AWSCURRENT and AWSPENDING so you can stage a zero-downtime switchover.
    const out = await client.send(
      new GetSecretValueCommand({ SecretId: name, VersionStage: 'AWSCURRENT' }),
    );
    const value = out.SecretString;
    if (!value) {
      // We do not handle binary secrets here; fail closed on anything else.
      throw new Error(`Secret "${name}" has no string value in Secrets Manager.`);
    }
    return value;
  }
}

/** Build the configured provider, wrapped in the rotation-aware cache. */
export function buildSecretProvider(cfg: AppConfig): SecretProvider {
  let inner: SecretProvider;
  switch (cfg.secretProvider) {
    case 'aws':
      if (!cfg.awsRegion) {
        throw new Error('AWS_REGION is required for the AWS secret provider.');
      }
      inner = new AwsSecretsProvider(cfg.awsRegion);
      break;
    case 'env':
    default:
      // Map only the logical secrets this service is allowed to read.
      inner = new EnvSecretProvider({
        'app/jwt-signing-key': 'JWT_SIGNING_KEY',
        'app/database-url': 'DATABASE_URL',
      });
      break;
  }
  return new CachingSecretProvider(inner);
}

/* ===========================================================================
 * 3) SAFE-IN-MEMORY HELPERS (don't leak secrets; compare in constant time)
 * ===========================================================================
 */

/**
 * Redact a secret for logging/telemetry. Shows only a short prefix and a hash
 * fingerprint so you can correlate "which key" without ever logging the value.
 * Use this everywhere a secret might otherwise hit a log/error/trace (CWE-532).
 */
export function redact(secret: string | undefined | null): string {
  if (!secret) return '<empty>';
  const fingerprint = createHash('sha256')
    .update(secret)
    .digest('hex')
    .slice(0, 8);
  const prefix = secret.slice(0, 2);
  return `${prefix}***<sha256:${fingerprint}> (len=${secret.length})`;
}

/**
 * Strip secret-looking fields from an object before logging it. Pair with your
 * logger's serializers. This is a defense-in-depth backstop, not a license to
 * log config objects.
 */
const SENSITIVE_KEY = /pass|secret|token|key|auth|cred|cookie|session|signature/i;
export function redactObject<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_KEY.test(k)) {
      out[k] = typeof v === 'string' ? redact(v) : '<redacted>';
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = redactObject(v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Constant-time string comparison for secret/token/signature equality.
 * Prevents timing side channels that `===` leaks (length + content). We hash
 * both inputs to fixed-length digests first so length differences don't
 * short-circuit and leak (timingSafeEqual throws on unequal lengths).
 */
export function safeEqual(a: string, b: string): boolean {
  const ha = createHash('sha256').update(a).digest();
  const hb = createHash('sha256').update(b).digest();
  return timingSafeEqual(ha, hb);
}

/* ===========================================================================
 * 4) USAGE (illustrative — do not run as-is)
 * ===========================================================================
 *
 *   // --- at process start, BEFORE building the server ---
 *   const config = loadConfig();              // throws & exits if misconfigured
 *   const secrets = buildSecretProvider(config);
 *
 *   // --- fetch a rotating secret at runtime (cached, rotation-aware) ---
 *   const signingKey = await secrets.getSecret('app/jwt-signing-key');
 *
 *   // --- verify an inbound webhook signature in constant time ---
 *   app.post('/webhooks/stripe', (req, res) => {
 *     const expected = computeHmac(req.rawBody, webhookSecret);
 *     if (!safeEqual(req.header('Stripe-Signature') ?? '', expected)) {
 *       return res.status(400).send('invalid signature'); // fail closed
 *     }
 *     // ...handle event...
 *   });
 *
 *   // --- log safely ---
 *   logger.info({ db: redact(config.databaseUrl) }, 'connecting');
 *   logger.debug(redactObject(config), 'effective config');
 *
 * Fastify: call loadConfig()/buildSecretProvider() before fastify(), pass via
 *          fastify.decorate('secrets', secrets).
 * Next.js: call loadConfig() in an instrumentation hook / server entry; only
 *          ever expose NON-secret values to the client (never NEXT_PUBLIC_*
 *          for real secrets).
 */
