/**
 * rate-limiting.ts — saltycodestudio-fort
 * ---------------------------------------------------------------------------
 * Hardened, distributed (Redis) TOKEN-BUCKET rate limiter for Node/TypeScript.
 *
 * Works as:
 *   - a framework-agnostic core      -> `RateLimiter.consume(...)`
 *   - Express/Connect middleware     -> `rateLimit(...)`
 *   - usable inside Fastify hooks and Next.js route handlers via the core API.
 *
 * Security posture (see ./README.md and ../../PRINCIPLES.md):
 *   - Defense-in-depth : this is the APPLICATION layer; keep a WAF/CDN/gateway
 *                        limit in front of it. This is not your only control.
 *   - Distributed      : counters live in Redis so the limit is GLOBAL across
 *                        every instance/pod, not per-process.
 *   - Atomic           : the check-and-decrement runs in a single Redis Lua
 *                        script -> no TOCTOU race lets concurrent requests
 *                        slip past the limit.
 *   - Fail closed      : if Redis is unreachable, sensitive routes DENY. Only
 *                        explicitly-opted-in low-risk routes may fail open.
 *   - Never trust input: client IP is derived from a CONFIGURED trusted proxy,
 *                        never from a raw, forgeable X-Forwarded-For value.
 *   - Multi-dimension  : auth/side-effect endpoints are limited per-IP AND
 *                        per-account simultaneously (brute force + distributed
 *                        credential stuffing both get caught).
 *
 * Mitigates (OWASP):
 *   - API4:2023 Unrestricted Resource Consumption
 *   - API6:2023 Unrestricted Access to Sensitive Business Flows
 *   - A07:2021  Identification and Authentication Failures (anti-brute-force)
 *   - A04:2021  Insecure Design (rate limiting as a named control)
 *
 * Dependencies (peer): `ioredis`. Express types are optional/structural.
 *   npm i ioredis
 *
 * Config comes from the environment — NO secrets in source:
 *   REDIS_URL=redis://:password@host:6379/0   (use rediss:// for TLS)
 *
 * NOTE: This raises the bar. It is not "unhackable." Pair with MFA, account
 * lockout/step-up, CAPTCHA on the worst flows, breached-password checks, a WAF,
 * and monitoring/alerting on 429 spikes.
 */

import type Redis from 'ioredis';

/* ---------------------------------------------------------------------------
 * Atomic token-bucket as a Redis Lua script.
 *
 * Why Lua: Redis executes a script atomically, so the read-refill-decrement
 * sequence cannot interleave with another request (no race past the limit).
 *
 * State stored at KEYS[1] as a hash: { tokens, ts } with a TTL so idle buckets
 * self-expire (bounded memory; deny-by-default for unknown keys = full bucket).
 *
 * ARGV: capacity, refillPerSec, nowMs, cost, ttlSec
 * Returns: { allowed(0|1), remaining(int), retryAfterMs(int) }
 * ------------------------------------------------------------------------- */
const TOKEN_BUCKET_LUA = `
local key          = KEYS[1]
local capacity     = tonumber(ARGV[1])
local refillPerSec = tonumber(ARGV[2])
local nowMs        = tonumber(ARGV[3])
local cost         = tonumber(ARGV[4])
local ttlSec       = tonumber(ARGV[5])

local data   = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])

-- First time we see this key: start with a full bucket (legitimate burst ok).
if tokens == nil then
  tokens = capacity
  ts = nowMs
end

-- Refill based on elapsed time (continuous leaky/token-bucket refill).
local elapsedSec = math.max(0, (nowMs - ts) / 1000.0)
tokens = math.min(capacity, tokens + (elapsedSec * refillPerSec))
ts = nowMs

local allowed = 0
local retryAfterMs = 0
if tokens >= cost then
  allowed = 1
  tokens = tokens - cost
else
  -- How long until enough tokens refill for this request?
  local deficit = cost - tokens
  if refillPerSec > 0 then
    retryAfterMs = math.ceil((deficit / refillPerSec) * 1000)
  else
    retryAfterMs = ttlSec * 1000
  end
end

redis.call('HMSET', key, 'tokens', tokens, 'ts', ts)
redis.call('EXPIRE', key, ttlSec)   -- bounded memory; idle buckets disappear

return { allowed, math.floor(tokens), retryAfterMs }
`;

export interface BucketConfig {
  /** Max tokens (the burst ceiling). */
  readonly capacity: number;
  /** Sustained average refill rate, tokens/second. */
  readonly refillPerSec: number;
  /** Tokens this request costs (default 1). Use higher for expensive routes. */
  readonly cost?: number;
  /** Per-key TTL (seconds). Defaults to time-to-fully-refill + slack. */
  readonly ttlSec?: number;
}

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly limit: number;
  readonly retryAfterMs: number;
  /** True if this was a fail-open/closed fallback because the store errored. */
  readonly degraded: boolean;
}

/**
 * Distributed token-bucket limiter backed by Redis.
 *
 * `failOpen` controls behavior when Redis is unreachable:
 *   - false (DEFAULT, secure)  -> deny the request (fail CLOSED). Use for
 *                                 auth, payment, and any side-effecting route.
 *   - true                     -> allow the request (fail OPEN). ONLY a
 *                                 deliberate, documented choice for low-risk
 *                                 read endpoints where availability > throttle.
 */
export class RateLimiter {
  private readonly redis: Redis;
  private readonly keyPrefix: string;
  private readonly failOpen: boolean;
  private scriptSha: string | null = null;

  constructor(redis: Redis, opts: { keyPrefix?: string; failOpen?: boolean } = {}) {
    this.redis = redis;
    this.keyPrefix = opts.keyPrefix ?? 'rl';
    this.failOpen = opts.failOpen ?? false; // secure-by-default: fail CLOSED
  }

  /** Load the Lua script once; cache its SHA for EVALSHA. */
  private async ensureScript(): Promise<string> {
    if (this.scriptSha) return this.scriptSha;
    this.scriptSha = (await this.redis.script('LOAD', TOKEN_BUCKET_LUA)) as string;
    return this.scriptSha;
  }

  /**
   * Atomically consume `cost` tokens for `identityKey`.
   * `identityKey` is the dimension you are limiting (e.g. "login:ip:1.2.3.4"
   * or "login:user:42"). NEVER build it from unsanitized free-text.
   */
  async consume(identityKey: string, cfg: BucketConfig): Promise<RateLimitResult> {
    const cost = cfg.cost ?? 1;
    // Default TTL = time to refill the whole bucket from empty, + 1 min slack.
    const ttlSec = cfg.ttlSec ?? Math.ceil(cfg.capacity / Math.max(cfg.refillPerSec, 1e-9)) + 60;
    const key = `${this.keyPrefix}:${identityKey}`;
    const nowMs = Date.now();

    try {
      const sha = await this.ensureScript();
      const run = () =>
        this.redis.evalsha(
          sha,
          1,
          key,
          String(cfg.capacity),
          String(cfg.refillPerSec),
          String(nowMs),
          String(cost),
          String(ttlSec),
        ) as Promise<[number, number, number]>;

      let res: [number, number, number];
      try {
        res = await run();
      } catch (err) {
        // Redis evicts scripts on restart -> reload once, then retry.
        if (err instanceof Error && err.message.includes('NOSCRIPT')) {
          this.scriptSha = null;
          await this.ensureScript();
          res = await run();
        } else {
          throw err;
        }
      }

      const [allowed, remaining, retryAfterMs] = res;
      return {
        allowed: allowed === 1,
        remaining,
        limit: cfg.capacity,
        retryAfterMs,
        degraded: false,
      };
    } catch {
      // Store unreachable. Honor the configured failure mode.
      // SECURE DEFAULT: failOpen=false -> deny (fail CLOSED). We do NOT log the
      // raw error object here to avoid leaking infra detail into request flow;
      // do that in your central logger/metrics instead.
      return {
        allowed: this.failOpen,
        remaining: 0,
        limit: cfg.capacity,
        retryAfterMs: 1000,
        degraded: true,
      };
    }
  }
}

/* ---------------------------------------------------------------------------
 * Trusted client-IP resolution.
 *
 * X-Forwarded-For is ATTACKER-CONTROLLED unless your own infra sets it. We only
 * trust it when `trustProxy` is enabled (you terminate behind a known LB/CDN),
 * and even then we take the RIGHT-MOST entry that your proxy appended — not the
 * forgeable left-most client-supplied value.
 *
 * If you are NOT behind a trusted proxy, leave trustProxy=false and we use the
 * real socket remote address (unforgeable at L3 short of IP spoofing).
 * ------------------------------------------------------------------------- */
export interface IpResolverOptions {
  /** Only true if you genuinely sit behind a trusted reverse proxy/CDN. */
  readonly trustProxy: boolean;
  /**
   * How many proxy hops you control (e.g. CDN -> your LB == 2). We skip this
   * many right-most XFF entries to reach the IP your edge actually observed.
   */
  readonly trustedHops?: number;
}

export function resolveClientIp(
  headers: Record<string, string | string[] | undefined>,
  socketRemoteAddress: string | undefined,
  opts: IpResolverOptions,
): string {
  if (!opts.trustProxy) {
    // Do not trust any forwarding header. Use the L3 peer address.
    return normalizeIp(socketRemoteAddress) ?? 'unknown';
  }

  const raw = headers['x-forwarded-for'];
  const xff = Array.isArray(raw) ? raw.join(',') : raw;
  if (xff) {
    const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
    // Right-most entries are appended by proxies closest to us = trustworthy.
    const hops = Math.max(1, opts.trustedHops ?? 1);
    const idx = Math.max(0, parts.length - hops);
    const candidate = normalizeIp(parts[idx]);
    if (candidate) return candidate;
  }
  return normalizeIp(socketRemoteAddress) ?? 'unknown';
}

/** Strip IPv4-mapped IPv6 prefix and lowercase; reject obvious garbage. */
function normalizeIp(ip: string | undefined): string | undefined {
  if (!ip) return undefined;
  let v = ip.trim().toLowerCase();
  if (v.startsWith('::ffff:')) v = v.slice('::ffff:'.length);
  // Allow only characters valid in IPv4/IPv6 textual form. Anything else is
  // treated as untrusted/unknown rather than used to build a Redis key.
  if (!/^[0-9a-f:.%]+$/.test(v)) return undefined;
  return v;
}

/* ---------------------------------------------------------------------------
 * Preset limiter configs. These are STARTING POINTS — tune to your real p95
 * traffic and watch your 429 rate. Too loose protects nothing; too tight is a
 * self-inflicted DoS on real users.
 * ------------------------------------------------------------------------- */
export const Presets = {
  /** Global per-identity API ceiling: ~100 req/min, burst 100. */
  api: { capacity: 100, refillPerSec: 100 / 60 } satisfies BucketConfig,
  /** Strict auth: ~5 attempts / 15 min, almost no burst. */
  auth: { capacity: 5, refillPerSec: 5 / (15 * 60) } satisfies BucketConfig,
  /** Password reset / OTP send: ~3 / hour. */
  sensitive: { capacity: 3, refillPerSec: 3 / 3600 } satisfies BucketConfig,
  /** Expensive route (search/report/AI): ~10 / min, cost can be raised. */
  expensive: { capacity: 10, refillPerSec: 10 / 60 } satisfies BucketConfig,
} as const;

/* ---------------------------------------------------------------------------
 * Standard 429 response helper. Sets Retry-After + RateLimit-* headers so
 * well-behaved clients back off. Keep the body UNIFORM (no account-existence
 * leakage, same shape regardless of which dimension tripped).
 * ------------------------------------------------------------------------- */
export function rateLimitHeaders(r: RateLimitResult): Record<string, string> {
  const retryAfterSec = Math.max(1, Math.ceil(r.retryAfterMs / 1000));
  return {
    'Retry-After': String(retryAfterSec),
    'RateLimit-Limit': String(r.limit),
    'RateLimit-Remaining': String(Math.max(0, r.remaining)),
    'RateLimit-Reset': String(retryAfterSec),
  };
}

/* ===========================================================================
 * Express / Connect middleware
 * ===========================================================================
 * Structural types only — no hard dependency on @types/express. Works with
 * Express and Connect-style frameworks. For Fastify/Next, call `limiter.consume`
 * directly inside your hook/handler (see the example at the bottom).
 */
interface MinimalReq {
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
  ip?: string;
  // Populate this from your auth middleware AFTER verifying the token/session.
  user?: { id?: string | number } | null;
  method?: string;
  path?: string;
}
interface MinimalRes {
  status(code: number): MinimalRes;
  setHeader(name: string, value: string): void;
  json(body: unknown): void;
}
type Next = (err?: unknown) => void;

export interface MiddlewareOptions {
  /** Bucket config for this route group. */
  readonly config: BucketConfig;
  /** Logical name, used as part of the Redis key (e.g. "login", "api"). */
  readonly name: string;
  readonly ip: IpResolverOptions;
  /**
   * Which dimensions to enforce. For auth/sensitive flows use BOTH 'ip' and
   * 'account' so brute force (one IP) AND distributed credential stuffing
   * (many IPs, one account) are both caught. The STRICTEST applicable limit
   * wins (we consume from each and deny if any is exhausted).
   */
  readonly dimensions?: ReadonlyArray<'ip' | 'account'>;
  /**
   * Extract the account dimension from the request (e.g. submitted username,
   * or req.user.id post-auth). Return null to skip the account dimension for
   * this request. The value is hashed-by-Redis-key only; we sanitize it.
   */
  readonly accountKey?: (req: MinimalReq) => string | null;
  /** Optional hook for metrics/alerting on every decision. */
  readonly onDecision?: (info: {
    name: string;
    dimension: string;
    allowed: boolean;
    degraded: boolean;
  }) => void;
}

export function rateLimit(limiter: RateLimiter, opts: MiddlewareOptions) {
  const dimensions = opts.dimensions ?? ['ip'];

  return async (req: MinimalReq, res: MinimalRes, next: Next): Promise<void> => {
    try {
      const ip = resolveClientIp(req.headers, req.socket?.remoteAddress ?? req.ip, opts.ip);

      // Build the set of (dimension -> key) we will enforce this request.
      const checks: Array<{ dimension: string; key: string }> = [];
      if (dimensions.includes('ip')) {
        checks.push({ dimension: 'ip', key: `${opts.name}:ip:${ip}` });
      }
      if (dimensions.includes('account')) {
        const acct = opts.accountKey ? opts.accountKey(req) : (req.user?.id ?? null)?.toString() ?? null;
        if (acct) {
          checks.push({ dimension: 'account', key: `${opts.name}:acct:${sanitizeKeyPart(acct)}` });
        }
      }

      // Enforce ALL applicable dimensions; deny if ANY is exhausted.
      // `blocked` holds the FIRST dimension that tripped (its retryAfterMs is the
      // accurate one for the 429). `tightest` tracks the lowest remaining across
      // dimensions, for informational headers on the allowed path.
      let blocked: RateLimitResult | null = null;
      let tightest: RateLimitResult | null = null;
      for (const c of checks) {
        const result = await limiter.consume(c.key, opts.config);
        opts.onDecision?.({
          name: opts.name,
          dimension: c.dimension,
          allowed: result.allowed,
          degraded: result.degraded,
        });
        if (!result.allowed && !blocked) {
          blocked = result; // preserve the blocking result for the response
        }
        if (!tightest || result.remaining < tightest.remaining) tightest = result;
      }

      if (blocked) {
        // Headers reflect the dimension that actually blocked (correct Retry-After).
        for (const [h, v] of Object.entries(rateLimitHeaders(blocked))) res.setHeader(h, v);
        // Uniform body. Do NOT disclose which dimension tripped or whether an
        // account exists — that would aid enumeration.
        res.status(429).json({ error: 'too_many_requests', message: 'Rate limit exceeded. Slow down.' });
        return;
      }

      // Surface informational headers on the allowed path too.
      if (tightest) for (const [h, v] of Object.entries(rateLimitHeaders(tightest))) res.setHeader(h, v);
      next();
    } catch (err) {
      // Middleware itself errored. Fail CLOSED on sensitive flows: pass the
      // error to your error handler, which should respond 5xx — NOT call next()
      // into the protected handler.
      next(err);
    }
  };
}

/** Allow only safe characters in a Redis key segment; collapse the rest. */
function sanitizeKeyPart(value: string): string {
  // Lowercase + keep [a-z0-9._@-]; replace everything else with '_'. Cap length
  // so an attacker can't blow up key cardinality with giant inputs.
  return value.toLowerCase().replace(/[^a-z0-9._@-]/g, '_').slice(0, 128);
}

/* ===========================================================================
 * USAGE EXAMPLES (read, adapt — do not paste blindly)
 * ===========================================================================

import IORedis from 'ioredis';
import express from 'express';

// 1) One Redis client, config from env (NO secrets in code).
const redis = new IORedis(process.env.REDIS_URL!); // rediss:// for TLS in prod

// 2) Limiters: one fail-CLOSED for sensitive flows, one fail-open allowed only
//    for low-risk reads (a deliberate, documented availability tradeoff).
const strictLimiter = new RateLimiter(redis, { failOpen: false }); // fail CLOSED
const readLimiter   = new RateLimiter(redis, { failOpen: true });  // documented

const app = express();
app.set('trust proxy', 1); // only because we ARE behind one trusted proxy hop
app.use(express.json({ limit: '100kb' })); // cap body size too (DoS hygiene)

const ipOpts: IpResolverOptions = { trustProxy: true, trustedHops: 1 };

// Global API limit, per IP (anon) — for read endpoints, fail-open is acceptable.
app.use(rateLimit(readLimiter, {
  name: 'api', config: Presets.api, ip: ipOpts, dimensions: ['ip'],
  onDecision: (i) => metrics.increment('ratelimit', { ...i }), // alert on spikes
}));

// STRICT login limit: per-IP AND per-username, fail CLOSED.
app.post('/auth/login',
  rateLimit(strictLimiter, {
    name: 'login', config: Presets.auth, ip: ipOpts,
    dimensions: ['ip', 'account'],
    // Pre-auth, the "account" is the SUBMITTED username (normalized). This stops
    // distributed credential stuffing (many IPs hammering one account).
    accountKey: (req) => {
      const u = (req as any).body?.username;
      return typeof u === 'string' && u.length <= 256 ? u.trim().toLowerCase() : null;
    },
  }),
  (req, res) => { /* ... verify creds with constant-time compare, MFA, etc. */ }
);

// Expensive route: per-account, higher cost.
app.post('/reports/generate',
  // (auth middleware sets req.user first)
  rateLimit(strictLimiter, {
    name: 'reports', ip: ipOpts, dimensions: ['account'],
    config: { ...Presets.expensive, cost: 5 }, // each generation "costs" 5
  }),
  (req, res) => { ... }
);

// ---- Fastify / Next.js (use the core directly) ----
// const r = await strictLimiter.consume(`login:ip:${ip}`, Presets.auth);
// if (!r.allowed) return reply.code(429).headers(rateLimitHeaders(r)).send({ error: 'too_many_requests' });

=========================================================================== */
