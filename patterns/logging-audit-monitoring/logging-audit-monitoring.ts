/**
 * logging-audit-monitoring.ts — saltycodestudio-fort
 * ---------------------------------------------------------------------------
 * Hardened structured logging + tamper-evident security audit trail for
 * Node/TypeScript (usable in Express, Fastify, and Next.js route handlers).
 *
 * What this gives you:
 *   1. A structured (JSON) application logger that REDACTS secrets/PII by
 *      default before anything is written (deny-by-default allow-list of safe
 *      fields + recursive redaction of known-sensitive keys/value shapes).
 *   2. A correlation-ID middleware so every log line for one request shares a
 *      trace/correlation id (and you never trust a client-supplied one blindly).
 *   3. A tamper-evident AUDIT log for security-relevant events: each record is
 *      hash-chained to the previous one (prevHash -> hash), so silent deletion
 *      or in-place edits of historical events become detectable. This is a
 *      DETECTIVE control, not an immutability guarantee — see README.
 *   4. A tiny anomaly detector that emits a high-severity alert event when the
 *      rate of failure events (e.g. AUTH_LOGIN_FAILURE) crosses a threshold.
 *
 * Security posture (see ./README.md and ../../PRINCIPLES.md):
 *   - Secure by default : the logger redacts; you opt fields IN, not out.
 *   - Never trust input : an inbound correlation id is validated/sanitised
 *                         (or replaced) — it is attacker-controlled.
 *   - Fail closed       : if a value can't be proven safe to log, it's redacted.
 *   - Defense in depth  : app logging here is ONE layer. Ship logs off-box to a
 *                         WORM/append-only store; this code can't protect logs
 *                         an attacker with host root can reach.
 *   - Least privilege   : the audit writer only appends; nothing here exposes a
 *                         mutate/delete API for historical records.
 *
 * Mitigates (OWASP):
 *   - A09:2021 Security Logging and Monitoring Failures (primary)
 *   - A09 also covers logging SENSITIVE data — we redact secrets/PII so the log
 *     itself does not become the breach (see OWASP Logging Cheat Sheet).
 *   - Supports detection/response for the rest of the Top 10 (you can't respond
 *     to what you never recorded).
 *
 * Dependencies: none required (uses Node's built-in `node:crypto`). The Express
 * types are structural/optional. Pino/Winston can replace the sink trivially.
 *
 * Config comes from the environment — NO secrets in source:
 *   AUDIT_HMAC_KEY   (optional) hex/base64 key to HMAC each audit record so an
 *                    attacker who can rewrite the chain still can't forge valid
 *                    MACs without the key. Load from a secrets manager / KMS.
 *
 * NOTE: This raises the bar; it is not "unhackable." A hash chain detects
 * tampering, it does not prevent it. Pair with off-host shipping, append-only
 * storage, time sync (NTP), and alerting that a human actually watches.
 */

import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

/* ===========================================================================
 * 1) REDACTION — never let secrets/PII reach the log sink.
 * ---------------------------------------------------------------------------
 * Strategy = deny-by-default for KEYS we recognise as sensitive, PLUS pattern
 * redaction for VALUES that look like secrets even under an unknown key. You
 * should ALSO prefer an allow-list when you control the object shape (see
 * `pickSafe`), because a key-blocklist can always miss a newly-added field.
 * ========================================================================= */

/** Substrings (case-insensitive) that mark a key as sensitive. Extend freely. */
const SENSITIVE_KEY_PARTS: readonly string[] = [
  'password', 'passwd', 'pwd', 'secret', 'token', 'apikey', 'api_key',
  'authorization', 'auth', 'cookie', 'session', 'sessionid', 'set-cookie',
  'jwt', 'bearer', 'credential', 'private_key', 'privatekey', 'client_secret',
  'refresh_token', 'access_token', 'otp', 'mfa', 'totp', 'pin', 'cvv', 'cvc',
  'card', 'pan', 'iban', 'ssn', 'sin', 'taxid', 'dob', 'passport',
  'salt', 'hash', 'signature', 'recovery', 'seed', 'mnemonic',
];

/**
 * Value patterns that should be redacted regardless of key name. These are
 * conservative — better an over-redacted log than a leaked secret.
 */
const SENSITIVE_VALUE_PATTERNS: readonly RegExp[] = [
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, // JWT
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*\b/i,                                 // Bearer
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/,                     // Stripe-style key
  /\bAKIA[0-9A-Z]{16}\b/,                                               // AWS access key id
  /-----BEGIN[ A-Z]+PRIVATE KEY-----/,                                 // PEM private key
  /\b(?:\d[ -]?){13,19}\b/,                                            // PAN-ish (card)
];

/** Email + IP get masked (kept partially useful for debugging, not raw PII). */
const EMAIL_RE = /([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
const IPV4_RE = /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}\b/g;

export const REDACTED = '[REDACTED]';

/** Cap any single logged string so a hostile/huge value can't blow the budget. */
const MAX_STRING_LEN = 4096;

/**
 * Strip CR/LF and other control characters that enable LOG INJECTION / FORGING.
 * An attacker who can get `...\nfake-level fake-event...` into a log value could
 * otherwise forge whole log lines (CRLF injection). We neutralise newlines, tabs
 * and other C0/C1 control chars BEFORE the value is ever written. This protects
 * even non-JSON sinks; the default JSON sink would escape them, but defense-in-
 * depth means we don't rely on the sink to be safe.
 */
function stripControlChars(value: string): string {
  // C0 controls (incl. CR \x0D, LF \x0A, tab \x09), DEL, and C1 controls.
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\x00-\x1F\x7F-\x9F]/g, ' ');
}

function keyIsSensitive(key: string): boolean {
  const k = key.toLowerCase();
  return SENSITIVE_KEY_PARTS.some((p) => k.includes(p));
}

function redactString(value: string): string {
  // Defang log-injection FIRST, then size-cap, then check for secrets so a
  // CRLF-smuggled secret can't slip past the pattern match on a split line.
  let v = stripControlChars(value);
  if (v.length > MAX_STRING_LEN) v = v.slice(0, MAX_STRING_LEN) + '[…truncated]';
  if (SENSITIVE_VALUE_PATTERNS.some((re) => re.test(v))) return REDACTED;
  // Mask PII shapes but keep a hint so logs stay debuggable.
  return v
    .replace(EMAIL_RE, (_m, first, domain) => `${first}***${domain}`)
    .replace(IPV4_RE, (_m, a) => `${a}.x.x.x`);
}

/**
 * Sanitise a scalar field that gets stored verbatim in the tamper-evident audit
 * trail (actorId, target, correlationId, sourceIp). These are NOT run through the
 * full redactor, so they must be defanged here: strip control chars (audit-log
 * forging) and cap length (unbounded-growth / DoS of the chain).
 */
function sanitizeAuditScalar(value: string, max = 256): string {
  const v = stripControlChars(value);
  return v.length > max ? v.slice(0, max) : v;
}

/**
 * Recursively redact an arbitrary value. Handles cycles, depth/size limits
 * (a hostile or huge object must not blow the log budget), Errors, Buffers,
 * Maps and Sets. Returns a NEW value; never mutates the input.
 */
export function redact(input: unknown, maxDepth = 8): unknown {
  const seen = new WeakSet<object>();

  const walk = (val: unknown, depth: number): unknown => {
    if (val == null) return val;
    if (depth > maxDepth) return '[Truncated:max-depth]';

    const t = typeof val;
    if (t === 'string') return redactString(val as string);
    if (t === 'number' || t === 'boolean' || t === 'bigint') return val;
    if (t === 'function') return '[Function]';
    if (t === 'symbol') return val.toString();

    // Buffers/typed arrays: never log raw bytes (could be a key/secret).
    if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
      return `[Binary:${(val as Uint8Array).byteLength}b]`;
    }

    if (val instanceof Error) {
      // Log message + name + stack, but redact the message in case it embeds
      // a secret (e.g. a DB DSN, a token in a URL).
      return {
        name: val.name,
        message: redactString(val.message),
        stack: typeof val.stack === 'string' ? redactString(val.stack) : undefined,
      };
    }

    if (typeof val === 'object') {
      if (seen.has(val as object)) return '[Circular]';
      seen.add(val as object);

      if (Array.isArray(val)) {
        // Cap array length so a huge payload can't dominate the log line.
        const out = val.slice(0, 100).map((v) => walk(v, depth + 1));
        if (val.length > 100) out.push(`[+${val.length - 100} more]`);
        return out;
      }
      if (val instanceof Map) return walk(Object.fromEntries(val), depth);
      if (val instanceof Set) return walk(Array.from(val), depth);

      const obj = val as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(obj)) {
        if (keyIsSensitive(key)) {
          out[key] = REDACTED; // deny-by-default: known-sensitive key -> wipe.
        } else {
          out[key] = walk(obj[key], depth + 1);
        }
      }
      return out;
    }
    return '[Unknown]';
  };

  return walk(input, 0);
}

/**
 * Allow-list helper: prefer this when you control the shape. Pull ONLY the
 * fields you have decided are safe to log, instead of trying to scrub a whole
 * object. This is the secure-by-default direction (deny by default).
 */
export function pickSafe<T extends object, K extends keyof T>(
  obj: T,
  allow: readonly K[],
): Pick<T, K> {
  const out = {} as Pick<T, K>;
  for (const k of allow) if (k in obj) out[k] = obj[k];
  return out;
}

/* ===========================================================================
 * 2) STRUCTURED LOGGER — JSON lines, redacted, correlation-aware.
 * ========================================================================= */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
const LEVEL_ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

/** A sink is anything that accepts one finished, serialised log line. */
export type LogSink = (line: string) => void;

export interface LoggerOptions {
  service: string;
  minLevel?: LogLevel;
  sink?: LogSink;
  /** Bound context (e.g. correlationId) merged into every line. */
  base?: Record<string, unknown>;
  /** Override clock for deterministic tests. */
  now?: () => Date;
}

export class Logger {
  private readonly service: string;
  private readonly minLevel: number;
  private readonly sink: LogSink;
  private readonly base: Record<string, unknown>;
  private readonly now: () => Date;

  constructor(opts: LoggerOptions) {
    this.service = opts.service;
    this.minLevel = LEVEL_ORDER[opts.minLevel ?? 'info'];
    // Default sink = stdout. In prod a collector (Fluent Bit/Vector) tails it.
    this.sink = opts.sink ?? ((l) => process.stdout.write(l + '\n'));
    this.base = opts.base ?? {};
    this.now = opts.now ?? (() => new Date());
  }

  /** Return a child logger with extra bound context (e.g. per-request). */
  child(extra: Record<string, unknown>): Logger {
    return new Logger({
      service: this.service,
      minLevel: (Object.keys(LEVEL_ORDER) as LogLevel[]).find(
        (k) => LEVEL_ORDER[k] === this.minLevel,
      ),
      sink: this.sink,
      base: { ...this.base, ...extra },
      now: this.now,
    });
  }

  private write(level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    if (LEVEL_ORDER[level] < this.minLevel) return;
    // Everything in `fields` AND `base` is redacted (base can carry caller-bound
    // context like a correlationId — defang it too so it can't forge a line);
    // `message` is developer-controlled but still scrubbed (cheap insurance).
    const record = {
      ts: this.now().toISOString(),
      level,
      service: this.service,
      msg: redactString(message),
      ...(redact(this.base) as object),
      ...(fields ? (redact(fields) as object) : {}),
    };
    try {
      this.sink(JSON.stringify(record));
    } catch {
      // Logging must never throw into the request path. Fall back to a minimal
      // line so we don't silently lose the event.
      this.sink(JSON.stringify({ ts: this.now().toISOString(), level: 'error', msg: 'log-serialize-failed' }));
    }
  }

  debug(msg: string, f?: Record<string, unknown>): void { this.write('debug', msg, f); }
  info(msg: string, f?: Record<string, unknown>): void { this.write('info', msg, f); }
  warn(msg: string, f?: Record<string, unknown>): void { this.write('warn', msg, f); }
  error(msg: string, f?: Record<string, unknown>): void { this.write('error', msg, f); }
}

/* ===========================================================================
 * 3) CORRELATION ID — never trust the client's value blindly.
 * ---------------------------------------------------------------------------
 * We accept an inbound id (helps trace across services) ONLY if it matches a
 * strict shape; otherwise we mint a fresh UUID. This stops header injection /
 * log-forging via a hostile `X-Request-Id` (e.g. CRLF, oversized values).
 * ========================================================================= */

const SAFE_ID_RE = /^[A-Za-z0-9._-]{8,128}$/;

export function resolveCorrelationId(inbound: unknown): string {
  if (typeof inbound === 'string' && SAFE_ID_RE.test(inbound)) return inbound;
  return randomUUID();
}

/**
 * Express/Connect middleware. Attaches a redacting child logger + correlation
 * id to the request, echoes the id back, and logs a structured access line on
 * response finish. (Fastify: do the same in an `onRequest`/`onResponse` hook;
 * Next.js: call `resolveCorrelationId` in your handler and build a child logger.)
 */
export function correlationMiddleware(rootLogger: Logger) {
  // `any` kept loose so this file has no hard Express dependency.
  return (req: any, res: any, next: () => void): void => {
    const correlationId = resolveCorrelationId(req.headers?.['x-request-id']);
    req.correlationId = correlationId;
    req.log = rootLogger.child({ correlationId });
    res.setHeader?.('X-Request-Id', correlationId);

    const start = Date.now();
    res.on?.('finish', () => {
      req.log.info('http_request', {
        method: req.method,
        // Log only the path, not the query string (it may carry tokens/PII).
        path: typeof req.path === 'string' ? req.path : String(req.url ?? '').split('?')[0],
        status: res.statusCode,
        durationMs: Date.now() - start,
      });
    });
    next();
  };
}

/* ===========================================================================
 * 4) TAMPER-EVIDENT AUDIT TRAIL — hash-chained security events.
 * ---------------------------------------------------------------------------
 * Each audit record carries:
 *   seq, ts, prevHash, ...payload, hash
 * where hash = H(prevHash || canonical(record-without-hash)). Optionally we
 * also attach an HMAC keyed by AUDIT_HMAC_KEY so forging a chain requires the
 * key (which lives in a KMS/secrets manager, NOT in source or in the log box).
 *
 * This makes silent edits/deletions DETECTABLE: verifying the chain recomputes
 * every hash and confirms prevHash linkage. It is a DETECTIVE control. For
 * PREVENTION, write to append-only/WORM storage (e.g. object-lock S3, a managed
 * audit service) and ship off-host.
 * ========================================================================= */

/** Canonical, stable JSON (sorted keys) so the hash is reproducible. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
}

/** Well-known security event types. Keep this list curated, not free-text. */
export type AuditAction =
  | 'AUTH_LOGIN_SUCCESS'
  | 'AUTH_LOGIN_FAILURE'
  | 'AUTH_LOGOUT'
  | 'AUTH_MFA_CHALLENGE'
  | 'AUTH_PASSWORD_RESET'
  | 'AUTHZ_DENIED'
  | 'PRIVILEGE_GRANTED'
  | 'PRIVILEGE_REVOKED'
  | 'DATA_EXPORT'
  | 'CONFIG_CHANGED'
  | 'SECRET_ACCESSED'
  | 'USER_DELETED';

export type AuditOutcome = 'success' | 'failure' | 'denied';

export interface AuditInput {
  action: AuditAction;
  outcome: AuditOutcome;
  /** Stable principal id (never the password/email). */
  actorId?: string;
  /** What was acted on (resource id/type), no sensitive payload. */
  target?: string;
  correlationId?: string;
  /** Source IP — stored as-is here; mask upstream if your policy requires. */
  sourceIp?: string;
  /** Extra structured context. It is REDACTED before being chained. */
  context?: Record<string, unknown>;
}

export interface AuditRecord extends Required<Pick<AuditInput, 'action' | 'outcome'>> {
  seq: number;
  ts: string;
  actorId: string;
  target: string;
  correlationId: string;
  sourceIp: string;
  context: Record<string, unknown>;
  prevHash: string;
  hash: string;
  hmac?: string;
}

/** Persistence port: an append-only store. Implement against your DB/WORM. */
export interface AuditStore {
  /** Append a record. MUST be append-only (no update/delete exposed). */
  append(record: AuditRecord): Promise<void>;
  /** Return the most recently appended record, or null if empty. */
  last(): Promise<AuditRecord | null>;
  /** Stream all records in seq order, for verification. */
  all(): AsyncIterable<AuditRecord>;
}

const GENESIS_HASH = '0'.repeat(64);

export class AuditTrail {
  private readonly store: AuditStore;
  private readonly hmacKey?: Buffer;
  private readonly now: () => Date;
  // Serialise appends so two concurrent events can't both read the same `last`
  // and fork the chain (TOCTOU on prevHash/seq).
  private tail: Promise<void> = Promise.resolve();

  constructor(store: AuditStore, opts?: { hmacKey?: string; now?: () => Date }) {
    this.store = store;
    this.now = opts?.now ?? (() => new Date());
    const raw = opts?.hmacKey;
    // Accept hex or base64; never log or echo the key.
    this.hmacKey = raw
      ? Buffer.from(raw, /^[0-9a-fA-F]+$/.test(raw) ? 'hex' : 'base64')
      : undefined;
  }

  private computeHash(seq: number, ts: string, prevHash: string, body: object): string {
    const material = `${seq}|${ts}|${prevHash}|${canonical(body)}`;
    return createHash('sha256').update(material).digest('hex');
  }

  private computeHmac(hash: string): string | undefined {
    if (!this.hmacKey) return undefined;
    return createHmac('sha256', this.hmacKey).update(hash).digest('hex');
  }

  /** Append one security event to the chain. Returns the stored record. */
  async record(input: AuditInput): Promise<AuditRecord> {
    // Chain the work onto `tail` so appends are strictly serialised.
    let resolveOuter!: (r: AuditRecord) => void;
    let rejectOuter!: (e: unknown) => void;
    const result = new Promise<AuditRecord>((res, rej) => { resolveOuter = res; rejectOuter = rej; });

    this.tail = this.tail.then(async () => {
      try {
        const prev = await this.store.last();
        const seq = prev ? prev.seq + 1 : 1;
        const prevHash = prev ? prev.hash : GENESIS_HASH;
        const ts = this.now().toISOString();

        // The chained body is redacted: an audit trail must not become a PII/
        // secret store. Defaults keep the schema stable (no undefined holes).
        // Scalar fields are stored verbatim (we need stable, queryable ids), so
        // they are sanitised against audit-log forging (control chars) and
        // unbounded growth — they bypass the deep redactor by design.
        const body = {
          action: input.action,
          outcome: input.outcome,
          actorId: sanitizeAuditScalar(input.actorId ?? 'anonymous'),
          target: sanitizeAuditScalar(input.target ?? ''),
          correlationId: sanitizeAuditScalar(input.correlationId ?? ''),
          sourceIp: sanitizeAuditScalar(input.sourceIp ?? '', 64),
          context: (redact(input.context ?? {}) as Record<string, unknown>),
        };

        const hash = this.computeHash(seq, ts, prevHash, body);
        const record: AuditRecord = { seq, ts, prevHash, hash, ...body };
        const hmac = this.computeHmac(hash);
        if (hmac) record.hmac = hmac;

        await this.store.append(record);
        resolveOuter(record);
      } catch (e) {
        // Fail closed for callers that await this: a failed audit write is a
        // security event itself; surface it rather than swallow it.
        rejectOuter(e);
      }
    });

    return result;
  }

  /**
   * Re-walk the entire chain and confirm integrity. Returns the first problem
   * found (or null if intact). Run this on a schedule and ALERT on any result.
   */
  async verify(): Promise<{ ok: true } | { ok: false; seq: number; reason: string }> {
    let expectedSeq = 1;
    let expectedPrev = GENESIS_HASH;

    for await (const rec of this.store.all()) {
      if (rec.seq !== expectedSeq) {
        return { ok: false, seq: rec.seq, reason: `gap/reorder: expected seq ${expectedSeq}` };
      }
      if (rec.prevHash !== expectedPrev) {
        return { ok: false, seq: rec.seq, reason: 'prevHash does not match previous record' };
      }
      const body = {
        action: rec.action, outcome: rec.outcome, actorId: rec.actorId,
        target: rec.target, correlationId: rec.correlationId,
        sourceIp: rec.sourceIp, context: rec.context,
      };
      const recomputed = this.computeHash(rec.seq, rec.ts, rec.prevHash, body);
      if (!safeEqHex(recomputed, rec.hash)) {
        return { ok: false, seq: rec.seq, reason: 'hash mismatch (record altered)' };
      }
      if (this.hmacKey) {
        const expectedMac = this.computeHmac(rec.hash)!;
        if (!rec.hmac || !safeEqHex(expectedMac, rec.hmac)) {
          return { ok: false, seq: rec.seq, reason: 'HMAC mismatch (forged/unsigned record)' };
        }
      }
      expectedSeq = rec.seq + 1;
      expectedPrev = rec.hash;
    }
    return { ok: true };
  }
}

/** Constant-time compare of two equal-length hex strings (avoid leak via timing). */
function safeEqHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

/* ===========================================================================
 * 5) ANOMALY ALERTING — turn failure spikes into a signal someone sees.
 * ---------------------------------------------------------------------------
 * A logger nobody watches is not a control. This minimal detector counts
 * failure events in a sliding window and fires an alert callback when a key
 * (e.g. one actor / one IP) crosses a threshold. In production, route the
 * `onAlert` payload to your SIEM / pager (and STILL alert on `verify()` failing).
 * ========================================================================= */

export interface AnomalyDetectorOptions {
  windowMs: number;       // sliding window size
  threshold: number;      // failures within window that trigger an alert
  cooldownMs?: number;    // don't re-alert for the same key during cooldown
  onAlert: (alert: { key: string; count: number; windowMs: number; ts: string }) => void;
  now?: () => number;
}

export class AnomalyDetector {
  private readonly opts: Required<Omit<AnomalyDetectorOptions, 'onAlert' | 'now'>> &
    Pick<AnomalyDetectorOptions, 'onAlert'>;
  private readonly now: () => number;
  private readonly events = new Map<string, number[]>();
  private readonly lastAlertAt = new Map<string, number>();

  constructor(options: AnomalyDetectorOptions) {
    this.opts = {
      windowMs: options.windowMs,
      threshold: options.threshold,
      cooldownMs: options.cooldownMs ?? options.windowMs,
      onAlert: options.onAlert,
    };
    this.now = options.now ?? (() => Date.now());
  }

  /** Record a failure for `key` (e.g. `login:${actorId}` or `ip:${ip}`). */
  recordFailure(key: string): void {
    const t = this.now();
    const cutoff = t - this.opts.windowMs;
    const arr = (this.events.get(key) ?? []).filter((ts) => ts > cutoff);
    arr.push(t);
    this.events.set(key, arr);

    if (arr.length >= this.opts.threshold) {
      // Default "never alerted" to -Infinity so the FIRST alert always clears
      // the cooldown gate (a literal 0 would wrongly suppress early alerts when
      // the clock starts near zero, e.g. a monotonic/injected clock).
      const last = this.lastAlertAt.get(key) ?? Number.NEGATIVE_INFINITY;
      if (t - last >= this.opts.cooldownMs) {
        this.lastAlertAt.set(key, t);
        this.opts.onAlert({
          key,
          count: arr.length,
          windowMs: this.opts.windowMs,
          ts: new Date(t).toISOString(),
        });
      }
    }
  }
}

/* ===========================================================================
 * 6) EXAMPLE WIRING (Express). Illustrative — adapt to your app.
 * ---------------------------------------------------------------------------
 *
 *   import express from 'express';
 *   import { Logger, correlationMiddleware, AuditTrail, AnomalyDetector } from './logging-audit-monitoring';
 *
 *   const log = new Logger({ service: 'api', minLevel: 'info' });
 *   const audit = new AuditTrail(myAppendOnlyStore, { hmacKey: process.env.AUDIT_HMAC_KEY });
 *   const anomalies = new AnomalyDetector({
 *     windowMs: 5 * 60_000, threshold: 10,
 *     onAlert: (a) => log.error('SECURITY_ALERT_login_failures', a), // -> SIEM/pager
 *   });
 *
 *   const app = express();
 *   app.use(correlationMiddleware(log));
 *
 *   app.post('/login', async (req, res) => {
 *     const ok = await tryAuthenticate(req.body);          // your auth logic
 *     const actorId = ok ? ok.userId : undefined;          // NEVER the password
 *     await audit.record({
 *       action: ok ? 'AUTH_LOGIN_SUCCESS' : 'AUTH_LOGIN_FAILURE',
 *       outcome: ok ? 'success' : 'failure',
 *       actorId, sourceIp: req.ip, correlationId: req.correlationId,
 *       // `context` is redacted automatically — passing req.body would be scrubbed,
 *       // but prefer pickSafe to log only the fields you intend to.
 *     });
 *     if (!ok) {
 *       anomalies.recordFailure(`login:ip:${req.ip}`);
 *       req.log.warn('login_failed');                      // generic, no creds
 *       return res.status(401).json({ error: 'invalid_credentials' });
 *     }
 *     req.log.info('login_ok', { userId: actorId });
 *     res.json({ ok: true });
 *   });
 *
 *   // Scheduled integrity check (e.g. cron / worker):
 *   //   const r = await audit.verify();
 *   //   if (!r.ok) log.error('AUDIT_CHAIN_BROKEN', r);    // page someone
 * ========================================================================= */
