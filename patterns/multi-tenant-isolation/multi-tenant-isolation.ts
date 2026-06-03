/**
 * multi-tenant-isolation.ts
 * -----------------------------------------------------------------------------
 * Multi-tenant data isolation for Node/TypeScript (Express, Fastify, Next.js).
 *
 * What this gives you:
 *   1. Request-scoped TENANT CONTEXT (AsyncLocalStorage) — no globals, no passing
 *      `tenantId` through every function signature.
 *   2. Server-side TENANT RESOLUTION from a verified principal — never from a
 *      client-controlled header/body/query (stops tenant spoofing).
 *   3. A TENANT-SCOPED QUERY helper that *injects* `tenant_id` into every query
 *      and FAILS CLOSED when no tenant is in context (a forgotten scope becomes
 *      impossible, not silent).
 *   4. PostgreSQL ROW-LEVEL SECURITY (RLS) wiring as a defense-in-depth backstop
 *      (the SQL to apply is at the bottom of this file).
 *   5. IDOR/BOLA-safe FETCH-BY-ID: every external id is re-checked against the
 *      tenant; cross-tenant ids return 404 (not 403, which would confirm
 *      existence).
 *   6. MASS-ASSIGNMENT-SAFE WRITES: the server sets `tenant_id`; it is stripped
 *      from client input (stops BOPLA / moving a row into another tenant).
 *   7. PER-TENANT CACHE KEYS (no cross-tenant cache bleed).
 *   8. PER-TENANT RATE LIMITING (bounds the noisy-neighbour / DoS blast radius).
 *   9. PER-TENANT ENVELOPE ENCRYPTION with the tenant id bound into the AEAD
 *      associated data (a ciphertext for tenant A cannot be decrypted as B).
 *
 * Security philosophy enforced here:
 *   - Secure by default / deny by default: no tenant in context => DENY (throw),
 *     never "return everything".
 *   - Fail closed: any error or unknown tenant => DENY.
 *   - Validate at the trust boundary: tenant identity comes from trusted server
 *     state (verified session / verified-signature JWT / API-key lookup), never
 *     from client input.
 *   - Least privilege: the DB connects as a non-superuser, non-BYPASSRLS role.
 *   - Defense in depth: scoped repo AND RLS AND object-level checks.
 *   - Parameterized queries only. No string-concatenated SQL. No hardcoded secrets.
 *
 * OWASP: A01:2021 Broken Access Control; A02:2021 Cryptographic Failures;
 *        A04:2021 Insecure Design; API1:2023 (BOLA / cross-tenant IDOR);
 *        API3:2023 (BOPLA / mass assignment); API4:2023 (resource consumption);
 *        API5:2023 (function-level authz).
 *
 * NOTE: This hardens isolation and follows best practice. No control is
 * "unhackable". Pair with authentication, input validation, monitoring, and the
 * cross-tenant tests described in the README.
 * -----------------------------------------------------------------------------
 */

import { AsyncLocalStorage } from "node:async_hooks";
import {
  randomBytes,
  createCipheriv,
  createDecipheriv,
  timingSafeEqual,
} from "node:crypto";

/* =============================================================================
 * 1. TENANT CONTEXT (request-scoped, never a global mutable variable)
 * ========================================================================== */

/** The trusted, server-resolved identity attached to the current request. */
export interface TenantContext {
  /** The tenant the request operates within. Authoritative. */
  readonly tenantId: string;
  /** The authenticated user/principal id (for auditing + user-level checks). */
  readonly userId: string;
  /** Roles SCOPED TO THIS TENANT. "admin" here means admin *of this tenant*. */
  readonly roles: ReadonlyArray<string>;
}

const tenantStorage = new AsyncLocalStorage<TenantContext>();

/**
 * Run `fn` with the given tenant context bound for its entire async lifetime.
 * Wrap each request (and each background job) in this so downstream data access
 * can read the tenant without it being threaded through every call.
 */
export function runInTenantContext<T>(ctx: TenantContext, fn: () => T): T {
  if (!ctx.tenantId || !ctx.userId) {
    // Fail closed: never run "work" without a fully-resolved tenant.
    throw new IsolationError("Refusing to run without a resolved tenant context");
  }
  return tenantStorage.run(ctx, fn);
}

/**
 * Read the current tenant context. FAILS CLOSED: if there is no context, this
 * throws rather than returning a default — so code paths that forgot to
 * establish a tenant cannot silently operate cross-tenant or unscoped.
 */
export function requireTenant(): TenantContext {
  const ctx = tenantStorage.getStore();
  if (!ctx) {
    throw new IsolationError(
      "No tenant in context — refusing to access tenant data (fail closed)",
    );
  }
  return ctx;
}

/** Thrown on any isolation violation. Map to 404/403/500 at the edge. */
export class IsolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IsolationError";
  }
}

/** Thrown specifically when a resource is absent OR belongs to another tenant. */
export class NotFoundError extends Error {
  constructor(message = "Not found") {
    super(message);
    this.name = "NotFoundError";
  }
}

/* =============================================================================
 * 2. TENANT RESOLUTION — from TRUSTED server state only (stops spoofing)
 * ========================================================================== */

/**
 * The verified principal your auth layer produces. CRITICAL: this must come from
 * a *verified* source — a server session, a JWT whose signature you already
 * verified, or a server-side lookup of an API key — NOT from raw request input.
 *
 * `tenantMemberships` is the set of tenants this principal is actually a member
 * of; we authorize the requested tenant against it.
 */
export interface VerifiedPrincipal {
  readonly userId: string;
  readonly tenantMemberships: ReadonlyArray<{
    readonly tenantId: string;
    readonly roles: ReadonlyArray<string>;
  }>;
}

/**
 * Resolve the tenant for this request.
 *
 * `requestedTenantId` MAY come from routing (subdomain/path) as a *hint*, but it
 * is NOT trusted on its own: we verify the principal is a member of it. If no
 * tenant is requested and the principal belongs to exactly one, we use that.
 *
 * Never read the tenant from `X-Tenant-Id`, the body, or query params for
 * authorization — those are attacker-controlled.
 */
export function resolveTenantContext(
  principal: VerifiedPrincipal,
  requestedTenantId?: string,
): TenantContext {
  if (principal.tenantMemberships.length === 0) {
    throw new IsolationError("Principal has no tenant memberships");
  }

  let membership;
  if (requestedTenantId) {
    // The routing hint must match a real membership — otherwise deny.
    membership = principal.tenantMemberships.find(
      (m) => m.tenantId === requestedTenantId,
    );
    if (!membership) {
      // Caller asked for a tenant they don't belong to => deny (treat as 404).
      throw new NotFoundError();
    }
  } else if (principal.tenantMemberships.length === 1) {
    membership = principal.tenantMemberships[0];
  } else {
    // Ambiguous: principal in multiple tenants but didn't specify which.
    throw new IsolationError("Ambiguous tenant — specify the tenant explicitly");
  }

  return {
    tenantId: membership.tenantId,
    userId: principal.userId,
    roles: membership.roles,
  };
}

/* =============================================================================
 * 3. TENANT-SCOPED DATA ACCESS — inject `tenant_id`, fail closed
 * ========================================================================== */

/**
 * Minimal parameterized-query interface (compatible with `pg`'s Pool/Client).
 * Your driver: `query(text, params)` MUST use bind parameters ($1, $2, ...).
 */
export interface Queryable {
  query<R = unknown>(
    text: string,
    params?: ReadonlyArray<unknown>,
  ): Promise<{ rows: R[]; rowCount: number | null }>;
}

/**
 * A tenant-scoped data layer. Every method reads the tenant from context and
 * INJECTS the predicate; there is no method that lets a request path query
 * across tenants. All SQL is parameterized.
 *
 * This is the PRIMARY application-level isolation control. RLS (section 8) is
 * the database-level backstop beneath it.
 */
export class TenantScopedRepo {
  constructor(private readonly db: Queryable) {}

  /**
   * SELECT rows from `table`, always scoped to the current tenant. Optional
   * additional equality filters are parameterized. Identifiers (table/column
   * names) are validated against a strict allow-list pattern to prevent SQL
   * identifier injection, since they cannot be bind parameters.
   */
  async list<R = Record<string, unknown>>(
    table: string,
    filters: Readonly<Record<string, unknown>> = {},
    options: { limit?: number; offset?: number } = {},
  ): Promise<R[]> {
    const { tenantId } = requireTenant(); // throws (fail closed) if no context
    assertIdentifier(table);

    const params: unknown[] = [tenantId];
    const wheres = ["tenant_id = $1"];
    for (const [col, val] of Object.entries(filters)) {
      assertIdentifier(col);
      params.push(val);
      wheres.push(`${col} = $${params.length}`);
    }

    const limit = clampInt(options.limit ?? 50, 1, 500);
    const offset = clampInt(options.offset ?? 0, 0, 1_000_000);
    params.push(limit, offset);

    const sql =
      `SELECT * FROM ${table} WHERE ${wheres.join(" AND ")} ` +
      `ORDER BY created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`;

    const { rows } = await this.db.query<R>(sql, params);
    return rows;
  }

  /**
   * IDOR/BOLA-safe fetch-by-id. The external `id` is untrusted: we query WITH the
   * tenant predicate. A row that exists in another tenant simply isn't returned,
   * so we throw NotFoundError -> the edge maps to 404 (does NOT confirm the
   * resource exists elsewhere).
   */
  async getByIdOrThrow<R = Record<string, unknown>>(
    table: string,
    id: string,
  ): Promise<R> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);

    const sql = `SELECT * FROM ${table} WHERE id = $1 AND tenant_id = $2 LIMIT 1`;
    const { rows } = await this.db.query<R>(sql, [id, tenantId]);
    const row = rows[0];
    if (!row) throw new NotFoundError(); // not present OR not ours => 404
    return row;
  }

  /**
   * Mass-assignment-safe INSERT. The caller passes only allowed columns; we set
   * `tenant_id` ourselves from context. Any client-supplied `tenant_id` in the
   * payload is ignored (overwritten), which stops a client from creating a row
   * inside another tenant (BOPLA).
   */
  async insert<R = Record<string, unknown>>(
    table: string,
    values: Readonly<Record<string, unknown>>,
  ): Promise<R> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);

    // Server owns tenant_id; strip/override anything the client sent.
    const safe: Record<string, unknown> = { ...values, tenant_id: tenantId };
    const cols = Object.keys(safe);
    cols.forEach(assertIdentifier);

    const placeholders = cols.map((_, i) => `$${i + 1}`);
    const params = cols.map((c) => safe[c]);

    const sql =
      `INSERT INTO ${table} (${cols.join(", ")}) ` +
      `VALUES (${placeholders.join(", ")}) RETURNING *`;

    const { rows } = await this.db.query<R>(sql, params);
    return rows[0]!;
  }

  /**
   * Tenant-scoped UPDATE by id. The WHERE clause carries BOTH id and tenant_id,
   * so an update targeting another tenant's row affects zero rows (and we throw
   * 404). `tenant_id` is never updatable from `patch`.
   */
  async updateByIdOrThrow<R = Record<string, unknown>>(
    table: string,
    id: string,
    patch: Readonly<Record<string, unknown>>,
  ): Promise<R> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);

    // Defense in depth: never allow tenant_id (or id) to be moved via patch.
    const { tenant_id: _t, id: _id, ...rest } = patch as Record<string, unknown>;
    const cols = Object.keys(rest);
    if (cols.length === 0) throw new IsolationError("Empty update");
    cols.forEach(assertIdentifier);

    const sets = cols.map((c, i) => `${c} = $${i + 1}`);
    const params: unknown[] = cols.map((c) => rest[c]);
    params.push(id, tenantId);

    const sql =
      `UPDATE ${table} SET ${sets.join(", ")} ` +
      `WHERE id = $${params.length - 1} AND tenant_id = $${params.length} RETURNING *`;

    const { rows } = await this.db.query<R>(sql, params);
    const row = rows[0];
    if (!row) throw new NotFoundError(); // not present OR not ours => 404
    return row;
  }

  /** Tenant-scoped DELETE by id; cross-tenant id deletes nothing => 404. */
  async deleteByIdOrThrow(table: string, id: string): Promise<void> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);
    const sql = `DELETE FROM ${table} WHERE id = $1 AND tenant_id = $2`;
    const { rowCount } = await this.db.query(sql, [id, tenantId]);
    if (!rowCount) throw new NotFoundError();
  }
}

/**
 * Allow-list validator for SQL identifiers (table/column names). Identifiers
 * cannot be bind parameters, so we constrain them to a safe character set. This
 * is a guard for the case where a caller passes a dynamic name; prefer fixed,
 * code-controlled names where possible.
 */
function assertIdentifier(name: string): void {
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(name)) {
    throw new IsolationError(`Unsafe SQL identifier: ${JSON.stringify(name)}`);
  }
}

function clampInt(n: number, min: number, max: number): number {
  const v = Math.trunc(Number.isFinite(n) ? n : min);
  return Math.min(max, Math.max(min, v));
}

/* =============================================================================
 * 4. RLS-AWARE CONNECTION — set the tenant for the DB session (backstop)
 * ========================================================================== */

/**
 * Run a unit of work inside a transaction with the PostgreSQL RLS session
 * variable set to the current tenant. The RLS policies (see SQL at the bottom)
 * then enforce `tenant_id = current_setting('app.tenant_id')` on EVERY row,
 * independently of the application code — so even a hand-written query that
 * forgets the predicate cannot cross the tenant boundary.
 *
 * We use `set_config(..., is_local => true)` (transaction-local) bound as a
 * parameter — never string-interpolated — and connect as a non-superuser,
 * non-BYPASSRLS application role.
 */
export async function withTenantTransaction<T>(
  client: Queryable & {
    query(text: string, params?: ReadonlyArray<unknown>): Promise<unknown>;
  },
  fn: (tx: Queryable) => Promise<T>,
): Promise<T> {
  const { tenantId } = requireTenant();
  await client.query("BEGIN");
  try {
    // Transaction-local setting; parameterized (no interpolation).
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await fn(client as Queryable);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  }
}

/* =============================================================================
 * 5. PER-TENANT CACHE KEYS — no cross-tenant cache bleed
 * ========================================================================== */

/**
 * Build a cache key namespaced to the current tenant. NEVER cache tenant data
 * under a bare key like `user:42` — namespace it so tenant B can't read tenant
 * A's cached value (or overwrite it). The tenant id is derived from context, so
 * a forgotten namespace is impossible here.
 */
export function tenantCacheKey(...parts: ReadonlyArray<string>): string {
  const { tenantId } = requireTenant();
  // Reject separators in parts to avoid key-namespace confusion/collision.
  for (const p of parts) {
    if (p.includes(":")) throw new IsolationError("Cache key part may not contain ':'");
  }
  return ["t", tenantId, ...parts].join(":");
}

/** Same idea for object-storage / blob paths. */
export function tenantStoragePath(...parts: ReadonlyArray<string>): string {
  const { tenantId } = requireTenant();
  const safe = parts.map((p) => {
    if (!/^[A-Za-z0-9._-]+$/.test(p)) {
      throw new IsolationError("Unsafe storage path segment");
    }
    return p;
  });
  return ["tenants", tenantId, ...safe].join("/");
}

/* =============================================================================
 * 6. PER-TENANT RATE LIMITING — bound the noisy-neighbour blast radius
 * ========================================================================== */

/**
 * Minimal shared-store interface (e.g. backed by Redis). `incr` must be ATOMIC
 * and set a TTL on first increment (see the `rate-limiting` pattern for a full
 * atomic token-bucket; this is a fixed-window cap keyed PER TENANT).
 */
export interface CounterStore {
  /** Atomically increment `key`, returning the new count; set ttl on create. */
  incr(key: string, windowSeconds: number): Promise<number>;
}

export interface TenantRateLimit {
  /** Max requests per tenant per window. Scope a budget to EACH tenant. */
  readonly max: number;
  readonly windowSeconds: number;
}

/**
 * Enforce a per-tenant cap. One abusive tenant exhausts only ITS budget, never
 * everyone else's. Combine with per-IP / per-user limits from `rate-limiting`.
 * Returns true if allowed; throws (fail closed) if the store is unreachable on a
 * sensitive path — here we surface the error to the caller to decide.
 */
export async function enforceTenantRateLimit(
  store: CounterStore,
  bucket: string,
  limit: TenantRateLimit,
): Promise<{ allowed: boolean; count: number }> {
  const { tenantId } = requireTenant();
  assertIdentifier(bucket.replace(/[^a-z0-9_]/g, "_")); // sanity on the bucket label
  const key = `ratelimit:t:${tenantId}:${bucket}`;
  const count = await store.incr(key, limit.windowSeconds);
  return { allowed: count <= limit.max, count };
}

/* =============================================================================
 * 7. PER-TENANT ENVELOPE ENCRYPTION — key isolation + AEAD bound to tenant
 * ========================================================================== */

/**
 * KMS abstraction. In production this is AWS KMS / GCP KMS / Vault transit, etc.
 * The ROOT key never leaves the KMS. We ask the KMS to wrap/unwrap a per-tenant
 * Data Encryption Key (DEK). Never hardcode key material; load via the KMS.
 */
export interface Kms {
  /** Generate a fresh 32-byte DEK and return it plus its KMS-wrapped form. */
  generateDataKey(tenantId: string): Promise<{ plaintext: Buffer; wrapped: Buffer }>;
  /** Unwrap a previously-wrapped DEK back to plaintext (in-memory, short-lived). */
  unwrapDataKey(tenantId: string, wrapped: Buffer): Promise<Buffer>;
}

/**
 * Where wrapped per-tenant DEKs are stored (a table/row keyed by tenant).
 * The PLAINTEXT DEK is never persisted — only its KMS-wrapped form.
 */
export interface DekStore {
  getWrappedDek(tenantId: string): Promise<Buffer | null>;
  putWrappedDek(tenantId: string, wrapped: Buffer): Promise<void>;
}

const AEAD_ALGO = "aes-256-gcm" as const;
const IV_BYTES = 12; // 96-bit nonce, the standard for GCM
const TAG_BYTES = 16;

/** Versioned envelope: [version(1)][iv(12)][tag(16)][ciphertext]. */
const ENVELOPE_VERSION = 0x01;

/**
 * Encrypt `plaintext` for the CURRENT tenant.
 *
 * Defense in depth: the tenant id is bound into the AEAD ASSOCIATED DATA (AAD).
 * That means a ciphertext produced for tenant A will FAIL its authentication
 * tag if anyone ever tries to decrypt it in tenant B's context — even if the
 * keys were somehow mixed up. A fresh random IV is generated for every call
 * (nonce reuse with GCM is catastrophic). Keys are per-tenant, so a single
 * key compromise is limited to one tenant, and deleting a tenant's DEK
 * crypto-shreds that tenant's data.
 */
export async function encryptForTenant(
  kms: Kms,
  dekStore: DekStore,
  plaintext: Buffer,
): Promise<Buffer> {
  const { tenantId } = requireTenant();
  const dek = await getOrCreateTenantDek(kms, dekStore, tenantId);
  try {
    const iv = randomBytes(IV_BYTES); // unique per message
    const cipher = createCipheriv(AEAD_ALGO, dek, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad(tenantId)); // bind ciphertext to this tenant
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([Buffer.from([ENVELOPE_VERSION]), iv, tag, ct]);
  } finally {
    dek.fill(0); // best-effort scrub of the plaintext key from memory
  }
}

/**
 * Decrypt an envelope for the CURRENT tenant. If the envelope was produced for
 * another tenant (different AAD), GCM's tag verification fails and we throw —
 * fail closed, no plaintext leaks. We also re-throw a generic error so callers
 * cannot distinguish "wrong tenant" from "tampered" (avoids an oracle).
 */
export async function decryptForTenant(
  kms: Kms,
  dekStore: DekStore,
  envelope: Buffer,
): Promise<Buffer> {
  const { tenantId } = requireTenant();
  if (envelope.length < 1 + IV_BYTES + TAG_BYTES) {
    throw new IsolationError("Malformed ciphertext envelope");
  }
  if (envelope[0] !== ENVELOPE_VERSION) {
    throw new IsolationError("Unsupported ciphertext version");
  }
  const iv = envelope.subarray(1, 1 + IV_BYTES);
  const tag = envelope.subarray(1 + IV_BYTES, 1 + IV_BYTES + TAG_BYTES);
  const ct = envelope.subarray(1 + IV_BYTES + TAG_BYTES);

  const wrapped = await dekStore.getWrappedDek(tenantId);
  if (!wrapped) throw new IsolationError("No encryption key for tenant");
  const dek = await kms.unwrapDataKey(tenantId, wrapped);
  try {
    const decipher = createDecipheriv(AEAD_ALGO, dek, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad(tenantId)); // must match the encrypt-time tenant binding
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]); // throws if tag invalid
  } catch {
    // Generic failure: do not reveal whether it was wrong-tenant vs tampered.
    throw new IsolationError("Decryption failed (auth tag mismatch)");
  } finally {
    dek.fill(0);
  }
}

/** Lazily create-and-store a wrapped DEK for the tenant; return the plaintext. */
async function getOrCreateTenantDek(
  kms: Kms,
  dekStore: DekStore,
  tenantId: string,
): Promise<Buffer> {
  const existing = await dekStore.getWrappedDek(tenantId);
  if (existing) return kms.unwrapDataKey(tenantId, existing);
  const { plaintext, wrapped } = await kms.generateDataKey(tenantId);
  await dekStore.putWrappedDek(tenantId, wrapped);
  return plaintext;
}

/** Associated data binds a ciphertext to a specific tenant id. */
function aad(tenantId: string): Buffer {
  return Buffer.from(`tenant:${tenantId}`, "utf8");
}

/** Constant-time equality (use for comparing opaque tokens, not for crypto tags). */
export function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/* =============================================================================
 * 8. EXPRESS ADAPTER — establish tenant context per request, fail closed
 * ========================================================================== */

/* Minimal structural types so this file compiles without @types/express. */
type Req = {
  // Populated by your AUTH middleware from a *verified* session/JWT/API key.
  principal?: VerifiedPrincipal;
  params?: Record<string, string>;
  headers: Record<string, string | string[] | undefined>;
};
type Res = {
  status(code: number): Res;
  json(body: unknown): void;
};
type Next = (err?: unknown) => void;

/**
 * Express middleware that resolves and binds the tenant context for the request.
 *
 * Source of tenant identity (in priority): an OPTIONAL routing hint (subdomain
 * or `:tenant` route param) which is verified against the principal's
 * memberships. The `X-Tenant-Id` HEADER is deliberately NOT used for
 * authorization. Everything downstream reads from `requireTenant()`.
 */
export function tenantContextMiddleware() {
  return (req: Req, res: Res, next: Next): void => {
    try {
      const principal = req.principal; // set by your verified-auth middleware
      if (!principal) {
        res.status(401).json({ error: "unauthenticated" });
        return;
      }
      // Routing hint ONLY (e.g. /:tenant/... or a subdomain you parsed earlier).
      // NEVER trust req.headers["x-tenant-id"] for authorization.
      const hint = req.params?.tenant;
      const ctx = resolveTenantContext(principal, hint);
      runInTenantContext(ctx, () => next());
    } catch (err) {
      // Fail closed. Cross-tenant / unknown-tenant => 404 (don't confirm).
      if (err instanceof NotFoundError) {
        res.status(404).json({ error: "not_found" });
        return;
      }
      res.status(403).json({ error: "forbidden" });
    }
  };
}

/* =============================================================================
 * 9. FRAMEWORK-AGNOSTIC CORE — Fastify / Next.js / workers
 * ========================================================================== */

/**
 * For Fastify: call this in an `onRequest`/preHandler hook, then run the rest of
 * the request inside the returned context. For Next.js Route Handlers / Server
 * Actions: resolve the principal from your session, then wrap the handler body.
 *
 *   export async function GET(req: Request) {
 *     const principal = await getVerifiedPrincipal(req); // your auth
 *     return withTenant(principal, undefined, async () => {
 *       const repo = new TenantScopedRepo(db);
 *       const rows = await repo.list("invoices");
 *       return Response.json(rows);
 *     });
 *   }
 *
 * For a BACKGROUND JOB: the job payload carries `tenantId` (set when enqueued);
 * rebuild a context and `runInTenantContext` so the worker is tenant-scoped too.
 */
export async function withTenant<T>(
  principal: VerifiedPrincipal,
  requestedTenantId: string | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const ctx = resolveTenantContext(principal, requestedTenantId);
  return runInTenantContext(ctx, fn);
}

/* =============================================================================
 * 10. POSTGRES ROW-LEVEL SECURITY (RLS) — apply this once per table (backstop)
 * -----------------------------------------------------------------------------
 * This is the database-level enforcement that backs up the application repo.
 * Run as a privileged migration role. The APPLICATION connects as
 * `app_role` (non-superuser, non-BYPASSRLS). `withTenantTransaction` sets
 * `app.tenant_id` per transaction; these policies enforce it on every row.
 *
 * -- 1) A least-privilege application role (NO SUPERUSER, NO BYPASSRLS).
 * --    Superusers and BYPASSRLS roles skip RLS entirely — do not use them
 * --    for the app connection.
 * CREATE ROLE app_role LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS;
 *
 * -- 2) Enable AND FORCE RLS so even the table owner is subject to it.
 * ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
 * ALTER TABLE invoices FORCE  ROW LEVEL SECURITY;
 *
 * -- 3) Deny-by-default isolation policy: a row is visible/writable only when its
 * --    tenant_id equals the per-transaction session setting. The USING clause
 * --    filters reads/updates/deletes; WITH CHECK blocks writing a row into
 * --    another tenant (mass-assignment backstop).
 * CREATE POLICY tenant_isolation ON invoices
 *   USING      (tenant_id = current_setting('app.tenant_id', true))
 *   WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
 *
 * -- 4) Grant only what the app needs (least privilege). No table-owner rights.
 * GRANT SELECT, INSERT, UPDATE, DELETE ON invoices TO app_role;
 *
 * -- Repeat ENABLE/FORCE/POLICY/GRANT for EVERY tenant-scoped table, including
 * -- join/child tables (a policy on the parent does not cover joined tables).
 *
 * Notes:
 *  - `current_setting('app.tenant_id', true)` returns NULL if the variable is
 *    unset; with `tenant_id` NOT NULL, the comparison is NULL => no rows match,
 *    i.e. it FAILS CLOSED (no tenant set => see nothing) rather than open.
 *  - RLS is a BACKSTOP, not a replacement for the scoped repo and object-level
 *    checks. Keep all layers (defense in depth).
 * ========================================================================== */
