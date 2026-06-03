/**
 * tenant-scoped-data-access.ts — saltycodestudio-fort / examples/saas-multitenant
 * =============================================================================
 * Tenant-scoped data access for a multi-tenant SaaS backend (Node/TypeScript;
 * usable from Express, Fastify, and Next.js Route Handlers).
 *
 * This is the SPINE of the blueprint's isolation strategy — the application of
 * the `multi-tenant-isolation` and `authz-rbac-abac` patterns to the SaaS shape
 * (organizations / users / memberships / tenant-scoped resources).
 *
 * Layers implemented here (defense-in-depth; see architecture.md §3):
 *   1. Request-scoped TENANT CONTEXT (AsyncLocalStorage) — no globals.
 *   2. Server-side TENANT RESOLUTION from a verified principal's memberships —
 *      never from a client header/body/query (stops tenant spoofing).
 *   3. A TENANT-SCOPED REPOSITORY that injects `tenant_id` into every query and
 *      FAILS CLOSED when no tenant is in context (a forgotten scope is impossible).
 *   4. IDOR/BOLA-safe FETCH-BY-ID: cross-tenant ids return 404, not 403.
 *   5. MASS-ASSIGNMENT-SAFE writes: the server sets `tenant_id`; `tenant_id`/`id`
 *      are stripped from client payloads; writes go through a field allow-list.
 *   6. RLS-AWARE TRANSACTIONS: set the per-transaction `app.tenant_id` (parameterized)
 *      so PostgreSQL Row-Level Security backstops every query.
 *   7. PER-TENANT cache keys / storage paths / rate-limit buckets (no bleed).
 *   8. A worker helper to RE-ESTABLISH tenant context in background jobs.
 *
 * Security philosophy enforced here (PRINCIPLES.md):
 *   - Deny by default / fail closed : no tenant in context => throw, never "all rows".
 *   - Secure by default             : the only data path is the scoped one.
 *   - Validate at trust boundary    : tenant identity comes from trusted server state.
 *   - Least privilege               : the DB connects as a non-superuser, non-BYPASSRLS role.
 *   - Never trust client input      : client tenant_id / id are ignored on writes.
 *   - Parameterized queries only. No string-concatenated SQL. No hardcoded secrets.
 *
 * OWASP: A01:2021 Broken Access Control; A03:2021 Injection; A04:2021 Insecure
 *        Design; API1:2023 (BOLA / cross-tenant IDOR); API3:2023 (BOPLA / mass
 *        assignment); API4:2023 (resource consumption); API5:2023 (function-level
 *        authz, with role-middleware.ts).
 *
 * NOTE: Hardened, not unhackable. Pair with authentication (authn-* patterns),
 * input validation, RLS as a backstop, monitoring, and the cross-tenant tests in
 * architecture.md §11.
 * -----------------------------------------------------------------------------
 */

import { AsyncLocalStorage } from "node:async_hooks";

/* =============================================================================
 * 1. ERRORS — map to HTTP at the edge. NotFound is used for cross-tenant ids so
 *    we never confirm a resource exists in another tenant (404, not 403).
 * ========================================================================== */

/** Any isolation/invariant violation. The edge maps this to 403/500. */
export class IsolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IsolationError";
  }
}

/** Resource absent OR belongs to another tenant. The edge maps this to 404. */
export class NotFoundError extends Error {
  constructor(message = "Not found") {
    super(message);
    this.name = "NotFoundError";
  }
}

/* =============================================================================
 * 2. TENANT CONTEXT (request-scoped; never a global mutable variable)
 * ========================================================================== */

/** The trusted, server-resolved identity for the current request/job. */
export interface TenantContext {
  /** The tenant this unit of work operates within. Authoritative. */
  readonly tenantId: string;
  /** The authenticated user id (for auditing + user-level ABAC checks). */
  readonly userId: string;
  /** Roles SCOPED TO THIS TENANT. "admin" means admin *of this tenant*. */
  readonly roles: ReadonlyArray<string>;
  /** Correlation id threading logs/audit/traces for one request. */
  readonly requestId: string;
}

const tenantStorage = new AsyncLocalStorage<TenantContext>();

/**
 * Run `fn` with `ctx` bound for its entire async lifetime. Wrap each request AND
 * each background job in this so downstream access reads the tenant without it
 * being threaded through every signature. Fails closed on an incomplete context.
 */
export function runInTenantContext<T>(ctx: TenantContext, fn: () => T): T {
  if (!ctx.tenantId || !ctx.userId) {
    throw new IsolationError("Refusing to run without a resolved tenant context");
  }
  return tenantStorage.run(ctx, fn);
}

/**
 * Read the current tenant context. FAILS CLOSED: with no context this THROWS
 * rather than returning a default, so a path that forgot to establish a tenant
 * cannot silently run unscoped / cross-tenant.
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

/* =============================================================================
 * 3. TENANT RESOLUTION — from TRUSTED server state only (stops spoofing)
 * ========================================================================== */

/**
 * The verified principal your AUTHN layer produces (see authn-session /
 * authn-jwt). CRITICAL: it must come from a *verified* source — a server session,
 * a JWT whose signature you already verified, or a server-side API-key lookup —
 * NOT from raw request input. `memberships` is the set of tenants this user is
 * actually a member of, each with that tenant's roles.
 */
export interface VerifiedPrincipal {
  readonly userId: string;
  readonly memberships: ReadonlyArray<{
    readonly tenantId: string;
    readonly roles: ReadonlyArray<string>;
    readonly status: "active" | "invited" | "suspended";
  }>;
}

/**
 * Resolve the tenant context for this request.
 *
 * `requestedTenantId` MAY come from routing (subdomain / `:tenant` path) as a
 * HINT — but it is not trusted on its own: we verify the principal has an ACTIVE
 * membership of it. Never read the tenant from `X-Tenant-Id`, the body, or query
 * params for authorization (those are attacker-controlled — OWASP A01).
 *
 * Fails closed: no active membership for the requested tenant => NotFound (404,
 * does not confirm the tenant exists); ambiguous (multiple memberships, none
 * specified) => IsolationError.
 */
export function resolveTenantContext(
  principal: VerifiedPrincipal,
  requestId: string,
  requestedTenantId?: string,
): TenantContext {
  const active = principal.memberships.filter((m) => m.status === "active");
  if (active.length === 0) {
    throw new IsolationError("Principal has no active tenant memberships");
  }

  let membership: (typeof active)[number];
  if (requestedTenantId) {
    // The routing hint must match a real ACTIVE membership — otherwise deny.
    const found = active.find((m) => m.tenantId === requestedTenantId);
    // Asked for a tenant they don't belong to => deny (treat as 404).
    if (!found) throw new NotFoundError();
    membership = found;
  } else if (active.length === 1) {
    // Sole active membership. (active[0] is defined: length === 1.)
    membership = active[0]!;
  } else {
    throw new IsolationError("Ambiguous tenant — specify the tenant explicitly");
  }

  return {
    tenantId: membership.tenantId,
    userId: principal.userId,
    roles: membership.roles,
    requestId,
  };
}

/* =============================================================================
 * 4. TENANT-SCOPED DATA ACCESS — inject `tenant_id`, parameterized, fail closed
 * ========================================================================== */

/** Minimal parameterized-query interface (compatible with `pg`'s Pool/Client). */
export interface Queryable {
  query<R = unknown>(
    text: string,
    params?: ReadonlyArray<unknown>,
  ): Promise<{ rows: R[]; rowCount: number | null }>;
}

/** A column = value equality filter; values are always bound as parameters. */
export type EqFilters = Readonly<Record<string, unknown>>;

/**
 * Tenant-scoped data layer. Every method reads the tenant from context and
 * INJECTS the predicate; there is no method that queries across tenants from a
 * request path. All SQL is PARAMETERIZED. Identifiers (table/column names) cannot
 * be bind parameters, so they are allow-listed against a strict pattern.
 *
 * This is the PRIMARY application-level isolation control; RLS (§6) is the
 * database-level backstop beneath it.
 */
export class TenantScopedRepo {
  constructor(private readonly db: Queryable) {}

  /** SELECT rows from `table`, always scoped to the current tenant. */
  async list<R = Record<string, unknown>>(
    table: string,
    filters: EqFilters = {},
    options: { limit?: number; offset?: number; orderBy?: string } = {},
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

    // Allow-list the sort column; default to created_at. Never interpolate raw input.
    const orderCol = options.orderBy ?? "created_at";
    assertIdentifier(orderCol);

    const limit = clampInt(options.limit ?? 50, 1, 500);
    const offset = clampInt(options.offset ?? 0, 0, 1_000_000);
    params.push(limit, offset);

    const sql =
      `SELECT * FROM ${table} WHERE ${wheres.join(" AND ")} ` +
      `ORDER BY ${orderCol} DESC ` +
      `LIMIT $${params.length - 1} OFFSET $${params.length}`;

    const { rows } = await this.db.query<R>(sql, params);
    return rows;
  }

  /**
   * IDOR/BOLA-safe fetch-by-id. The external `id` is untrusted: we query WITH the
   * tenant predicate. A row in another tenant simply isn't returned, so we throw
   * NotFoundError => the edge maps it to 404 (does NOT confirm it exists elsewhere).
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
   * Mass-assignment-safe INSERT. The caller passes only allow-listed columns;
   * the server sets `tenant_id` from context, overriding anything the client sent.
   * This stops a client creating a row inside another tenant (BOPLA / OWASP API3).
   */
  async insert<R = Record<string, unknown>>(
    table: string,
    values: Readonly<Record<string, unknown>>,
    allowedColumns: ReadonlyArray<string>,
  ): Promise<R> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);

    // Only allow-listed fields survive; then the server owns tenant_id.
    const picked = pickAllowed(values, allowedColumns);
    const safe: Record<string, unknown> = { ...picked, tenant_id: tenantId };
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
   * so an update targeting another tenant's row affects zero rows (=> 404).
   * `tenant_id` and `id` are never updatable; only allow-listed fields are set.
   */
  async updateByIdOrThrow<R = Record<string, unknown>>(
    table: string,
    id: string,
    patch: Readonly<Record<string, unknown>>,
    allowedColumns: ReadonlyArray<string>,
  ): Promise<R> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);

    const safe = pickAllowed(patch, allowedColumns);
    // Defense in depth: tenant_id / id can never move via patch.
    delete (safe as Record<string, unknown>).tenant_id;
    delete (safe as Record<string, unknown>).id;
    const cols = Object.keys(safe);
    if (cols.length === 0) throw new IsolationError("Empty update");
    cols.forEach(assertIdentifier);

    const sets = cols.map((c, i) => `${c} = $${i + 1}`);
    const params: unknown[] = cols.map((c) => (safe as Record<string, unknown>)[c]);
    params.push(id, tenantId);

    const sql =
      `UPDATE ${table} SET ${sets.join(", ")}, updated_at = now() ` +
      `WHERE id = $${params.length - 1} AND tenant_id = $${params.length} RETURNING *`;

    const { rows } = await this.db.query<R>(sql, params);
    const row = rows[0];
    if (!row) throw new NotFoundError(); // not present OR not ours => 404
    return row;
  }

  /** Tenant-scoped DELETE by id; a cross-tenant id deletes nothing => 404. */
  async deleteByIdOrThrow(table: string, id: string): Promise<void> {
    const { tenantId } = requireTenant();
    assertIdentifier(table);
    const sql = `DELETE FROM ${table} WHERE id = $1 AND tenant_id = $2`;
    const { rowCount } = await this.db.query(sql, [id, tenantId]);
    if (!rowCount) throw new NotFoundError();
  }
}

/**
 * Pick ONLY allow-listed keys from untrusted input. Mass assignment of privileged
 * fields (tenant_id, role, owner_user_id, is_admin) is impossible because they are
 * simply not copied. Never spread `req.body` into a write. (OWASP API3 / BOPLA.)
 */
export function pickAllowed(
  input: unknown,
  allowed: ReadonlyArray<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (input === null || typeof input !== "object") return out;
  const src = input as Record<string, unknown>;
  for (const key of allowed) {
    if (Object.prototype.hasOwnProperty.call(src, key)) out[key] = src[key];
  }
  return out;
}

/**
 * Allow-list validator for SQL identifiers (table/column names). Identifiers
 * cannot be bind parameters, so we constrain them to a safe character set; this
 * guards the dynamic-name case. Prefer fixed, code-controlled names where possible.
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
 * 5. PER-TENANT NAMESPACING — no cross-tenant cache/storage/bucket bleed
 * ========================================================================== */

/** Cache key namespaced to the current tenant (`t:{tenantId}:...`). */
export function tenantCacheKey(...parts: ReadonlyArray<string>): string {
  const { tenantId } = requireTenant();
  for (const p of parts) {
    if (p.includes(":")) throw new IsolationError("Cache key part may not contain ':'");
  }
  return ["t", tenantId, ...parts].join(":");
}

/** Object-storage / blob path namespaced to the current tenant. */
export function tenantStoragePath(...parts: ReadonlyArray<string>): string {
  const { tenantId } = requireTenant();
  const safe = parts.map((p) => {
    if (!/^[A-Za-z0-9._-]+$/.test(p)) throw new IsolationError("Unsafe storage path segment");
    return p;
  });
  return ["tenants", tenantId, ...safe].join("/");
}

/** Per-tenant rate-limit bucket key (bounds the noisy-neighbour blast radius). */
export function tenantRateLimitKey(bucket: string): string {
  const { tenantId } = requireTenant();
  if (!/^[a-z0-9_]{1,64}$/.test(bucket)) {
    throw new IsolationError("Unsafe rate-limit bucket label");
  }
  return `ratelimit:t:${tenantId}:${bucket}`;
}

/* =============================================================================
 * 6. RLS-AWARE TRANSACTION — set `app.tenant_id` for the DB session (backstop)
 * -----------------------------------------------------------------------------
 * The RLS policies (SQL at the bottom) enforce
 *   tenant_id = current_setting('app.tenant_id')::uuid
 * on EVERY row, independently of the app code — so even a hand-written query that
 * forgets the predicate cannot cross the tenant boundary. We set the value with
 * set_config(..., is_local => true) bound as a PARAMETER (never interpolated), and
 * the app connects as a non-superuser, non-BYPASSRLS role.
 * ========================================================================== */

export async function withTenantTransaction<T>(
  client: Queryable,
  fn: (tx: Queryable) => Promise<T>,
): Promise<T> {
  const { tenantId } = requireTenant();
  await client.query("BEGIN");
  try {
    // Transaction-local; parameterized (no interpolation). NULL => fail closed.
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  }
}

/* =============================================================================
 * 7. EXPRESS ADAPTER — establish tenant context per request, fail closed
 * ========================================================================== */

/* Minimal structural types so this file compiles without @types/express. */
type Req = {
  // Populated by your AUTHN middleware from a *verified* session/JWT/API key.
  principal?: VerifiedPrincipal;
  params?: Record<string, string>;
  headers: Record<string, string | string[] | undefined>;
  id?: string; // request id (e.g. from a request-id middleware)
};
type Res = { status(code: number): Res; json(body: unknown): void };
type Next = (err?: unknown) => void;

/**
 * Express middleware: resolve and bind the tenant context for the request.
 * Tenant identity source (priority): an OPTIONAL routing hint (a `:tenant` route
 * param or a subdomain you parsed earlier), verified against the principal's
 * ACTIVE memberships. The `X-Tenant-Id` header is deliberately NOT used for authz.
 */
export function tenantContextMiddleware() {
  return (req: Req, res: Res, next: Next): void => {
    try {
      const principal = req.principal; // set by verified-auth middleware
      if (!principal) {
        res.status(401).json({ error: "unauthenticated" });
        return;
      }
      const requestId = typeof req.id === "string" ? req.id : cryptoRandomId();
      const hint = req.params?.tenant; // routing hint ONLY — never a client header
      const ctx = resolveTenantContext(principal, requestId, hint);
      runInTenantContext(ctx, () => next());
    } catch (err) {
      // Fail closed. Cross-tenant / unknown-tenant => 404 (don't confirm existence).
      if (err instanceof NotFoundError) {
        res.status(404).json({ error: "not_found" });
        return;
      }
      res.status(403).json({ error: "forbidden" });
    }
  };
}

/* =============================================================================
 * 8. FRAMEWORK-AGNOSTIC CORE — Fastify / Next.js / background workers
 * ========================================================================== */

/**
 * For Fastify: call in an onRequest/preHandler hook. For Next.js Route Handlers:
 * resolve the principal from your session, then wrap the handler body:
 *
 *   export async function GET(req: Request) {
 *     const principal = await getVerifiedPrincipal(req);   // your authn
 *     return withTenant(principal, reqId, undefined, async () => {
 *       const repo = new TenantScopedRepo(db);
 *       return Response.json(await repo.list("projects"));
 *     });
 *   }
 */
export async function withTenant<T>(
  principal: VerifiedPrincipal,
  requestId: string,
  requestedTenantId: string | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const ctx = resolveTenantContext(principal, requestId, requestedTenantId);
  return runInTenantContext(ctx, fn);
}

/**
 * BACKGROUND JOB helper (stops T14: a worker running with no tenant context that
 * fails open). The job payload carries `tenantId` (and the enqueuing user/roles),
 * captured when the job was enqueued INSIDE a tenant context. The worker rebuilds
 * a context and runs scoped — the repo still fails closed if the payload is bad.
 */
export interface TenantJobPayload {
  readonly tenantId: string;
  readonly userId: string;
  readonly roles: ReadonlyArray<string>;
  readonly requestId: string;
}

export async function runJobInTenantContext<T>(
  payload: TenantJobPayload,
  fn: () => Promise<T>,
): Promise<T> {
  if (!payload?.tenantId || !payload?.userId) {
    // Fail closed: never process a job without a fully-resolved tenant.
    throw new IsolationError("Job payload missing tenant context");
  }
  const ctx: TenantContext = {
    tenantId: payload.tenantId,
    userId: payload.userId,
    roles: payload.roles ?? [],
    requestId: payload.requestId,
  };
  return runInTenantContext(ctx, fn);
}

/** Small non-crypto-strong id helper for correlation only (not a secret). */
function cryptoRandomId(): string {
  // Uses Web Crypto if available; correlation ids are not security-sensitive.
  const g = globalThis as { crypto?: { randomUUID?: () => string } };
  return g.crypto?.randomUUID?.() ?? `req_${Date.now()}_${Math.random().toString(36).slice(2)}`;
}

/* =============================================================================
 * 9. POSTGRES SCHEMA + ROW-LEVEL SECURITY (RLS) — apply once (defense-in-depth)
 * -----------------------------------------------------------------------------
 * Run as a privileged MIGRATION role. The APPLICATION connects as `app_role`
 * (non-superuser, non-BYPASSRLS). `withTenantTransaction` sets `app.tenant_id`
 * per transaction; these policies enforce it on every row.
 *
 *   -- 1) Core tenant + identity tables.
 *   CREATE TABLE organizations (
 *     id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 *     slug               text UNIQUE NOT NULL,
 *     name               text NOT NULL,
 *     status             text NOT NULL DEFAULT 'active'
 *                          CHECK (status IN ('active','suspended','deleted')),
 *     plan               text NOT NULL DEFAULT 'free',
 *     seats              integer NOT NULL DEFAULT 1,
 *     stripe_customer_id text UNIQUE,
 *     created_at         timestamptz NOT NULL DEFAULT now()
 *   );
 *
 *   CREATE TABLE users (
 *     id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 *     email         citext UNIQUE NOT NULL,          -- citext: case-insensitive
 *     password_hash text NOT NULL,                   -- argon2id (password-hashing)
 *     status        text NOT NULL DEFAULT 'active',
 *     created_at    timestamptz NOT NULL DEFAULT now()
 *   );
 *
 *   -- Roles are TENANT-SCOPED. "admin" = admin of THIS tenant, never global.
 *   CREATE TABLE memberships (
 *     tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 *     user_id    uuid NOT NULL REFERENCES users(id)         ON DELETE CASCADE,
 *     roles      text[] NOT NULL DEFAULT '{member}',
 *     status     text NOT NULL DEFAULT 'active'
 *                  CHECK (status IN ('active','invited','suspended')),
 *     created_at timestamptz NOT NULL DEFAULT now(),
 *     PRIMARY KEY (tenant_id, user_id)
 *   );
 *
 *   -- 2) A tenant-scoped business table (repeat the shape for each).
 *   CREATE TABLE projects (
 *     id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 *     tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 *     owner_user_id uuid REFERENCES users(id),
 *     name          text NOT NULL,
 *     created_at    timestamptz NOT NULL DEFAULT now(),
 *     updated_at    timestamptz NOT NULL DEFAULT now()
 *   );
 *   CREATE INDEX ON projects (tenant_id);            -- isolation is also the access path
 *
 *   -- 3) Least-privilege application role: NO SUPERUSER, NO BYPASSRLS.
 *   --    Superusers / BYPASSRLS roles skip RLS entirely — never use them for the app.
 *   CREATE ROLE app_role LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS;
 *
 *   -- 4) Enable AND FORCE RLS so even the table owner is subject to it.
 *   ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
 *   ALTER TABLE projects FORCE  ROW LEVEL SECURITY;
 *
 *   -- 5) Deny-by-default isolation policy. USING filters reads/updates/deletes;
 *   --    WITH CHECK blocks writing a row into another tenant (mass-assignment
 *   --    backstop). An unset app.tenant_id => current_setting(...) is NULL =>
 *   --    NULL = tenant_id is never true => NO rows match => FAIL CLOSED.
 *   CREATE POLICY tenant_isolation ON projects
 *     USING      (tenant_id = current_setting('app.tenant_id', true)::uuid)
 *     WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
 *
 *   -- 6) Grant only what the app needs (least privilege; no owner rights).
 *   GRANT SELECT, INSERT, UPDATE, DELETE ON projects TO app_role;
 *
 *   -- Repeat ENABLE/FORCE/POLICY/GRANT for EVERY tenant-scoped table, including
 *   -- join/child tables (a policy on the parent does NOT cover joined tables).
 *
 * Notes:
 *   - RLS is a BACKSTOP, not a replacement for the scoped repo + object-level
 *     checks. Keep all layers (defense in depth).
 *   - Verify app_role is NOT a superuser and cannot SET ROLE to one (architecture.md §11).
 * ========================================================================== */
