/**
 * api-bola-idor-mass-assignment.ts
 * -----------------------------------------------------------------------------
 * Hardened API object-level authorization. Defends against:
 *   - BOLA / IDOR              (OWASP API1:2023) — verify OWNERSHIP, not just auth
 *   - Mass assignment (BOPLA)  (OWASP API3:2023) — ALLOWLIST writable fields
 *   - Excessive data exposure  (OWASP API3:2023) — ALLOWLIST returned fields (DTO)
 *   - Unbounded queries        (OWASP API4:2023) — CAP pagination
 *
 * Security philosophy enforced here:
 *   - Verify at trust boundaries; never trust client input.
 *   - Secure-by-default / deny-by-default / fail-closed: a missing or foreign
 *     object resolves to 404; any unexpected error denies access.
 *   - Least privilege: the client may write only an explicit allowlist of
 *     fields; the SERVER sets owner/tenant/role/timestamps.
 *   - Defense in depth: ownership lives in the QUERY, the input allowlist in the
 *     SCHEMA, the output allowlist in the DTO, and the cap in the paginator.
 *
 * Runnable in context for Express, Fastify, and Next.js (node-ts). The repository
 * stubs below use PARAMETERIZED queries only (shown as `db.query(text, params)`).
 * Replace the in-memory store with your real data layer — keep the parameterized
 * shape; never string-concatenate SQL.
 *
 * Depends on `zod` for schema-based allowlisting:  npm i zod
 *
 * NOTE: This hardens API authorization and follows best practice. No control is
 * "unhackable"; pair with authentication, a central authz policy (see the
 * `authz-rbac-abac` pattern), rate limiting, logging, and monitoring.
 * -----------------------------------------------------------------------------
 */

import { z } from "zod";

/* =============================================================================
 * 1. DOMAIN MODEL
 *
 * The full persisted row contains SENSITIVE and SERVER-OWNED fields that must
 * NEVER be (a) writable from client input or (b) serialized to a response.
 * ========================================================================== */

/** The full DB row. Note the fields that must never leak or be client-set. */
export interface DocumentRow {
  readonly id: string;
  /** Owning user. SERVER-OWNED — never set or trusted from client input. */
  readonly ownerId: string;
  /** Tenant for multi-tenant isolation. SERVER-OWNED. */
  readonly tenantId: string;
  title: string;
  body: string;
  /** SERVER-OWNED privileged field — client must never be able to set this. */
  visibility: "private" | "shared" | "public";
  /** SENSITIVE — internal only, must never appear in a client response. */
  readonly internalRiskScore: number;
  /** SENSITIVE — must never appear in a client response. */
  readonly storageKey: string;
  readonly createdAt: string;
  updatedAt: string;
}

/**
 * The authenticated subject. CRITICAL: this MUST be derived from a trusted
 * server-side source (a verified session or a JWT whose signature you verified)
 * — NEVER from a request body, query string, cookie, or unverified header.
 */
export interface Subject {
  readonly id: string;
  readonly tenantId: string;
  readonly roles: ReadonlyArray<string>;
}

const isAdmin = (s: Subject): boolean => s.roles.includes("admin");

/* =============================================================================
 * 2. INPUT ALLOWLISTS  (defeat MASS ASSIGNMENT / BOPLA — OWASP API3:2023)
 *
 * The schema names EXACTLY the fields a client may write. `.strict()` makes
 * unknown keys a validation error, so `role`, `ownerId`, `tenantId`,
 * `visibility` smuggled in the body are rejected — not silently written.
 * Privileged/server-owned fields are STRUCTURALLY ABSENT from these types, so
 * they cannot be mass-assigned even if validation were bypassed.
 * ========================================================================== */

/** Fields the client may set when CREATING a document. Nothing else. */
export const CreateDocumentInput = z
  .object({
    title: z.string().trim().min(1).max(200),
    body: z.string().max(100_000),
    // NOTE: visibility intentionally restricted; "public" requires a separate,
    // explicitly authorized action — clients can't self-publish via create.
    visibility: z.enum(["private", "shared"]).default("private"),
  })
  .strict(); // reject unknown keys (e.g. ownerId, role, internalRiskScore)
export type CreateDocumentInput = z.infer<typeof CreateDocumentInput>;

/** Fields the client may change when UPDATING. All optional; none privileged. */
export const UpdateDocumentInput = z
  .object({
    title: z.string().trim().min(1).max(200).optional(),
    body: z.string().max(100_000).optional(),
    visibility: z.enum(["private", "shared"]).optional(),
  })
  .strict()
  .refine((o) => Object.keys(o).length > 0, { message: "no updatable fields provided" });
export type UpdateDocumentInput = z.infer<typeof UpdateDocumentInput>;

/* =============================================================================
 * 3. OUTPUT DTO  (defeat EXCESSIVE DATA EXPOSURE — OWASP API3:2023)
 *
 * Never serialize the raw row. Map it through an explicit projection that
 * allowlists safe fields. `internalRiskScore` and `storageKey` are absent here,
 * so they CANNOT leak even if a future dev forgets — they were never added.
 * ========================================================================== */

export interface DocumentDTO {
  id: string;
  title: string;
  body: string;
  visibility: DocumentRow["visibility"];
  ownerId: string; // safe to echo to the owner; useful for clients
  createdAt: string;
  updatedAt: string;
}

/** The ONLY way a document should reach the client. Allowlist on the way out. */
export function toDocumentDTO(row: DocumentRow): DocumentDTO {
  return {
    id: row.id,
    title: row.title,
    body: row.body,
    visibility: row.visibility,
    ownerId: row.ownerId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/* =============================================================================
 * 4. PAGINATION CAP  (defeat UNBOUNDED QUERIES — OWASP API4:2023)
 *
 * Clamp the client-supplied limit to a hard maximum, fail-closed on garbage,
 * and use opaque cursor pagination (keyset) so a request can never pull an
 * unbounded result set.
 * ========================================================================== */

const PAGE_LIMIT_DEFAULT = 20;
const PAGE_LIMIT_MAX = 100; // hard cap — no request may exceed this

export interface PageParams {
  readonly limit: number;
  /** Opaque keyset cursor (the id to read after). undefined = first page. */
  readonly cursor?: string;
}

/**
 * Parse + clamp pagination input. Never trusts the client's number directly:
 *  - non-numeric / negative / zero -> default
 *  - anything above the cap        -> clamped to the cap (fail-closed bound)
 */
export function parsePageParams(raw: {
  limit?: unknown;
  cursor?: unknown;
}): PageParams {
  let limit = PAGE_LIMIT_DEFAULT;
  const n = Number(raw.limit);
  if (Number.isFinite(n) && n >= 1) {
    limit = Math.min(Math.floor(n), PAGE_LIMIT_MAX); // clamp to the hard cap
  }
  const cursor =
    typeof raw.cursor === "string" && raw.cursor.length > 0 && raw.cursor.length <= 256
      ? raw.cursor
      : undefined;
  return { limit, cursor };
}

export interface Page<T> {
  items: T[];
  /** Cursor for the next page, or null when exhausted. */
  nextCursor: string | null;
}

/* =============================================================================
 * 5. REPOSITORY  (ownership lives in the QUERY — defense in depth)
 *
 * Every read/write is SCOPED to the subject's tenant in the SQL itself, using
 * PARAMETERIZED queries. Even if a handler forgot its ownership assert, a
 * cross-tenant object simply isn't returned. This is the second layer that
 * stops BOLA/IDOR.
 *
 * The in-memory Map below stands in for a real DB; `db.query(text, params)`
 * shows the parameterized shape you must keep with Postgres/MySQL/etc.
 * ========================================================================== */

export interface Db {
  // Parameterized query interface — params are bound, never interpolated.
  query<T>(text: string, params: ReadonlyArray<unknown>): Promise<T[]>;
}

export class DocumentRepository {
  // Demo store only. In production this is your SQL/ORM layer via `this.db`.
  private readonly store = new Map<string, DocumentRow>();
  constructor(private readonly db?: Db) {}

  /**
   * Fetch ONE document, SCOPED to the subject's tenant. Returns null if it does
   * not exist OR belongs to another tenant — the caller cannot tell which
   * (no existence leak). This is the core BOLA/IDOR defense at the data layer.
   */
  async findOwnedById(id: string, subject: Subject): Promise<DocumentRow | null> {
    if (this.db) {
      // Parameterized — id and tenantId are BOUND, never concatenated.
      const rows = await this.db.query<DocumentRow>(
        `SELECT * FROM documents WHERE id = $1 AND tenant_id = $2 LIMIT 1`,
        [id, subject.tenantId],
      );
      const row = rows[0] ?? null;
      // Admins may cross OWNER boundaries within their tenant; non-admins may
      // not. Tenant scoping above is enforced for everyone.
      if (!row) return null;
      if (!isAdmin(subject) && row.ownerId !== subject.id && row.visibility === "private") {
        return null; // fail-closed: hide private docs owned by others
      }
      return row;
    }
    // In-memory fallback mirrors the same scoping semantics.
    const row = this.store.get(id);
    if (!row) return null;
    if (row.tenantId !== subject.tenantId) return null; // tenant isolation
    if (!isAdmin(subject) && row.ownerId !== subject.id && row.visibility === "private") {
      return null;
    }
    return row;
  }

  /** List the subject's tenant docs, bounded by the (already clamped) limit. */
  async listOwned(subject: Subject, page: PageParams): Promise<Page<DocumentRow>> {
    if (this.db) {
      // Keyset pagination, parameterized, with the clamped limit + 1 to detect
      // whether a next page exists. tenant_id is bound — never interpolated.
      const rows = await this.db.query<DocumentRow>(
        `SELECT * FROM documents
           WHERE tenant_id = $1
             AND ($2::text IS NULL OR id > $2)
           ORDER BY id ASC
           LIMIT $3`,
        [subject.tenantId, page.cursor ?? null, page.limit + 1],
      );
      return this.toPage(rows, page.limit);
    }
    const all = [...this.store.values()]
      .filter((r) => r.tenantId === subject.tenantId)
      .filter((r) => (page.cursor ? r.id > page.cursor : true))
      .sort((a, b) => (a.id < b.id ? -1 : 1))
      .slice(0, page.limit + 1);
    return this.toPage(all, page.limit);
  }

  private toPage(rows: DocumentRow[], limit: number): Page<DocumentRow> {
    const hasMore = rows.length > limit;
    const items = hasMore ? rows.slice(0, limit) : rows;
    return { items, nextCursor: hasMore ? items[items.length - 1].id : null };
  }

  /**
   * Create from an ALREADY-VALIDATED, allowlisted input. The SERVER sets
   * ownerId/tenantId/timestamps/internal fields — they are NOT taken from the
   * client. This is the create-side mass-assignment defense.
   */
  async create(input: CreateDocumentInput, subject: Subject): Promise<DocumentRow> {
    const now = new Date().toISOString();
    const row: DocumentRow = {
      id: cryptoRandomId(),
      ownerId: subject.id, // server-owned
      tenantId: subject.tenantId, // server-owned
      title: input.title,
      body: input.body,
      visibility: input.visibility, // from the constrained enum only
      internalRiskScore: 0, // server-owned, never client-set
      storageKey: `docs/${subject.tenantId}/${cryptoRandomId()}`, // server-owned
      createdAt: now,
      updatedAt: now,
    };
    if (this.db) {
      await this.db.query(
        `INSERT INTO documents
           (id, owner_id, tenant_id, title, body, visibility, internal_risk_score, storage_key, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [
          row.id, row.ownerId, row.tenantId, row.title, row.body, row.visibility,
          row.internalRiskScore, row.storageKey, row.createdAt, row.updatedAt,
        ],
      );
    } else {
      this.store.set(row.id, row);
    }
    return row;
  }

  /**
   * Apply an ALREADY-VALIDATED, allowlisted patch to an OWNED row. The patch
   * type cannot contain privileged fields, so only safe columns can change.
   */
  async update(
    existing: DocumentRow,
    patch: UpdateDocumentInput,
  ): Promise<DocumentRow> {
    // Build the next row from ONLY allowlisted fields. No spread of client body.
    const updated: DocumentRow = {
      ...existing,
      title: patch.title ?? existing.title,
      body: patch.body ?? existing.body,
      visibility: patch.visibility ?? existing.visibility,
      updatedAt: new Date().toISOString(),
    };
    if (this.db) {
      await this.db.query(
        `UPDATE documents
            SET title = $1, body = $2, visibility = $3, updated_at = $4
          WHERE id = $5 AND tenant_id = $6`, // re-scoped — defense in depth
        [updated.title, updated.body, updated.visibility, updated.updatedAt, updated.id, updated.tenantId],
      );
    } else {
      this.store.set(updated.id, updated);
    }
    return updated;
  }
}

/** Cryptographically-strong opaque id (raises enumeration cost; NOT authz). */
function cryptoRandomId(): string {
  // Node 16+/18+ global crypto; falls back to require for older runtimes.
  const c: Crypto =
    (globalThis as { crypto?: Crypto }).crypto ??
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    (require("node:crypto").webcrypto as Crypto);
  const bytes = new Uint8Array(16);
  c.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/* =============================================================================
 * 6. ERRORS  (fail-closed mapping; 404 to avoid existence leaks)
 * ========================================================================== */

export class HttpError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "HttpError";
  }
}
/** Use 404 (not 403) so the caller can't learn which ids exist. */
export const notFound = () => new HttpError(404, "Not found");
export const badRequest = (m: string) => new HttpError(400, m);

/* =============================================================================
 * 7. CORE USE-CASES  (framework-agnostic; the security lives HERE)
 *
 * These functions take an already-authenticated Subject and the raw client
 * input, and enforce: input allowlist -> ownership-scoped load -> ownership
 * assert -> output DTO. Wire them into any framework (sections 8-10).
 * ========================================================================== */

export async function getDocument(
  repo: DocumentRepository,
  subject: Subject,
  rawId: unknown,
): Promise<DocumentDTO> {
  const id = z.string().min(1).max(256).parse(rawId); // validate the id itself
  // Ownership-scoped load. Foreign/missing => null => 404. Defeats BOLA/IDOR.
  const row = await repo.findOwnedById(id, subject);
  if (!row) throw notFound(); // fail-closed, no existence leak
  return toDocumentDTO(row); // allowlist on output — no excessive exposure
}

export async function listDocuments(
  repo: DocumentRepository,
  subject: Subject,
  rawQuery: { limit?: unknown; cursor?: unknown },
): Promise<Page<DocumentDTO>> {
  const page = parsePageParams(rawQuery); // limit is CLAMPED to the cap here
  const result = await repo.listOwned(subject, page);
  return { items: result.items.map(toDocumentDTO), nextCursor: result.nextCursor };
}

export async function createDocument(
  repo: DocumentRepository,
  subject: Subject,
  rawBody: unknown,
): Promise<DocumentDTO> {
  // Allowlist parse: unknown keys (role, ownerId, ...) are REJECTED here.
  const input = CreateDocumentInput.parse(rawBody);
  const row = await repo.create(input, subject); // server sets owner/tenant
  return toDocumentDTO(row);
}

export async function updateDocument(
  repo: DocumentRepository,
  subject: Subject,
  rawId: unknown,
  rawBody: unknown,
): Promise<DocumentDTO> {
  const id = z.string().min(1).max(256).parse(rawId);
  const patch = UpdateDocumentInput.parse(rawBody); // allowlist; strict()
  // Load SCOPED to the subject FIRST. Can't update what you can't own/see.
  const existing = await repo.findOwnedById(id, subject);
  if (!existing) throw notFound(); // fail-closed
  // Belt-and-suspenders ownership assert on the persisted record (not on any
  // client-supplied owner id). Admins are allowed within-tenant by findOwnedById.
  if (!isAdmin(subject) && existing.ownerId !== subject.id) throw notFound();
  const row = await repo.update(existing, patch);
  return toDocumentDTO(row);
}

/* =============================================================================
 * 8. EXPRESS  — thin adapters; `req.subject` is set by your AUTH middleware
 *    (verified session/JWT). NEVER read identity from the body/query.
 * ========================================================================== */

// Pseudo-types so this file type-checks without express installed.
type ExpressReq = {
  params: Record<string, string>;
  query: Record<string, unknown>;
  body: unknown;
  subject?: Subject; // populated by trusted auth middleware upstream
};
type ExpressRes = {
  status: (code: number) => ExpressRes;
  json: (body: unknown) => void;
};

/** Resolve the trusted subject or fail closed (401). */
function requireSubject(req: ExpressReq): Subject {
  if (!req.subject) throw new HttpError(401, "Unauthorized");
  return req.subject;
}

export function makeExpressHandlers(repo: DocumentRepository) {
  const wrap =
    (fn: (req: ExpressReq, res: ExpressRes) => Promise<void>) =>
    async (req: ExpressReq, res: ExpressRes) => {
      try {
        await fn(req, res);
      } catch (err) {
        // Fail-closed error mapping: known HttpError -> its status; anything
        // unexpected -> 500. Validation errors from zod -> 400.
        if (err instanceof HttpError) {
          res.status(err.status).json({ error: err.message });
        } else if (err instanceof z.ZodError) {
          res.status(400).json({ error: "Invalid input", details: err.issues });
        } else {
          res.status(500).json({ error: "Internal Server Error" });
        }
      }
    };

  return {
    get: wrap(async (req, res) => {
      const dto = await getDocument(repo, requireSubject(req), req.params.id);
      res.status(200).json(dto);
    }),
    list: wrap(async (req, res) => {
      const page = await listDocuments(repo, requireSubject(req), req.query);
      res.status(200).json(page);
    }),
    create: wrap(async (req, res) => {
      const dto = await createDocument(repo, requireSubject(req), req.body);
      res.status(201).json(dto);
    }),
    update: wrap(async (req, res) => {
      const dto = await updateDocument(repo, requireSubject(req), req.params.id, req.body);
      res.status(200).json(dto);
    }),
  };
}

/*
 * Mount example (Express):
 *
 *   const repo = new DocumentRepository(db);
 *   const h = makeExpressHandlers(repo);
 *   app.get("/api/documents", h.list);
 *   app.get("/api/documents/:id", h.get);
 *   app.post("/api/documents", h.create);
 *   app.patch("/api/documents/:id", h.update);
 *   // `requireAuth` (verifies session/JWT, sets req.subject) MUST run first.
 */

/* =============================================================================
 * 9. FASTIFY  — same use-cases, Fastify-shaped adapter.
 * ========================================================================== */

type FastifyReq = {
  params: { id?: string };
  query: Record<string, unknown>;
  body: unknown;
  subject?: Subject; // set by an auth preHandler (verified session/JWT)
};
type FastifyReply = {
  code: (c: number) => FastifyReply;
  send: (b: unknown) => void;
};

export function makeFastifyHandlers(repo: DocumentRepository) {
  const subj = (req: FastifyReq): Subject => {
    if (!req.subject) throw new HttpError(401, "Unauthorized");
    return req.subject;
  };
  const handle =
    (fn: (req: FastifyReq, reply: FastifyReply) => Promise<void>) =>
    async (req: FastifyReq, reply: FastifyReply) => {
      try {
        await fn(req, reply);
      } catch (err) {
        if (err instanceof HttpError) reply.code(err.status).send({ error: err.message });
        else if (err instanceof z.ZodError)
          reply.code(400).send({ error: "Invalid input", details: err.issues });
        else reply.code(500).send({ error: "Internal Server Error" });
      }
    };

  return {
    get: handle(async (req, reply) => {
      reply.code(200).send(await getDocument(repo, subj(req), req.params.id));
    }),
    list: handle(async (req, reply) => {
      reply.code(200).send(await listDocuments(repo, subj(req), req.query));
    }),
    create: handle(async (req, reply) => {
      reply.code(201).send(await createDocument(repo, subj(req), req.body));
    }),
    update: handle(async (req, reply) => {
      reply.code(200).send(await updateDocument(repo, subj(req), req.params.id, req.body));
    }),
  };
}

/* =============================================================================
 * 10. NEXT.JS  — App Router route handler example.
 *
 * `getSubjectFromRequest` MUST verify a session/JWT server-side and return the
 * trusted subject (or null). NEVER trust identity from the body/query/headers.
 * ========================================================================== */

/**
 * Example: app/api/documents/[id]/route.ts
 *
 *   import { NextRequest, NextResponse } from "next/server";
 *   import { DocumentRepository, getDocument, updateDocument, HttpError } from "...";
 *   import { ZodError } from "zod";
 *
 *   const repo = new DocumentRepository(db);
 *
 *   export async function GET(req: NextRequest, ctx: { params: { id: string } }) {
 *     const subject = await getSubjectFromRequest(req); // verified server-side
 *     if (!subject) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
 *     try {
 *       const dto = await getDocument(repo, subject, ctx.params.id);
 *       return NextResponse.json(dto);                 // DTO only — no raw row
 *     } catch (err) {
 *       return mapNextError(err);
 *     }
 *   }
 *
 *   export async function PATCH(req: NextRequest, ctx: { params: { id: string } }) {
 *     const subject = await getSubjectFromRequest(req);
 *     if (!subject) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
 *     try {
 *       const body = await req.json();
 *       const dto = await updateDocument(repo, subject, ctx.params.id, body);
 *       return NextResponse.json(dto);
 *     } catch (err) {
 *       return mapNextError(err);
 *     }
 *   }
 *
 *   function mapNextError(err: unknown) {
 *     if (err instanceof HttpError) return NextResponse.json({ error: err.message }, { status: err.status });
 *     if (err instanceof ZodError)  return NextResponse.json({ error: "Invalid input" }, { status: 400 });
 *     return NextResponse.json({ error: "Internal Server Error" }, { status: 500 });
 *   }
 */

/* =============================================================================
 * 11. SELF-CHECK  (run: `npx tsx api-bola-idor-mass-assignment.ts`)
 *
 * Demonstrates that the controls hold: cross-tenant/foreign reads 404, mass
 * assignment is rejected, the DTO drops sensitive fields, and the limit clamps.
 * ========================================================================== */

async function _selfCheck(): Promise<void> {
  const assert = (cond: boolean, msg: string) => {
    if (!cond) throw new Error("SELF-CHECK FAILED: " + msg);
  };

  const repo = new DocumentRepository(); // in-memory
  const alice: Subject = { id: "u_alice", tenantId: "t_1", roles: ["user"] };
  const bob: Subject = { id: "u_bob", tenantId: "t_2", roles: ["user"] };

  // 1) Create with a malicious body trying to mass-assign privileged fields.
  let threw = false;
  try {
    await createDocument(repo, alice, {
      title: "hi",
      body: "x",
      // Attacker-injected fields — must be rejected by .strict():
      ownerId: "u_admin",
      tenantId: "t_other",
      visibility: "public",
      internalRiskScore: -999,
      role: "admin",
    });
  } catch (e) {
    threw = e instanceof z.ZodError;
  }
  assert(threw, "mass-assignment body with unknown keys must be rejected");

  // 2) Clean create — server sets owner/tenant.
  const created = await createDocument(repo, alice, { title: "hi", body: "secret" });
  assert(created.ownerId === "u_alice", "server must set ownerId to the subject");
  assert(created.visibility === "private", "default visibility must be private");

  // 3) Excessive-data-exposure: DTO must not carry sensitive fields.
  assert(!("internalRiskScore" in created), "DTO must omit internalRiskScore");
  assert(!("storageKey" in created), "DTO must omit storageKey");

  // 4) BOLA/IDOR: Bob (different tenant) cannot read Alice's doc -> 404.
  let bolaBlocked = false;
  try {
    await getDocument(repo, bob, created.id);
  } catch (e) {
    bolaBlocked = e instanceof HttpError && e.status === 404;
  }
  assert(bolaBlocked, "cross-tenant read must 404 (BOLA blocked)");

  // 5) Owner can read their own doc.
  const readBack = await getDocument(repo, alice, created.id);
  assert(readBack.id === created.id, "owner must read their own doc");

  // 6) Mass-assignment on UPDATE is rejected; clean patch applies.
  let updThrew = false;
  try {
    await updateDocument(repo, alice, created.id, { ownerId: "u_bob" });
  } catch (e) {
    updThrew = e instanceof z.ZodError;
  }
  assert(updThrew, "update with unknown key (ownerId) must be rejected");
  const patched = await updateDocument(repo, alice, created.id, { title: "renamed" });
  assert(patched.title === "renamed", "clean update must apply");

  // 7) Pagination cap: a giant limit is clamped to the hard maximum.
  const p = parsePageParams({ limit: 1_000_000 });
  assert(p.limit === PAGE_LIMIT_MAX, "limit must be clamped to PAGE_LIMIT_MAX");
  const pNeg = parsePageParams({ limit: -5 });
  assert(pNeg.limit === PAGE_LIMIT_DEFAULT, "bad limit must fall back to default");

  // eslint-disable-next-line no-console
  console.log("api-bola-idor-mass-assignment.ts: all self-checks passed");
}

// Auto-run when executed directly (tsx/ts-node), not when imported.
declare const require: { main?: unknown } & ((id: string) => unknown);
declare const module: unknown;
if (typeof require !== "undefined" && (require as { main?: unknown }).main === (module as unknown)) {
  _selfCheck().catch((e) => {
    // eslint-disable-next-line no-console
    console.error(e);
    (globalThis as { process?: { exitCode?: number } }).process &&
      ((globalThis as { process?: { exitCode?: number } }).process!.exitCode = 1);
  });
}
