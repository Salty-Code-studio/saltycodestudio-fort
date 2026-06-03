/**
 * authz-rbac-abac.ts
 * -----------------------------------------------------------------------------
 * Central, deny-by-default authorization engine combining:
 *   - RBAC  : roles -> permissions ("action:resource") for coarse capability.
 *   - ABAC  : ownership / tenant / attribute checks for fine-grained per-object
 *             decisions (this is what stops IDOR / BOLA).
 *
 * Security philosophy enforced here:
 *   - Deny by default / fail-closed: decision starts at DENY; only an explicit,
 *     matching rule grants access. Any error or unknown action => DENY.
 *   - Least privilege: roles grant the minimum; privileged fields are never
 *     writable from client input.
 *   - Single source of truth: every decision flows through `can()`.
 *   - Never trust client input: roles are derived from a trusted server source,
 *     NOT from request bodies/headers/query params.
 *   - Defense in depth: the policy is enforced AND the data query is scoped.
 *
 * OWASP: A01:2021 Broken Access Control; API1:2023 (BOLA); API3:2023 (BOPLA /
 * mass assignment); API5:2023 (Broken Function Level Authorization).
 *
 * Runnable in context for Express, Fastify, and Next.js (node-ts). Replace the
 * in-memory repository stubs with your real data layer (using PARAMETERIZED
 * queries only — never string-concatenated SQL).
 *
 * NOTE: This hardens authorization and follows best practice. No control is
 * "unhackable"; pair with authentication, input validation, rate limiting,
 * logging, and monitoring.
 * -----------------------------------------------------------------------------
 */

/* =============================================================================
 * 1. DOMAIN MODEL
 * ========================================================================== */

/** Coarse capability, formatted "<action>:<resourceType>" e.g. "invoice:read". */
export type Permission = `${string}:${string}`;

/** A role is just a named bundle of permissions. */
export type Role = string;

/**
 * The authenticated subject. CRITICAL: `roles` MUST be populated from a trusted
 * server-side source (a verified session, a JWT whose signature you verified,
 * or a DB lookup) — never copied from an unverified client claim.
 */
export interface Subject {
  readonly id: string;
  readonly tenantId: string;
  readonly roles: ReadonlyArray<Role>;
}

/** Minimal shape a resource needs to support ownership/tenant ABAC checks. */
export interface Resource {
  readonly id: string;
  /** Owning user id, if the resource is user-owned. */
  readonly ownerId?: string;
  /** Owning tenant id, for multi-tenant isolation. */
  readonly tenantId?: string;
  /** Resource type, e.g. "invoice". Used to resolve the required permission. */
  readonly type: string;
  /** Arbitrary additional attributes for richer ABAC rules. */
  readonly attributes?: Readonly<Record<string, unknown>>;
}

/** The only two possible outcomes. Default is always DENY. */
export const Decision = { ALLOW: "ALLOW", DENY: "DENY" } as const;
export type Decision = (typeof Decision)[keyof typeof Decision];

/**
 * An ABAC constraint: given the subject and the *loaded* resource, return true
 * only if the subject is permitted to act on THIS specific object. Must be
 * total and side-effect free; if it throws, the engine fails closed.
 */
export type AbacConstraint = (subject: Subject, resource: Resource) => boolean;

/* =============================================================================
 * 2. POLICY CONFIGURATION (single source of truth)
 * ========================================================================== */

/**
 * Role -> permissions. Least privilege: grant only what each role needs.
 * In production this can live in a DB/config service; the engine logic is the
 * same. Keep it centralized so it is auditable and testable.
 */
const ROLE_PERMISSIONS: Readonly<Record<Role, ReadonlyArray<Permission>>> = {
  // Regular user: can read/update their own things, create new ones.
  user: ["invoice:read", "invoice:create", "invoice:update", "profile:update"],
  // Support: read-only across the tenant.
  support: ["invoice:read", "profile:read"],
  // Admin: full invoice management + the privileged "assign role" capability.
  admin: [
    "invoice:read",
    "invoice:create",
    "invoice:update",
    "invoice:delete",
    "profile:read",
    "profile:update",
    "role:assign", // privilege-granting is itself a guarded permission
  ],
} as const;

/**
 * ABAC constraints keyed by permission. If a permission has NO entry here, RBAC
 * alone is sufficient (e.g. "invoice:create" needs no per-object owner check).
 * If it DOES have an entry, the constraint must also pass against the loaded
 * object. This two-stage gate is the core IDOR/BOLA defense.
 */
const ABAC_CONSTRAINTS: Readonly<Record<Permission, AbacConstraint>> = {
  // You may only read/update/delete an invoice you own — unless you're an admin.
  "invoice:read": ownerOrAdmin,
  "invoice:update": ownerOrAdmin,
  "invoice:delete": ownerOrAdmin,
  "profile:update": selfOrAdmin,
} as const;

/** Roles considered privileged enough to bypass per-object ownership. */
const ADMIN_ROLES: ReadonlyArray<Role> = ["admin"];

/* --- Reusable ABAC predicates -------------------------------------------- */

function isAdmin(subject: Subject): boolean {
  return subject.roles.some((r) => ADMIN_ROLES.includes(r));
}

/** Same-tenant guard: blocks cross-tenant access even for matching owners. */
function sameTenant(subject: Subject, resource: Resource): boolean {
  // If the resource declares a tenant, it must match the subject's tenant.
  return resource.tenantId === undefined || resource.tenantId === subject.tenantId;
}

function ownerOrAdmin(subject: Subject, resource: Resource): boolean {
  if (!sameTenant(subject, resource)) return false; // tenant isolation first
  if (isAdmin(subject)) return true;
  return resource.ownerId !== undefined && resource.ownerId === subject.id;
}

function selfOrAdmin(subject: Subject, resource: Resource): boolean {
  if (!sameTenant(subject, resource)) return false;
  if (isAdmin(subject)) return true;
  // For a profile, the resource id IS the user id.
  return resource.id === subject.id;
}

/* =============================================================================
 * 3. THE CENTRAL DECISION FUNCTION  ->  can()
 * ========================================================================== */

/** Optional hook so every decision can be audited / alerted on. */
export type AuditSink = (event: {
  decision: Decision;
  subjectId: string;
  action: string;
  resourceType: string;
  resourceId?: string;
  reason: string;
}) => void;

let auditSink: AuditSink = () => {
  /* default: no-op. Wire this to your logger/SIEM in production. */
};

export function setAuditSink(sink: AuditSink): void {
  auditSink = sink;
}

/**
 * Resolve the permission string a request requires.
 *
 * `action` may be either a bare verb ("read") or an already-qualified
 * permission ("invoice:read"). If already qualified, it is used as-is;
 * otherwise the verb is combined with the resource type. Permission strings are
 * always "<resourceType>:<verb>", matching ROLE_PERMISSIONS / ABAC_CONSTRAINTS.
 */
function requiredPermission(action: string, resourceType: string): Permission {
  if (action.includes(":")) return action as Permission; // already qualified
  return `${resourceType}:${action}` as Permission;
}

/** Does any of the subject's roles grant this permission? (RBAC stage.) */
function rbacGrants(subject: Subject, permission: Permission): boolean {
  for (const role of subject.roles) {
    const perms = ROLE_PERMISSIONS[role];
    if (perms && perms.includes(permission)) return true;
  }
  return false;
}

/**
 * THE central authorization decision. Deny-by-default and fail-closed.
 *
 * @param subject  Trusted, server-derived subject (never client-claimed roles).
 * @param action   A fully-qualified permission such as "invoice:read" /
 *                 "role:assign", or a bare verb ("read") when a resource is
 *                 supplied to provide the type.
 * @param resource The LOADED resource for per-object (ABAC) checks. Omit only
 *                 for actions with no specific object (e.g. "invoice:create").
 *                 If a permission has an ABAC constraint but no resource is
 *                 supplied, the engine fails closed (DENY).
 */
export function can(
  subject: Subject,
  action: string,
  resource?: Resource,
): Decision {
  try {
    // Guard: a subject with no/invalid identity is never authorized.
    if (!subject || !subject.id || !Array.isArray(subject.roles)) {
      return deny(subject?.id ?? "unknown", action, resource, "invalid subject");
    }

    // Permission format is "<resourceType>:<verb>", so the resource type is the
    // part BEFORE the colon when the action is already qualified.
    const resourceType =
      resource?.type ?? (action.includes(":") ? action.split(":")[0] : "unknown");
    const permission = requiredPermission(action, resourceType);

    // --- Stage 1: RBAC. No role grants this capability => DENY. ---
    if (!rbacGrants(subject, permission)) {
      return deny(subject.id, action, resource, `rbac: missing ${permission}`);
    }

    // --- Stage 2: ABAC. If a per-object constraint exists, it must pass. ---
    const constraint = ABAC_CONSTRAINTS[permission];
    if (constraint) {
      // A per-object rule REQUIRES the actual loaded object. Missing => DENY.
      if (!resource) {
        return deny(subject.id, action, resource, `abac: resource required for ${permission}`);
      }
      if (!constraint(subject, resource)) {
        return deny(subject.id, action, resource, `abac: ownership/tenant failed for ${permission}`);
      }
    }

    // Explicit match at every required stage => ALLOW.
    auditSink({
      decision: Decision.ALLOW,
      subjectId: subject.id,
      action,
      resourceType,
      resourceId: resource?.id,
      reason: "granted",
    });
    return Decision.ALLOW;
  } catch (err) {
    // FAIL CLOSED: any unexpected error resolves to DENY, never ALLOW.
    return deny(
      subject?.id ?? "unknown",
      action,
      resource,
      `exception: ${err instanceof Error ? err.message : "unknown"}`,
    );
  }
}

function deny(
  subjectId: string,
  action: string,
  resource: Resource | undefined,
  reason: string,
): Decision {
  auditSink({
    decision: Decision.DENY,
    subjectId,
    action,
    resourceType: resource?.type ?? "unknown",
    resourceId: resource?.id,
    reason,
  });
  return Decision.DENY;
}

/** Convenience boolean wrapper. */
export function isAllowed(subject: Subject, action: string, resource?: Resource): boolean {
  return can(subject, action, resource) === Decision.ALLOW;
}

/** Throwing variant for imperative call sites. */
export class AuthorizationError extends Error {
  readonly status = 403;
  constructor(message = "Forbidden") {
    super(message);
    this.name = "AuthorizationError";
  }
}

export function authorize(subject: Subject, action: string, resource?: Resource): void {
  if (!isAllowed(subject, action, resource)) {
    // Generic message: do not leak which check failed to the client.
    throw new AuthorizationError();
  }
}

/* =============================================================================
 * 4. ANTI-PRIVILEGE-ESCALATION: writable-field allow-list (BOPLA defense)
 * ========================================================================== */

/**
 * Pick ONLY the allow-listed keys from untrusted input. This makes mass
 * assignment of privileged fields (role, isAdmin, tenantId, ownerId)
 * impossible — they simply aren't copied. Never spread `req.body` into a write.
 */
export function pickAllowed<T extends object, K extends keyof T>(
  input: unknown,
  allowed: ReadonlyArray<K>,
): Partial<Pick<T, K>> {
  const out: Partial<Pick<T, K>> = {};
  if (input === null || typeof input !== "object") return out;
  const src = input as Record<string, unknown>;
  for (const key of allowed) {
    const k = key as string;
    if (Object.prototype.hasOwnProperty.call(src, k)) {
      (out as Record<string, unknown>)[k] = src[k];
    }
  }
  return out;
}

/* =============================================================================
 * 5. DATA LAYER STUB (use PARAMETERIZED queries in real code)
 * ========================================================================== */

interface InvoiceRow extends Resource {
  type: "invoice";
  amountCents: number;
}

/**
 * Example repository. In production, every query MUST be parameterized and,
 * for defense in depth, scoped by tenant at the query level — so even a missed
 * policy check cannot leak cross-tenant rows.
 *
 *   await pool.query(
 *     "SELECT * FROM invoices WHERE id = $1 AND tenant_id = $2",
 *     [id, tenantId],   // bound params — never string concatenation
 *   );
 */
const invoiceRepo = {
  async findById(id: string, tenantId: string): Promise<InvoiceRow | null> {
    // Demo data; replace with a parameterized DB call as shown above.
    const rows: InvoiceRow[] = [
      { id: "inv_1", type: "invoice", ownerId: "u_1", tenantId: "t_1", amountCents: 5000 },
      { id: "inv_2", type: "invoice", ownerId: "u_2", tenantId: "t_1", amountCents: 9900 },
    ];
    // Defense in depth: filter by tenant in the lookup itself.
    return rows.find((r) => r.id === id && r.tenantId === tenantId) ?? null;
  },
};

/* =============================================================================
 * 6. EXPRESS USAGE
 * ========================================================================== */
/*
 * import express, { Request, Response, NextFunction } from "express";
 *
 * // Assume an upstream auth middleware verified a JWT/session and attached a
 * // TRUSTED subject. Roles come from your verified token/DB — NOT req.body.
 * interface AuthedRequest extends Request { subject?: Subject }
 *
 * // Function-level gate: deny-by-default for actions with no specific object.
 * function requirePermission(action: string) {
 *   return (req: AuthedRequest, res: Response, next: NextFunction) => {
 *     if (!req.subject) return res.status(401).json({ error: "Unauthenticated" });
 *     if (!isAllowed(req.subject, action)) {
 *       return res.status(403).json({ error: "Forbidden" });
 *     }
 *     next();
 *   };
 * }
 *
 * const app = express();
 * app.use(express.json());
 *
 * // Object-level (ABAC) route: LOAD the object, then authorize against it.
 * app.get("/api/invoices/:id", async (req: AuthedRequest, res) => {
 *   const subject = req.subject;
 *   if (!subject) return res.status(401).json({ error: "Unauthenticated" });
 *
 *   // 1. Load the real object (query scoped by tenant — defense in depth).
 *   const invoice = await invoiceRepo.findById(req.params.id, subject.tenantId);
 *   // Return 404 (not 403) so we don't leak existence of others' objects.
 *   if (!invoice) return res.status(404).json({ error: "Not found" });
 *
 *   // 2. Authorize against the LOADED object (stops IDOR/BOLA).
 *   if (!isAllowed(subject, "invoice:read", invoice)) {
 *     return res.status(404).json({ error: "Not found" });
 *   }
 *   res.json(invoice);
 * });
 *
 * // Update with mass-assignment protection (BOPLA): allow-list fields only.
 * app.patch("/api/invoices/:id", async (req: AuthedRequest, res) => {
 *   const subject = req.subject;
 *   if (!subject) return res.status(401).json({ error: "Unauthenticated" });
 *   const invoice = await invoiceRepo.findById(req.params.id, subject.tenantId);
 *   if (!invoice) return res.status(404).json({ error: "Not found" });
 *   if (!isAllowed(subject, "invoice:update", invoice)) {
 *     return res.status(404).json({ error: "Not found" });
 *   }
 *   // ownerId / tenantId / id are NOT in the allow-list, so they can't be set.
 *   const patch = pickAllowed<InvoiceRow, "amountCents">(req.body, ["amountCents"]);
 *   // await invoiceRepo.update(invoice.id, subject.tenantId, patch);  // parameterized
 *   res.json({ ...invoice, ...patch });
 * });
 *
 * // Privileged function: assigning a role is guarded by "role:assign".
 * app.post("/api/users/:id/roles", requirePermission("role:assign"), (req, res) => {
 *   // Reaching here means the caller already holds role:assign. A user can
 *   // never grant themselves a role they don't already have a path to.
 *   res.json({ ok: true });
 * });
 */

/* =============================================================================
 * 7. FASTIFY USAGE
 * ========================================================================== */
/*
 * import Fastify, { FastifyReply, FastifyRequest } from "fastify";
 * const fastify = Fastify();
 *
 * // preHandler hook = function-level gate (deny by default).
 * function requirePermission(action: string) {
 *   return async (req: FastifyRequest, reply: FastifyReply) => {
 *     const subject = (req as any).subject as Subject | undefined;
 *     if (!subject) return reply.code(401).send({ error: "Unauthenticated" });
 *     if (!isAllowed(subject, action)) return reply.code(403).send({ error: "Forbidden" });
 *   };
 * }
 *
 * fastify.get("/api/invoices/:id", async (req, reply) => {
 *   const subject = (req as any).subject as Subject | undefined;
 *   if (!subject) return reply.code(401).send({ error: "Unauthenticated" });
 *   const { id } = req.params as { id: string };
 *   const invoice = await invoiceRepo.findById(id, subject.tenantId);
 *   if (!invoice) return reply.code(404).send({ error: "Not found" });
 *   if (!isAllowed(subject, "invoice:read", invoice)) {
 *     return reply.code(404).send({ error: "Not found" });
 *   }
 *   return invoice;
 * });
 */

/* =============================================================================
 * 8. NEXT.JS USAGE (App Router route handler / Server Action)
 * ========================================================================== */
/*
 * // app/api/invoices/[id]/route.ts
 * import { NextRequest, NextResponse } from "next/server";
 *
 * export async function GET(
 *   req: NextRequest,
 *   { params }: { params: { id: string } },
 * ) {
 *   // getSubject() must verify the session/JWT server-side and return a TRUSTED
 *   // Subject (roles from your store) — never trust a client-sent role/cookie.
 *   const subject = await getSubject(req);
 *   if (!subject) return NextResponse.json({ error: "Unauthenticated" }, { status: 401 });
 *
 *   const invoice = await invoiceRepo.findById(params.id, subject.tenantId);
 *   if (!invoice) return NextResponse.json({ error: "Not found" }, { status: 404 });
 *
 *   if (!isAllowed(subject, "invoice:read", invoice)) {
 *     return NextResponse.json({ error: "Not found" }, { status: 404 });
 *   }
 *   return NextResponse.json(invoice);
 * }
 *
 * // declare function getSubject(req: NextRequest): Promise<Subject | null>;
 */

/* =============================================================================
 * 9. SELF-CHECK (run with: ts-node authz-rbac-abac.ts) — demonstrates behavior.
 * ========================================================================== */

function selfCheck(): void {
  const u1: Subject = { id: "u_1", tenantId: "t_1", roles: ["user"] };
  const u2: Subject = { id: "u_2", tenantId: "t_1", roles: ["user"] };
  const adminT1: Subject = { id: "a_1", tenantId: "t_1", roles: ["admin"] };
  const userOtherTenant: Subject = { id: "u_3", tenantId: "t_2", roles: ["user"] };

  const inv1: Resource = { id: "inv_1", type: "invoice", ownerId: "u_1", tenantId: "t_1" };

  const cases: Array<[string, boolean, boolean]> = [
    ["owner reads own invoice", isAllowed(u1, "invoice:read", inv1), true],
    ["other user reads invoice (IDOR blocked)", isAllowed(u2, "invoice:read", inv1), false],
    ["admin reads any invoice in tenant", isAllowed(adminT1, "invoice:read", inv1), true],
    ["cross-tenant user blocked", isAllowed(userOtherTenant, "invoice:read", inv1), false],
    ["user lacks delete permission (RBAC)", isAllowed(u1, "invoice:delete", inv1), false],
    ["admin can delete", isAllowed(adminT1, "invoice:delete", inv1), true],
    ["user cannot assign roles", isAllowed(u1, "role:assign"), false],
    ["object-required action without object => DENY", isAllowed(u1, "invoice:read"), false],
    ["unknown action => DENY (deny by default)", isAllowed(adminT1, "spaceship:launch"), false],
  ];

  let failures = 0;
  for (const [name, got, want] of cases) {
    const ok = got === want;
    if (!ok) failures++;
    // eslint-disable-next-line no-console
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}  (got=${got}, want=${want})`);
  }

  // Mass-assignment defense: privileged keys are dropped.
  const cleaned = pickAllowed<InvoiceRow, "amountCents">(
    { amountCents: 100, ownerId: "u_2", role: "admin", tenantId: "t_2" },
    ["amountCents"],
  );
  const massOk = JSON.stringify(cleaned) === JSON.stringify({ amountCents: 100 });
  if (!massOk) failures++;
  // eslint-disable-next-line no-console
  console.log(`${massOk ? "PASS" : "FAIL"}  mass-assignment allow-list strips privileged fields`);

  // eslint-disable-next-line no-console
  console.log(failures === 0 ? "\nAll checks passed." : `\n${failures} check(s) FAILED.`);
}

// Run self-check only when executed directly (not when imported).
if (typeof require !== "undefined" && require.main === module) {
  setAuditSink((e) => {
    // eslint-disable-next-line no-console
    if (e.decision === Decision.DENY) console.error("[authz-deny]", JSON.stringify(e));
  });
  selfCheck();
}
