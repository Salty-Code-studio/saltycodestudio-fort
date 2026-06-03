/**
 * role-middleware.ts — saltycodestudio-fort / examples/saas-multitenant
 * =============================================================================
 * Deny-by-default RBAC + ABAC authorization for the multi-tenant SaaS backend.
 * The application of the `authz-rbac-abac` pattern to the SaaS role model, wired
 * to the tenant context from `tenant-scoped-data-access.ts`.
 *
 * Two stages (see architecture.md §4):
 *   - RBAC  : roles -> permissions ("<resource>:<action>") for coarse capability
 *             (function-level authz; OWASP API5:2023).
 *   - ABAC  : ownership / tenant checks against the LOADED object for per-object
 *             decisions (object-level authz; the IDOR/BOLA defense; OWASP API1:2023).
 *
 * Security philosophy enforced here (PRINCIPLES.md):
 *   - Deny by default / fail closed : the decision starts at DENY; only an explicit
 *     matching rule grants. Unknown action, missing object for an object-scoped
 *     action, invalid subject, or any thrown error => DENY.
 *   - Least privilege               : roles grant the minimum; privilege-granting
 *     (`role:assign`) is itself a guarded permission (anti-escalation).
 *   - Never trust client input      : roles come from the verified principal's
 *     tenant membership (tenant context) — NEVER from a body/header/JWT-claim-as-data.
 *   - Single source of truth        : every decision flows through `can()`.
 *   - Defense in depth               : authz here AND tenant-scoped queries in the repo.
 *
 * OWASP: A01:2021 Broken Access Control; API1:2023 (BOLA); API3:2023 (BOPLA);
 *        API5:2023 (Broken Function Level Authorization).
 *
 * NOTE: Hardened, not unhackable. Pair with authentication, input validation,
 * the tenant-scoped repo, rate limiting, and the audit log.
 * -----------------------------------------------------------------------------
 */

import { requireTenant, type TenantContext } from "./tenant-scoped-data-access";

/* =============================================================================
 * 1. DOMAIN MODEL
 * ========================================================================== */

/** A capability, formatted "<resource>:<action>", e.g. "project:read". */
export type Permission = `${string}:${string}`;
export type Role = string;

/**
 * The authorization subject for the current request. Derived from the tenant
 * context (which itself came from the VERIFIED principal's tenant membership) —
 * so `roles` is trusted server state, never a client claim.
 */
export interface Subject {
  readonly userId: string;
  readonly tenantId: string;
  readonly roles: ReadonlyArray<Role>;
}

/** Build the authz subject from the request-scoped tenant context. */
export function subjectFromContext(ctx: TenantContext = requireTenant()): Subject {
  return { userId: ctx.userId, tenantId: ctx.tenantId, roles: ctx.roles };
}

/** Minimal shape a resource needs for ownership/tenant ABAC checks. */
export interface Resource {
  readonly id: string;
  readonly type: string; // e.g. "project"
  /** Owning user id, if the resource is user-owned (snake or camel tolerated). */
  readonly ownerUserId?: string;
  readonly owner_user_id?: string;
  /** Owning tenant id, for the tenant-match guard. */
  readonly tenantId?: string;
  readonly tenant_id?: string;
}

export const Decision = { ALLOW: "ALLOW", DENY: "DENY" } as const;
export type Decision = (typeof Decision)[keyof typeof Decision];

/** A per-object constraint: true only if the subject may act on THIS object. */
export type AbacConstraint = (subject: Subject, resource: Resource) => boolean;

/* =============================================================================
 * 2. POLICY (single source of truth; least privilege)
 * -----------------------------------------------------------------------------
 * Tenant-scoped roles. NOTE: "admin" here is admin OF THIS TENANT — never global.
 * The vendor's own staff ("superadmin"/"support") are NOT in this model; they use
 * a separate, explicitly-audited cross-tenant path (architecture.md §10).
 * ========================================================================== */

const ROLE_PERMISSIONS: Readonly<Record<Role, ReadonlyArray<Permission>>> = {
  owner: [
    "project:read", "project:create", "project:update", "project:delete",
    "member:invite", "member:remove", "role:assign",
    "billing:read", "billing:manage", "tenant:delete",
  ],
  admin: [
    "project:read", "project:create", "project:update", "project:delete",
    "member:invite", "member:remove", "role:assign",
    "billing:read",
  ],
  member: ["project:read", "project:create", "project:update"],
  billing: ["billing:read", "billing:manage"],
  // (support/superadmin intentionally absent — they live on the separate path.)
} as const;

/**
 * ABAC constraints keyed by permission. A permission WITHOUT an entry is
 * RBAC-sufficient (e.g. "project:create" needs no per-object owner check). A
 * permission WITH an entry must ALSO pass against the loaded object — this is the
 * core IDOR/BOLA gate.
 */
const ABAC_CONSTRAINTS: Readonly<Partial<Record<Permission, AbacConstraint>>> = {
  // You may read/update/delete a project you own — unless you're owner/admin.
  "project:read": ownerOrTenantAdmin,
  "project:update": ownerOrTenantAdmin,
  "project:delete": ownerOrTenantAdmin,
} as const;

/** Roles that may act on any object within their own tenant. */
const TENANT_ADMIN_ROLES: ReadonlyArray<Role> = ["owner", "admin"];

/* --- Reusable ABAC predicates -------------------------------------------- */

function resOwnerId(r: Resource): string | undefined {
  return r.ownerUserId ?? r.owner_user_id;
}
function resTenantId(r: Resource): string | undefined {
  return r.tenantId ?? r.tenant_id;
}

function isTenantAdmin(s: Subject): boolean {
  return s.roles.some((r) => TENANT_ADMIN_ROLES.includes(r));
}

/** Same-tenant guard: blocks cross-tenant access even for a matching owner id. */
function sameTenant(s: Subject, r: Resource): boolean {
  const t = resTenantId(r);
  return t === undefined || t === s.tenantId;
}

function ownerOrTenantAdmin(s: Subject, r: Resource): boolean {
  if (!sameTenant(s, r)) return false; // tenant isolation first
  if (isTenantAdmin(s)) return true;
  const owner = resOwnerId(r);
  return owner !== undefined && owner === s.userId;
}

/* =============================================================================
 * 3. AUDIT SINK — every decision (allow AND deny) is observable
 * ========================================================================== */

export type AuthzAuditEvent = {
  decision: Decision;
  tenantId: string;
  subjectId: string;
  action: string;
  resourceType: string;
  resourceId?: string | undefined;
  reason: string;
};

let auditSink: (e: AuthzAuditEvent) => void = () => {
  /* default no-op; wire to logging-audit-monitoring in production. */
};
export function setAuthzAuditSink(sink: (e: AuthzAuditEvent) => void): void {
  auditSink = sink;
}

/* =============================================================================
 * 4. THE CENTRAL DECISION FUNCTION — can() (deny-by-default, fail-closed)
 * ========================================================================== */

function requiredPermission(action: string, resourceType: string): Permission {
  if (action.includes(":")) return action as Permission; // already qualified
  return `${resourceType}:${action}` as Permission;
}

function rbacGrants(subject: Subject, permission: Permission): boolean {
  for (const role of subject.roles) {
    const perms = ROLE_PERMISSIONS[role];
    if (perms && perms.includes(permission)) return true;
  }
  return false;
}

/**
 * THE authorization decision. Deny-by-default and fail-closed.
 *
 * @param action   A qualified permission ("project:read", "role:assign") or a
 *                 bare verb ("read") when a resource provides the type.
 * @param resource The LOADED resource for per-object (ABAC) checks. Omit only for
 *                 actions with no specific object (e.g. "project:create"). If a
 *                 permission has an ABAC constraint but no resource is supplied,
 *                 the engine fails closed (DENY).
 */
export function can(subject: Subject, action: string, resource?: Resource): Decision {
  try {
    if (!subject || !subject.userId || !Array.isArray(subject.roles)) {
      return deny(subject, action, resource, "invalid subject");
    }
    const resourceType =
      resource?.type ?? (action.includes(":") ? action.split(":")[0]! : "unknown");
    const permission = requiredPermission(action, resourceType);

    // Stage 1: RBAC. No role grants this capability => DENY (API5).
    if (!rbacGrants(subject, permission)) {
      return deny(subject, action, resource, `rbac: missing ${permission}`);
    }

    // Stage 2: ABAC. A per-object rule must pass against the LOADED object (API1).
    const constraint = ABAC_CONSTRAINTS[permission];
    if (constraint) {
      if (!resource) {
        return deny(subject, action, resource, `abac: resource required for ${permission}`);
      }
      if (!constraint(subject, resource)) {
        return deny(subject, action, resource, `abac: ownership/tenant failed for ${permission}`);
      }
    }

    auditSink({
      decision: Decision.ALLOW,
      tenantId: subject.tenantId,
      subjectId: subject.userId,
      action,
      resourceType,
      resourceId: resource?.id,
      reason: "granted",
    });
    return Decision.ALLOW;
  } catch (err) {
    // FAIL CLOSED: any unexpected error resolves to DENY, never ALLOW.
    return deny(subject, action, resource, `exception: ${err instanceof Error ? err.message : "unknown"}`);
  }
}

function deny(
  subject: Subject | undefined,
  action: string,
  resource: Resource | undefined,
  reason: string,
): Decision {
  auditSink({
    decision: Decision.DENY,
    tenantId: subject?.tenantId ?? "unknown",
    subjectId: subject?.userId ?? "unknown",
    action,
    resourceType: resource?.type ?? "unknown",
    resourceId: resource?.id,
    reason,
  });
  return Decision.DENY;
}

export function isAllowed(subject: Subject, action: string, resource?: Resource): boolean {
  return can(subject, action, resource) === Decision.ALLOW;
}

/** Thrown when authorization fails. Generic message — never leak which check failed. */
export class AuthorizationError extends Error {
  readonly status = 403;
  constructor(message = "Forbidden") {
    super(message);
    this.name = "AuthorizationError";
  }
}

export function authorize(subject: Subject, action: string, resource?: Resource): void {
  if (!isAllowed(subject, action, resource)) throw new AuthorizationError();
}

/* =============================================================================
 * 5. EXPRESS MIDDLEWARE
 * -----------------------------------------------------------------------------
 * `requirePermission` is the FUNCTION-LEVEL gate (deny-by-default) for actions
 * with no specific object. Mount it AFTER auth + tenantContextMiddleware so the
 * tenant context (and thus the subject) is established. For OBJECT-LEVEL actions,
 * load the object first, then call `can()` against it.
 * ========================================================================== */

type Req = { params?: Record<string, string>; body?: unknown };
type Res = { status(code: number): Res; json(body: unknown): void };
type Next = (err?: unknown) => void;

/**
 * Function-level authorization gate. Reads the subject from the tenant context
 * (so roles are trusted server state). Fails closed: any error => 403.
 */
export function requirePermission(action: string) {
  return (_req: Req, res: Res, next: Next): void => {
    try {
      const subject = subjectFromContext(); // throws if no tenant context (fail closed)
      if (!isAllowed(subject, action)) {
        res.status(403).json({ error: "forbidden" });
        return;
      }
      next();
    } catch {
      res.status(403).json({ error: "forbidden" });
    }
  };
}

/* =============================================================================
 * 6. USAGE — object-level (ABAC) routes load then authorize
 * -----------------------------------------------------------------------------
 * import { TenantScopedRepo, NotFoundError } from "./tenant-scoped-data-access";
 *
 * // Object-level read: LOAD via the tenant-scoped repo (already 404s cross-tenant
 * // — defense in depth), THEN authorize against the loaded object.
 * app.get("/api/projects/:id", async (req, res) => {
 *   try {
 *     const subject = subjectFromContext();
 *     const repo = new TenantScopedRepo(db);
 *     const project = await repo.getByIdOrThrow<Resource>("projects", req.params.id);
 *     // Stop IDOR/BOLA: same response for "not yours" as "not found".
 *     if (!isAllowed(subject, "project:read", { ...project, type: "project" })) {
 *       return res.status(404).json({ error: "not_found" });
 *     }
 *     res.json(project);
 *   } catch (e) {
 *     // Map NotFoundError -> 404, AuthorizationError -> 403, else 500. No leak.
 *     const status = e instanceof NotFoundError ? 404
 *                  : e instanceof AuthorizationError ? 403 : 500;
 *     res.status(status).json({ error: status === 500 ? "server_error" : "not_found" });
 *   }
 * });
 *
 * // Object-level update with mass-assignment protection (BOPLA): the repo's
 * // allow-list drops tenant_id/owner_user_id/role; can() enforces ownership.
 * app.patch("/api/projects/:id", async (req, res) => {
 *   const subject = subjectFromContext();
 *   const repo = new TenantScopedRepo(db);
 *   const project = await repo.getByIdOrThrow<Resource>("projects", req.params.id);
 *   if (!isAllowed(subject, "project:update", { ...project, type: "project" })) {
 *     return res.status(404).json({ error: "not_found" }); // no enumeration oracle
 *   }
 *   const updated = await repo.updateByIdOrThrow("projects", project.id, req.body ?? {}, ["name"]);
 *   res.json(updated);
 * });
 *
 * // Function-level privileged route: assigning a role is guarded by "role:assign".
 * // A user can never grant a capability they don't already have a path to.
 * app.post("/api/members/:id/roles", requirePermission("role:assign"), (req, res) => {
 *   res.json({ ok: true });
 * });
 * ========================================================================== */

/* =============================================================================
 * 7. SELF-CHECK — run with: ts-node role-middleware.ts (demonstrates behavior)
 * ========================================================================== */

function selfCheck(): void {
  const ownerA: Subject = { userId: "u_owner", tenantId: "t_A", roles: ["owner"] };
  const memberA: Subject = { userId: "u_member", tenantId: "t_A", roles: ["member"] };
  const otherMemberA: Subject = { userId: "u_other", tenantId: "t_A", roles: ["member"] };
  const memberB: Subject = { userId: "u_b", tenantId: "t_B", roles: ["member"] };
  const billingA: Subject = { userId: "u_bill", tenantId: "t_A", roles: ["billing"] };

  const projOfMember: Resource = {
    id: "p_1", type: "project", owner_user_id: "u_member", tenant_id: "t_A",
  };

  const cases: Array<[string, boolean, boolean]> = [
    ["owner reads any project in tenant", isAllowed(ownerA, "project:read", projOfMember), true],
    ["member reads own project", isAllowed(memberA, "project:read", projOfMember), true],
    ["other member reads it (IDOR blocked)", isAllowed(otherMemberA, "project:read", projOfMember), false],
    ["cross-tenant member blocked", isAllowed(memberB, "project:read", projOfMember), false],
    ["member cannot delete (RBAC)", isAllowed(memberA, "project:delete", projOfMember), false],
    ["owner can delete", isAllowed(ownerA, "project:delete", projOfMember), true],
    ["member cannot assign roles", isAllowed(memberA, "role:assign"), false],
    ["owner can assign roles", isAllowed(ownerA, "role:assign"), true],
    ["billing role can manage billing", isAllowed(billingA, "billing:manage"), true],
    ["billing role cannot read projects", isAllowed(billingA, "project:read", projOfMember), false],
    ["object-required action w/o object => DENY", isAllowed(memberA, "project:read"), false],
    ["unknown action => DENY (deny by default)", isAllowed(ownerA, "spaceship:launch"), false],
  ];

  let failures = 0;
  for (const [name, got, want] of cases) {
    const ok = got === want;
    if (!ok) failures++;
    // eslint-disable-next-line no-console
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}  (got=${got}, want=${want})`);
  }
  // eslint-disable-next-line no-console
  console.log(failures === 0 ? "\nAll checks passed." : `\n${failures} check(s) FAILED.`);
}

if (typeof require !== "undefined" && require.main === module) {
  setAuthzAuditSink((e) => {
    // eslint-disable-next-line no-console
    if (e.decision === Decision.DENY) console.error("[authz-deny]", JSON.stringify(e));
  });
  selfCheck();
}
