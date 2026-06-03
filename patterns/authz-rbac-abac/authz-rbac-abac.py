"""
authz-rbac-abac.py
-------------------------------------------------------------------------------
Central, deny-by-default authorization engine combining:
  - RBAC : roles -> permissions ("action:resource") for coarse capability.
  - ABAC : ownership / tenant / attribute checks for fine-grained per-object
           decisions (this is what stops IDOR / BOLA).

Security philosophy enforced here:
  - Deny by default / fail-closed: decision starts at DENY; only an explicit,
    matching rule grants access. Any error or unknown action => DENY.
  - Least privilege: roles grant the minimum; privileged fields are never
    writable from client input.
  - Single source of truth: every decision flows through `can()`.
  - Never trust client input: roles come from a trusted server source (a
    verified session/JWT you signed, or a DB lookup) — NOT request bodies.
  - Defense in depth: the policy is enforced AND the data query is scoped.

OWASP: A01:2021 Broken Access Control; API1:2023 (BOLA); API3:2023 (BOPLA /
mass assignment); API5:2023 (Broken Function Level Authorization).

Runnable in context with FastAPI. Replace the in-memory repository stub with
your real data layer using PARAMETERIZED queries only (e.g. asyncpg / SQLAlchemy
bound parameters) — never f-string-built SQL.

NOTE: This hardens authorization and follows best practice. No control is
"unhackable"; pair with authentication, input validation, rate limiting,
logging, and monitoring.

Self-check:  python authz-rbac-abac.py
"""

from __future__ import annotations

import enum
import logging
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

logger = logging.getLogger("authz")

# =============================================================================
# 1. DOMAIN MODEL
# =============================================================================

Permission = str  # formatted "<action>:<resourceType>", e.g. "invoice:read"
Role = str


class Decision(enum.Enum):
    """The only two possible outcomes. Default is always DENY."""

    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class Subject:
    """
    The authenticated subject. CRITICAL: `roles` MUST be populated from a
    trusted server-side source (verified session, a JWT whose signature you
    verified, or a DB lookup) — never copied from an unverified client claim.
    """

    id: str
    tenant_id: str
    roles: tuple[Role, ...] = ()


@dataclass(frozen=True)
class Resource:
    """Minimal shape a resource needs for ownership/tenant ABAC checks."""

    id: str
    type: str  # e.g. "invoice"; resolves the required permission
    owner_id: Optional[str] = None  # owning user, if user-owned
    tenant_id: Optional[str] = None  # owning tenant, for isolation
    attributes: Mapping[str, object] = field(default_factory=dict)


# An ABAC constraint: True only if the subject may act on THIS loaded object.
# Must be total and side-effect free; if it raises, the engine fails closed.
AbacConstraint = Callable[[Subject, Resource], bool]


# =============================================================================
# 2. POLICY CONFIGURATION (single source of truth)
# =============================================================================

# Role -> permissions. Least privilege: grant only what each role needs.
# In production this can live in a DB/config service; the logic is unchanged.
ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = {
    # Regular user: read/update their own things, create new ones.
    "user": frozenset(
        {"invoice:read", "invoice:create", "invoice:update", "profile:update"}
    ),
    # Support: read-only across the tenant.
    "support": frozenset({"invoice:read", "profile:read"}),
    # Admin: full invoice management + the privileged "assign role" capability.
    "admin": frozenset(
        {
            "invoice:read",
            "invoice:create",
            "invoice:update",
            "invoice:delete",
            "profile:read",
            "profile:update",
            "role:assign",  # privilege-granting is itself a guarded permission
        }
    ),
}

# Roles considered privileged enough to bypass per-object ownership.
ADMIN_ROLES: frozenset[Role] = frozenset({"admin"})


# --- Reusable ABAC predicates -------------------------------------------------


def _is_admin(subject: Subject) -> bool:
    return any(r in ADMIN_ROLES for r in subject.roles)


def _same_tenant(subject: Subject, resource: Resource) -> bool:
    """Blocks cross-tenant access even when owners would otherwise match."""
    return resource.tenant_id is None or resource.tenant_id == subject.tenant_id


def _owner_or_admin(subject: Subject, resource: Resource) -> bool:
    if not _same_tenant(subject, resource):  # tenant isolation first
        return False
    if _is_admin(subject):
        return True
    return resource.owner_id is not None and resource.owner_id == subject.id


def _self_or_admin(subject: Subject, resource: Resource) -> bool:
    if not _same_tenant(subject, resource):
        return False
    if _is_admin(subject):
        return True
    # For a profile, the resource id IS the user id.
    return resource.id == subject.id


# ABAC constraints keyed by permission. A permission with NO entry here is
# satisfied by RBAC alone (e.g. "invoice:create"). A permission WITH an entry
# must also pass the constraint against the LOADED object. This two-stage gate
# is the core IDOR/BOLA defense.
ABAC_CONSTRAINTS: Mapping[Permission, AbacConstraint] = {
    "invoice:read": _owner_or_admin,
    "invoice:update": _owner_or_admin,
    "invoice:delete": _owner_or_admin,
    "profile:update": _self_or_admin,
}


# =============================================================================
# 3. THE CENTRAL DECISION FUNCTION  ->  can()
# =============================================================================


def _required_permission(action: str, resource_type: str) -> Permission:
    """
    Resolve the permission a request requires.

    `action` may be either a bare verb ("read") or an already-qualified
    permission ("invoice:read"). If it is already qualified, use it as-is;
    otherwise combine the verb with the resource type. Permission strings are
    always "<resourceType>:<verb>" — matching ROLE_PERMISSIONS and
    ABAC_CONSTRAINTS.
    """
    if ":" in action:
        return action  # already a fully-qualified permission
    return f"{resource_type}:{action}"


def _rbac_grants(subject: Subject, permission: Permission) -> bool:
    """Does any of the subject's roles grant this permission? (RBAC stage.)"""
    for role in subject.roles:
        perms = ROLE_PERMISSIONS.get(role)
        if perms and permission in perms:
            return True
    return False


def _audit(
    decision: Decision,
    subject_id: str,
    action: str,
    resource: Optional[Resource],
    reason: str,
) -> None:
    """Wire this to your logger/SIEM. Always log denials; log sensitive allows."""
    payload = {
        "decision": decision.value,
        "subject_id": subject_id,
        "action": action,
        "resource_type": resource.type if resource else "unknown",
        "resource_id": resource.id if resource else None,
        "reason": reason,
    }
    if decision is Decision.DENY:
        logger.warning("authz_deny %s", payload)
    else:
        logger.debug("authz_allow %s", payload)


def can(
    subject: Subject,
    action: str,
    resource: Optional[Resource] = None,
) -> Decision:
    """
    THE central authorization decision. Deny-by-default and fail-closed.

    :param subject:  Trusted, server-derived subject (never client-claimed roles).
    :param action:   A fully-qualified permission such as "invoice:read" /
                     "role:assign", or a bare verb ("read") when a resource is
                     supplied to provide the type.
    :param resource: The LOADED resource for per-object (ABAC) checks. Omit only
                     for actions with no specific object (e.g. "invoice:create").
                     If a permission has an ABAC constraint but no resource is
                     supplied, the engine fails closed (DENY).
    """
    try:
        # Guard: a subject with no/invalid identity is never authorized.
        if not subject or not getattr(subject, "id", None):
            return _deny("unknown", action, resource, "invalid subject")

        # Permission format is "<resourceType>:<verb>", so the resource type is
        # the part BEFORE the colon when the action is already qualified.
        resource_type = (
            resource.type
            if resource
            else (action.split(":", 1)[0] if ":" in action else "unknown")
        )
        permission = _required_permission(action, resource_type)

        # --- Stage 1: RBAC. No role grants this capability => DENY. ---
        if not _rbac_grants(subject, permission):
            return _deny(subject.id, action, resource, f"rbac: missing {permission}")

        # --- Stage 2: ABAC. If a per-object constraint exists, it must pass. ---
        constraint = ABAC_CONSTRAINTS.get(permission)
        if constraint is not None:
            # A per-object rule REQUIRES the actual loaded object. Missing => DENY.
            if resource is None:
                return _deny(
                    subject.id, action, resource,
                    f"abac: resource required for {permission}",
                )
            if not constraint(subject, resource):
                return _deny(
                    subject.id, action, resource,
                    f"abac: ownership/tenant failed for {permission}",
                )

        # Explicit match at every required stage => ALLOW.
        _audit(Decision.ALLOW, subject.id, action, resource, "granted")
        return Decision.ALLOW

    except Exception as exc:  # noqa: BLE001 - intentional catch-all
        # FAIL CLOSED: any unexpected error resolves to DENY, never ALLOW.
        sid = getattr(subject, "id", "unknown")
        return _deny(sid, action, resource, f"exception: {exc!r}")


def _deny(
    subject_id: str,
    action: str,
    resource: Optional[Resource],
    reason: str,
) -> Decision:
    _audit(Decision.DENY, subject_id, action, resource, reason)
    return Decision.DENY


def is_allowed(
    subject: Subject, action: str, resource: Optional[Resource] = None
) -> bool:
    """Convenience boolean wrapper."""
    return can(subject, action, resource) is Decision.ALLOW


# =============================================================================
# 4. ANTI-PRIVILEGE-ESCALATION: writable-field allow-list (BOPLA defense)
# =============================================================================


def pick_allowed(data: object, allowed: Sequence[str]) -> dict[str, object]:
    """
    Return ONLY the allow-listed keys from untrusted input. Makes mass
    assignment of privileged fields (role, is_admin, tenant_id, owner_id)
    impossible — they simply aren't copied. Never spread the raw body into a
    write. (With Pydantic, prefer a strict request model with `extra='forbid'`
    that excludes privileged fields entirely.)
    """
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in allowed if k in data}


# =============================================================================
# 5. DATA LAYER STUB (use PARAMETERIZED queries in real code)
# =============================================================================


@dataclass(frozen=True)
class Invoice(Resource):
    amount_cents: int = 0


class InvoiceRepo:
    """
    Example repository. In production, every query MUST be parameterized and,
    for defense in depth, scoped by tenant at the query level — so even a missed
    policy check cannot leak cross-tenant rows. With asyncpg:

        row = await conn.fetchrow(
            "SELECT * FROM invoices WHERE id = $1 AND tenant_id = $2",
            invoice_id, tenant_id,   # bound params — never f-string SQL
        )
    """

    _rows = [
        Invoice(id="inv_1", type="invoice", owner_id="u_1", tenant_id="t_1", amount_cents=5000),
        Invoice(id="inv_2", type="invoice", owner_id="u_2", tenant_id="t_1", amount_cents=9900),
    ]

    def find_by_id(self, invoice_id: str, tenant_id: str) -> Optional[Invoice]:
        # Defense in depth: filter by tenant in the lookup itself.
        for r in self._rows:
            if r.id == invoice_id and r.tenant_id == tenant_id:
                return r
        return None


invoice_repo = InvoiceRepo()


# =============================================================================
# 6. FASTAPI USAGE (dependency-injection guards)
# =============================================================================
#
# from fastapi import Depends, FastAPI, HTTPException, Request, status
#
# app = FastAPI()
#
#
# # Resolve a TRUSTED subject from a verified session/JWT. The roles MUST come
# # from your verified token claims or a DB lookup — NEVER from the request body,
# # query string, or an unverified header.
# async def get_subject(request: Request) -> Subject:
#     subject = await authenticate(request)  # your verified-auth implementation
#     if subject is None:
#         raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unauthenticated")
#     return subject
#
#
# # Function-level gate (deny by default) for actions with no specific object.
# def require_permission(action: str):
#     async def _guard(subject: Subject = Depends(get_subject)) -> Subject:
#         if not is_allowed(subject, action):
#             raise HTTPException(status.HTTP_403_FORBIDDEN, "Forbidden")
#         return subject
#     return _guard
#
#
# # Object-level (ABAC) route: LOAD the object, then authorize against it.
# @app.get("/api/invoices/{invoice_id}")
# async def read_invoice(invoice_id: str, subject: Subject = Depends(get_subject)):
#     # 1. Load the real object (query scoped by tenant — defense in depth).
#     invoice = invoice_repo.find_by_id(invoice_id, subject.tenant_id)
#     # 404 (not 403) so we don't leak existence of others' objects.
#     if invoice is None:
#         raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
#     # 2. Authorize against the LOADED object (stops IDOR/BOLA).
#     if not is_allowed(subject, "invoice:read", invoice):
#         raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
#     return invoice
#
#
# # Update with mass-assignment protection (BOPLA): allow-list fields only.
# # Prefer a strict Pydantic model that simply has no privileged fields:
# #   class InvoicePatch(BaseModel):
# #       model_config = ConfigDict(extra="forbid")
# #       amount_cents: int | None = None
# @app.patch("/api/invoices/{invoice_id}")
# async def update_invoice(
#     invoice_id: str, body: dict, subject: Subject = Depends(get_subject)
# ):
#     invoice = invoice_repo.find_by_id(invoice_id, subject.tenant_id)
#     if invoice is None:
#         raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
#     if not is_allowed(subject, "invoice:update", invoice):
#         raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
#     # owner_id / tenant_id / id are NOT allow-listed, so they can't be set.
#     patch = pick_allowed(body, ["amount_cents"])
#     # await invoice_repo.update(invoice.id, subject.tenant_id, patch)  # parameterized
#     return patch
#
#
# # Privileged function: assigning a role is guarded by "role:assign".
# @app.post("/api/users/{user_id}/roles")
# async def assign_role(
#     user_id: str, subject: Subject = Depends(require_permission("role:assign"))
# ):
#     # Reaching here means the caller already holds role:assign. A user can
#     # never grant themselves a role they don't already have a path to.
#     return {"ok": True}


# =============================================================================
# 7. SELF-CHECK — demonstrates behavior. Run:  python authz-rbac-abac.py
# =============================================================================


def _self_check() -> int:
    u1 = Subject(id="u_1", tenant_id="t_1", roles=("user",))
    u2 = Subject(id="u_2", tenant_id="t_1", roles=("user",))
    admin_t1 = Subject(id="a_1", tenant_id="t_1", roles=("admin",))
    user_other_tenant = Subject(id="u_3", tenant_id="t_2", roles=("user",))

    inv1 = Invoice(id="inv_1", type="invoice", owner_id="u_1", tenant_id="t_1")

    cases: list[tuple[str, bool, bool]] = [
        ("owner reads own invoice", is_allowed(u1, "invoice:read", inv1), True),
        ("other user reads invoice (IDOR blocked)", is_allowed(u2, "invoice:read", inv1), False),
        ("admin reads any invoice in tenant", is_allowed(admin_t1, "invoice:read", inv1), True),
        ("cross-tenant user blocked", is_allowed(user_other_tenant, "invoice:read", inv1), False),
        ("user lacks delete permission (RBAC)", is_allowed(u1, "invoice:delete", inv1), False),
        ("admin can delete", is_allowed(admin_t1, "invoice:delete", inv1), True),
        ("user cannot assign roles", is_allowed(u1, "role:assign"), False),
        ("object-required action without object => DENY", is_allowed(u1, "invoice:read"), False),
        ("unknown action => DENY (deny by default)", is_allowed(admin_t1, "spaceship:launch"), False),
    ]

    failures = 0
    for name, got, want in cases:
        ok = got == want
        failures += 0 if ok else 1
        print(f"{'PASS' if ok else 'FAIL'}  {name}  (got={got}, want={want})")

    # Mass-assignment defense: privileged keys are dropped.
    cleaned = pick_allowed(
        {"amount_cents": 100, "owner_id": "u_2", "role": "admin", "tenant_id": "t_2"},
        ["amount_cents"],
    )
    mass_ok = cleaned == {"amount_cents": 100}
    failures += 0 if mass_ok else 1
    print(f"{'PASS' if mass_ok else 'FAIL'}  mass-assignment allow-list strips privileged fields")

    print("\nAll checks passed." if failures == 0 else f"\n{failures} check(s) FAILED.")
    return failures


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    raise SystemExit(1 if _self_check() else 0)
