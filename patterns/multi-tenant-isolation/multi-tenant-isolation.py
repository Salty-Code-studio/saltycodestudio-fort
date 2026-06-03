"""
multi-tenant-isolation.py
-----------------------------------------------------------------------------
Multi-tenant data isolation for Python / FastAPI (Starlette-compatible).

What this gives you:
  1. Request-scoped TENANT CONTEXT (contextvars) — no globals, no threading
     ``tenant_id`` through every call.
  2. Server-side TENANT RESOLUTION from a verified principal — never from a
     client-controlled header/body/query (stops tenant spoofing).
  3. A TENANT-SCOPED REPOSITORY that *injects* ``tenant_id`` into every query and
     FAILS CLOSED when no tenant is in context (a forgotten scope becomes
     impossible, not silent). Parameterized SQL only.
  4. PostgreSQL ROW-LEVEL SECURITY (RLS) wiring as a defense-in-depth backstop
     (the SQL to apply is at the bottom of this file).
  5. IDOR/BOLA-safe FETCH-BY-ID: every external id is re-checked against the
     tenant; cross-tenant ids return 404 (not 403, which would confirm
     existence).
  6. MASS-ASSIGNMENT-SAFE WRITES: the server sets ``tenant_id``; it is stripped
     from client input (stops BOPLA / moving a row into another tenant).
  7. PER-TENANT CACHE KEYS (no cross-tenant cache bleed).
  8. PER-TENANT RATE LIMITING (bounds the noisy-neighbour / DoS blast radius).
  9. PER-TENANT ENVELOPE ENCRYPTION with the tenant id bound into the AEAD
     associated data (a ciphertext for tenant A cannot be decrypted as B).

Security philosophy enforced here:
  - Secure by default / deny by default: no tenant in context => DENY (raise),
    never "return everything".
  - Fail closed: any error or unknown tenant => DENY.
  - Validate at the trust boundary: tenant identity comes from trusted server
    state (verified session / verified-signature JWT / API-key lookup), never
    from client input.
  - Least privilege: the DB connects as a non-superuser, non-BYPASSRLS role.
  - Defense in depth: scoped repo AND RLS AND object-level checks.
  - Parameterized queries only. No string-concatenated SQL. No hardcoded secrets.

OWASP: A01:2021 Broken Access Control; A02:2021 Cryptographic Failures;
       A04:2021 Insecure Design; API1:2023 (BOLA / cross-tenant IDOR);
       API3:2023 (BOPLA / mass assignment); API4:2023 (resource consumption);
       API5:2023 (function-level authz).

NOTE: This hardens isolation and follows best practice. No control is
"unhackable". Pair with authentication, input validation, monitoring, and the
cross-tenant tests described in the README.

Dependencies (suggested): ``fastapi``, ``cryptography`` (AESGCM). The DB and
KMS/cache/counter interfaces are abstract so you can wire asyncpg/SQLAlchemy,
AWS KMS / Vault, and Redis.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import contextlib
import os
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import (
    Any,
    Awaitable,
    Callable,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    TypeVar,
)

# AEAD: AES-256-GCM via the well-vetted `cryptography` package.
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

T = TypeVar("T")


# =============================================================================
# 1. ERRORS
# =============================================================================

class IsolationError(Exception):
    """Raised on any isolation violation. Map to 403/500 at the edge."""


class NotFoundError(Exception):
    """Resource absent OR belongs to another tenant. Map to 404 at the edge."""


# =============================================================================
# 2. TENANT CONTEXT (request-scoped via contextvars, never a module global)
# =============================================================================

@dataclass(frozen=True)
class TenantContext:
    """Trusted, server-resolved identity for the current request/task."""

    tenant_id: str
    user_id: str
    # Roles SCOPED TO THIS TENANT. "admin" here means admin *of this tenant*.
    roles: tuple[str, ...] = ()


# Default None => fail closed when no context has been established.
_tenant_ctx: ContextVar[Optional[TenantContext]] = ContextVar(
    "tenant_ctx", default=None
)


@contextlib.contextmanager
def tenant_context(ctx: TenantContext):
    """Bind ``ctx`` for the duration of the block (sync or via async wrappers).

    Use ``set``/``reset`` directly in async middleware (see Section 8) so the
    context propagates across awaits within the same request.
    """
    if not ctx.tenant_id or not ctx.user_id:
        raise IsolationError("Refusing to run without a resolved tenant context")
    token = _tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        _tenant_ctx.reset(token)


def require_tenant() -> TenantContext:
    """Read the current tenant context. FAILS CLOSED: raises if none is set.

    This is what makes a forgotten scope impossible to ignore — code that did not
    establish a tenant cannot silently operate unscoped/cross-tenant.
    """
    ctx = _tenant_ctx.get()
    if ctx is None:
        raise IsolationError(
            "No tenant in context — refusing to access tenant data (fail closed)"
        )
    return ctx


# =============================================================================
# 3. TENANT RESOLUTION — from TRUSTED server state only (stops spoofing)
# =============================================================================

@dataclass(frozen=True)
class Membership:
    tenant_id: str
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifiedPrincipal:
    """The principal your auth layer produces from a *verified* source.

    CRITICAL: ``memberships`` must come from trusted server state (a verified
    session, a JWT whose signature you verified, or a server-side API-key
    lookup) — NOT from raw request input.
    """

    user_id: str
    memberships: tuple[Membership, ...] = field(default_factory=tuple)


def resolve_tenant_context(
    principal: VerifiedPrincipal,
    requested_tenant_id: Optional[str] = None,
) -> TenantContext:
    """Resolve the tenant for this request.

    ``requested_tenant_id`` MAY come from routing (subdomain/path) as a *hint*,
    but it is not trusted on its own: we verify the principal is a member of it.
    Never read the tenant from ``X-Tenant-Id`` / body / query for authorization.
    """
    if not principal.memberships:
        raise IsolationError("Principal has no tenant memberships")

    if requested_tenant_id is not None:
        membership = next(
            (m for m in principal.memberships if m.tenant_id == requested_tenant_id),
            None,
        )
        if membership is None:
            # Asked for a tenant they don't belong to => deny (treat as 404).
            raise NotFoundError()
    elif len(principal.memberships) == 1:
        membership = principal.memberships[0]
    else:
        raise IsolationError("Ambiguous tenant — specify the tenant explicitly")

    return TenantContext(
        tenant_id=membership.tenant_id,
        user_id=principal.user_id,
        roles=membership.roles,
    )


# =============================================================================
# 4. TENANT-SCOPED DATA ACCESS — inject `tenant_id`, fail closed
# =============================================================================

class Connection(Protocol):
    """Minimal async DB interface (asyncpg-style; parameters are positional $1..).

    Adapt to your driver. The KEY requirement: parameters are BOUND, never
    string-interpolated into SQL.
    """

    async def fetch(self, sql: str, *args: Any) -> Sequence[Mapping[str, Any]]: ...
    async def fetchrow(self, sql: str, *args: Any) -> Optional[Mapping[str, Any]]: ...
    async def execute(self, sql: str, *args: Any) -> str: ...


_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _assert_identifier(name: str) -> None:
    """Allow-list SQL identifiers (table/column names cannot be bind params)."""
    if not _IDENTIFIER_RE.match(name):
        raise IsolationError(f"Unsafe SQL identifier: {name!r}")


def _clamp_int(value: int, lo: int, hi: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        v = lo
    return max(lo, min(hi, v))


class TenantScopedRepo:
    """Tenant-scoped data layer.

    Every method reads the tenant from context and INJECTS the predicate; there
    is no method that lets a request path query across tenants. This is the
    PRIMARY application-level control; RLS (Section 10) is the DB backstop.
    """

    def __init__(self, conn: Connection) -> None:
        self._conn = conn

    async def list(
        self,
        table: str,
        filters: Optional[Mapping[str, Any]] = None,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Mapping[str, Any]]:
        """SELECT rows, always scoped to the current tenant. Parameterized."""
        ctx = require_tenant()  # raises (fail closed) if no context
        _assert_identifier(table)

        params: list[Any] = [ctx.tenant_id]
        wheres = ["tenant_id = $1"]
        for col, val in (filters or {}).items():
            _assert_identifier(col)
            params.append(val)
            wheres.append(f"{col} = ${len(params)}")

        params.append(_clamp_int(limit, 1, 500))
        params.append(_clamp_int(offset, 0, 1_000_000))
        sql = (
            f"SELECT * FROM {table} WHERE {' AND '.join(wheres)} "
            f"ORDER BY created_at DESC LIMIT ${len(params) - 1} OFFSET ${len(params)}"
        )
        return await self._conn.fetch(sql, *params)

    async def get_by_id_or_404(self, table: str, row_id: str) -> Mapping[str, Any]:
        """IDOR/BOLA-safe fetch. Untrusted id is queried WITH the tenant
        predicate; a row in another tenant simply isn't returned -> 404 (we do
        NOT confirm it exists elsewhere)."""
        ctx = require_tenant()
        _assert_identifier(table)
        sql = f"SELECT * FROM {table} WHERE id = $1 AND tenant_id = $2 LIMIT 1"
        row = await self._conn.fetchrow(sql, row_id, ctx.tenant_id)
        if row is None:
            raise NotFoundError()  # absent OR not ours => 404
        return row

    async def insert(self, table: str, values: Mapping[str, Any]) -> Mapping[str, Any]:
        """Mass-assignment-safe INSERT. The server sets ``tenant_id``; any
        client-supplied ``tenant_id`` is overwritten (stops BOPLA)."""
        ctx = require_tenant()
        _assert_identifier(table)

        safe: dict[str, Any] = {**dict(values), "tenant_id": ctx.tenant_id}
        cols = list(safe.keys())
        for c in cols:
            _assert_identifier(c)

        placeholders = ", ".join(f"${i + 1}" for i in range(len(cols)))
        sql = (
            f"INSERT INTO {table} ({', '.join(cols)}) "
            f"VALUES ({placeholders}) RETURNING *"
        )
        row = await self._conn.fetchrow(sql, *[safe[c] for c in cols])
        if row is None:  # defensive; RETURNING should yield a row
            raise IsolationError("Insert returned no row")
        return row

    async def update_by_id_or_404(
        self, table: str, row_id: str, patch: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """Tenant-scoped UPDATE by id. WHERE carries id AND tenant_id, so a
        cross-tenant target updates nothing -> 404. ``tenant_id``/``id`` are
        never updatable from ``patch``."""
        ctx = require_tenant()
        _assert_identifier(table)

        rest = {k: v for k, v in patch.items() if k not in ("tenant_id", "id")}
        if not rest:
            raise IsolationError("Empty update")
        cols = list(rest.keys())
        for c in cols:
            _assert_identifier(c)

        sets = ", ".join(f"{c} = ${i + 1}" for i, c in enumerate(cols))
        params = [rest[c] for c in cols] + [row_id, ctx.tenant_id]
        sql = (
            f"UPDATE {table} SET {sets} "
            f"WHERE id = ${len(params) - 1} AND tenant_id = ${len(params)} RETURNING *"
        )
        row = await self._conn.fetchrow(sql, *params)
        if row is None:
            raise NotFoundError()  # absent OR not ours => 404
        return row

    async def delete_by_id_or_404(self, table: str, row_id: str) -> None:
        """Tenant-scoped DELETE; cross-tenant id deletes nothing -> 404."""
        ctx = require_tenant()
        _assert_identifier(table)
        sql = f"DELETE FROM {table} WHERE id = $1 AND tenant_id = $2"
        status = await self._conn.execute(sql, row_id, ctx.tenant_id)
        # asyncpg returns e.g. "DELETE 1"; treat "DELETE 0" as not found.
        if status.strip().upper().endswith(" 0"):
            raise NotFoundError()


# =============================================================================
# 5. RLS-AWARE TRANSACTION — set the tenant for the DB session (backstop)
# =============================================================================

@contextlib.asynccontextmanager
async def tenant_transaction(conn: Connection):
    """Open a transaction with the PostgreSQL RLS session variable set to the
    current tenant. The RLS policies (Section 10) then enforce
    ``tenant_id = current_setting('app.tenant_id')`` on EVERY row, independently
    of the application code. We use ``set_config(..., is_local => true)`` bound
    as a parameter (never interpolated), connecting as a non-superuser,
    non-BYPASSRLS role."""
    ctx = require_tenant()
    await conn.execute("BEGIN")
    try:
        await conn.execute("SELECT set_config('app.tenant_id', $1, true)", ctx.tenant_id)
        yield conn
        await conn.execute("COMMIT")
    except BaseException:
        await conn.execute("ROLLBACK")
        raise


# =============================================================================
# 6. PER-TENANT CACHE KEYS / STORAGE PATHS — no cross-tenant bleed
# =============================================================================

def tenant_cache_key(*parts: str) -> str:
    """Cache key namespaced to the current tenant. NEVER cache tenant data under
    a bare key like ``user:42`` — namespace it so tenant B can't read/overwrite
    tenant A's value. The tenant id comes from context (forgetting it is
    impossible here)."""
    ctx = require_tenant()
    for p in parts:
        if ":" in p:
            raise IsolationError("Cache key part may not contain ':'")
    return ":".join(("t", ctx.tenant_id, *parts))


_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def tenant_storage_path(*parts: str) -> str:
    """Object-storage / blob path namespaced to the current tenant."""
    ctx = require_tenant()
    for p in parts:
        if not _PATH_SEG_RE.match(p):
            raise IsolationError("Unsafe storage path segment")
    return "/".join(("tenants", ctx.tenant_id, *parts))


# =============================================================================
# 7. PER-TENANT RATE LIMITING — bound the noisy-neighbour blast radius
# =============================================================================

class CounterStore(Protocol):
    """Atomic counter (e.g. Redis). ``incr`` must be atomic and set a TTL on
    first increment. See the ``rate-limiting`` pattern for a full token-bucket."""

    async def incr(self, key: str, window_seconds: int) -> int: ...


@dataclass(frozen=True)
class TenantRateLimit:
    max: int            # max requests per tenant per window
    window_seconds: int


async def enforce_tenant_rate_limit(
    store: CounterStore, bucket: str, limit: TenantRateLimit
) -> tuple[bool, int]:
    """Enforce a per-tenant cap. One abusive tenant exhausts only ITS budget,
    never everyone else's. Combine with per-IP/per-user limits.

    Returns ``(allowed, count)``. The store error (if any) propagates so the
    caller can fail closed on sensitive paths."""
    ctx = require_tenant()
    safe_bucket = re.sub(r"[^a-z0-9_]", "_", bucket.lower())
    key = f"ratelimit:t:{ctx.tenant_id}:{safe_bucket}"
    count = await store.incr(key, limit.window_seconds)
    return (count <= limit.max, count)


# =============================================================================
# 8. PER-TENANT ENVELOPE ENCRYPTION — key isolation + AEAD bound to tenant
# =============================================================================

class Kms(Protocol):
    """KMS abstraction (AWS KMS / GCP KMS / Vault transit, ...). The ROOT key
    never leaves the KMS; we wrap/unwrap a per-tenant Data Encryption Key (DEK).
    Never hardcode key material."""

    async def generate_data_key(self, tenant_id: str) -> tuple[bytes, bytes]:
        """Return ``(plaintext_dek_32_bytes, kms_wrapped_dek)``."""
        ...

    async def unwrap_data_key(self, tenant_id: str, wrapped: bytes) -> bytes:
        """Unwrap a previously-wrapped DEK to plaintext (short-lived in memory)."""
        ...


class DekStore(Protocol):
    """Persists WRAPPED per-tenant DEKs (never the plaintext DEK)."""

    async def get_wrapped_dek(self, tenant_id: str) -> Optional[bytes]: ...
    async def put_wrapped_dek(self, tenant_id: str, wrapped: bytes) -> None: ...


_ENVELOPE_VERSION = 0x01
_NONCE_BYTES = 12  # 96-bit nonce, the standard for GCM


def _aad(tenant_id: str) -> bytes:
    """Associated data binds a ciphertext to a specific tenant id."""
    return f"tenant:{tenant_id}".encode("utf-8")


async def _get_or_create_tenant_dek(kms: Kms, dek_store: DekStore, tenant_id: str) -> bytes:
    wrapped = await dek_store.get_wrapped_dek(tenant_id)
    if wrapped is not None:
        return await kms.unwrap_data_key(tenant_id, wrapped)
    plaintext, new_wrapped = await kms.generate_data_key(tenant_id)
    await dek_store.put_wrapped_dek(tenant_id, new_wrapped)
    return plaintext


async def encrypt_for_tenant(kms: Kms, dek_store: DekStore, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` for the CURRENT tenant.

    Defense in depth: the tenant id is bound into the AEAD ASSOCIATED DATA. A
    ciphertext produced for tenant A FAILS its authentication tag if decrypted
    in tenant B's context. A fresh random 96-bit nonce is generated per call
    (nonce reuse with GCM is catastrophic). Keys are per-tenant, so a single key
    compromise is limited to one tenant, and deleting a tenant's DEK
    crypto-shreds that tenant's data.

    Envelope layout: ``[version(1)][nonce(12)][ciphertext+tag]``.
    """
    ctx = require_tenant()
    dek = await _get_or_create_tenant_dek(kms, dek_store, ctx.tenant_id)
    aesgcm = AESGCM(dek)  # validates key length (must be 16/24/32 bytes)
    nonce = os.urandom(_NONCE_BYTES)  # CSPRNG, unique per message
    ct = aesgcm.encrypt(nonce, plaintext, _aad(ctx.tenant_id))
    return bytes([_ENVELOPE_VERSION]) + nonce + ct


async def decrypt_for_tenant(kms: Kms, dek_store: DekStore, envelope: bytes) -> bytes:
    """Decrypt an envelope for the CURRENT tenant. If it was produced for another
    tenant (different AAD) or tampered, GCM tag verification fails and we raise a
    GENERIC error — fail closed, no plaintext leaks, and callers cannot tell
    "wrong tenant" from "tampered" (avoids an oracle)."""
    ctx = require_tenant()
    if len(envelope) < 1 + _NONCE_BYTES + 16:
        raise IsolationError("Malformed ciphertext envelope")
    if envelope[0] != _ENVELOPE_VERSION:
        raise IsolationError("Unsupported ciphertext version")

    nonce = envelope[1 : 1 + _NONCE_BYTES]
    ct = envelope[1 + _NONCE_BYTES :]

    wrapped = await dek_store.get_wrapped_dek(ctx.tenant_id)
    if wrapped is None:
        raise IsolationError("No encryption key for tenant")
    dek = await kms.unwrap_data_key(ctx.tenant_id, wrapped)
    aesgcm = AESGCM(dek)
    try:
        return aesgcm.decrypt(nonce, ct, _aad(ctx.tenant_id))
    except InvalidTag:
        # Generic failure: do not reveal wrong-tenant vs tampered.
        raise IsolationError("Decryption failed (auth tag mismatch)")


# =============================================================================
# 9. FASTAPI ADAPTERS — establish tenant context per request, fail closed
# =============================================================================
#
# These are written so the file imports cleanly even if FastAPI/Starlette are
# not installed (the heavy imports are local). Wire them into your app:
#
#   from fastapi import Depends, FastAPI
#   app = FastAPI()
#   app.add_middleware(TenantContextMiddleware)   # see below
#
#   @app.get("/invoices/{invoice_id}")
#   async def get_invoice(invoice_id: str, ctx: TenantContext = Depends(current_tenant)):
#       repo = TenantScopedRepo(conn)             # conn from your DB dependency
#       return await repo.get_by_id_or_404("invoices", invoice_id)
#
# Your AUTH dependency must set request.state.principal to a VerifiedPrincipal
# built from a *verified* session/JWT/API key — never from raw request input.


def current_tenant() -> TenantContext:
    """FastAPI dependency: return the request's tenant context (fail closed)."""
    return require_tenant()


def require_tenant_rate_limit(
    store: CounterStore, bucket: str, limit: TenantRateLimit
) -> Callable[[], Awaitable[None]]:
    """FastAPI dependency factory enforcing a per-tenant rate limit on a route.

    Fails CLOSED: if the counter store is unreachable, the underlying error
    propagates and the request is rejected rather than silently allowed.
    """

    async def _dep() -> None:
        from fastapi import HTTPException  # local import; optional dependency

        allowed, _count = await enforce_tenant_rate_limit(store, bucket, limit)
        if not allowed:
            raise HTTPException(status_code=429, detail="Too Many Requests")

    return _dep


def build_tenant_context_middleware() -> Any:
    """Return a Starlette/FastAPI middleware class that resolves and binds the
    tenant context for each request via contextvars.

    Tenant identity comes from the verified principal + an OPTIONAL routing hint
    (path param ``tenant`` or a subdomain you parsed). The ``X-Tenant-Id`` header
    is deliberately NOT used for authorization. On any failure we fail closed.
    """
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse

    class TenantContextMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):  # type: ignore[override]
            principal: Optional[VerifiedPrincipal] = getattr(
                request.state, "principal", None
            )
            if principal is None:
                return JSONResponse({"error": "unauthenticated"}, status_code=401)

            # Routing HINT only. NEVER trust request.headers["x-tenant-id"].
            hint = request.path_params.get("tenant")
            try:
                ctx = resolve_tenant_context(principal, hint)
            except NotFoundError:
                # Cross-tenant / unknown => 404 (don't confirm existence).
                return JSONResponse({"error": "not_found"}, status_code=404)
            except IsolationError:
                return JSONResponse({"error": "forbidden"}, status_code=403)

            # Bind for the whole request (propagates across awaits).
            token = _tenant_ctx.set(ctx)
            try:
                return await call_next(request)
            finally:
                _tenant_ctx.reset(token)

    return TenantContextMiddleware


# Convenience: for background jobs/tasks, rebuild context from the payload that
# carried the tenant id (set when the job was enqueued), so workers are scoped too.
async def run_job_in_tenant(
    principal: VerifiedPrincipal,
    tenant_id: str,
    fn: Callable[[], Awaitable[T]],
) -> T:
    """Re-establish tenant context inside a worker and run the job scoped."""
    ctx = resolve_tenant_context(principal, tenant_id)
    token = _tenant_ctx.set(ctx)
    try:
        return await fn()
    finally:
        _tenant_ctx.reset(token)


# =============================================================================
# 10. POSTGRES ROW-LEVEL SECURITY (RLS) — apply once per table (backstop)
# -----------------------------------------------------------------------------
# Database-level enforcement that backs up the application repo. Run as a
# privileged migration role. The APPLICATION connects as a non-superuser,
# non-BYPASSRLS role; `tenant_transaction` sets `app.tenant_id` per transaction.
#
# -- 1) Least-privilege application role (NO SUPERUSER, NO BYPASSRLS).
# --    Superusers and BYPASSRLS roles skip RLS entirely — never use them for
# --    the app connection.
# CREATE ROLE app_role LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS;
#
# -- 2) Enable AND FORCE RLS so even the table owner is subject to it.
# ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
# ALTER TABLE invoices FORCE  ROW LEVEL SECURITY;
#
# -- 3) Deny-by-default isolation policy. USING filters reads/updates/deletes;
# --    WITH CHECK blocks writing a row into another tenant (mass-assignment
# --    backstop).
# CREATE POLICY tenant_isolation ON invoices
#   USING      (tenant_id = current_setting('app.tenant_id', true))
#   WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
#
# -- 4) Grant only what the app needs (least privilege).
# GRANT SELECT, INSERT, UPDATE, DELETE ON invoices TO app_role;
#
# -- Repeat ENABLE/FORCE/POLICY/GRANT for EVERY tenant-scoped table, including
# -- join/child tables (a policy on the parent does NOT cover joined tables).
#
# Notes:
#  - current_setting('app.tenant_id', true) returns NULL if unset; with
#    tenant_id NOT NULL the comparison is NULL => no rows match, i.e. it FAILS
#    CLOSED (no tenant set => see nothing) rather than open.
#  - RLS is a BACKSTOP, not a replacement for the scoped repo and object-level
#    checks. Keep all layers (defense in depth).
# =============================================================================
