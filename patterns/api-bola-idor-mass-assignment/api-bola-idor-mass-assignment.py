"""
api-bola-idor-mass-assignment.py — Hardened API object-level authorization
                                    (Python / FastAPI)
==============================================================================
Security philosophy (saltycodestudio-fort):
    defense-in-depth · secure-by-default · least privilege · fail-closed ·
    validate at every trust boundary · never trust client input · deny by default.

Defends against the most common (and most damaging) API vulnerability class:
    - BOLA / IDOR              (OWASP API1:2023) — verify OWNERSHIP, not just auth
    - Mass assignment (BOPLA)  (OWASP API3:2023) — ALLOWLIST writable fields
    - Excessive data exposure  (OWASP API3:2023) — ALLOWLIST returned fields (DTO)
    - Unbounded queries        (OWASP API4:2023) — CAP pagination

Four secure-by-default, fail-closed layers (the same controls as the .ts file):
    1. Ownership lives in the QUERY: every read/write is scoped to the subject's
       tenant in the SQL itself (`WHERE id = $1 AND tenant_id = $2`), parameterized.
       A missing or foreign object resolves to 404 — no existence leak — and the
       handler stops. The ownership check runs against the PERSISTED record's real
       owner, never against an id/owner the client supplied.
    2. Input allowlist in the SCHEMA: client write input is parsed through Pydantic
       models with `extra="forbid"`, which REJECT unknown keys. Privileged /
       server-owned fields (owner_id, tenant_id, role, internal_risk_score,
       timestamps, ...) are STRUCTURALLY ABSENT from the input models, so they
       cannot be mass-assigned even if validation were somehow bypassed. We NEVER
       spread the raw body onto an ORM object (`Model(**body)` / `.update(**body)`).
    3. Output allowlist in the DTO: responses are serialized through explicit
       response models that name only the safe-to-return fields. Sensitive fields
       (internal_risk_score, storage_key) are absent from the DTO, so they cannot
       leak even if a future dev forgets — they were never added.
    4. Cap in the PAGINATOR: a client-supplied limit is clamped to a hard maximum,
       fail-closed on garbage, and reads use keyset (cursor) pagination so a single
       request can never pull an unbounded result set.

Dependencies:
    pip install "fastapi>=0.110" "pydantic>=2.6"

NEVER claim this is "unhackable." It is hardened/best-practice and raises the bar
substantially against the #1 API breach class. Pair it with authentication
(see patterns/authn-jwt), a central RBAC/ABAC policy (see patterns/authz-rbac-abac),
rate limiting, structured logging of denied/foreign-object access, and monitoring.

Refs: OWASP API1:2023 (BOLA), API3:2023 (BOPLA: mass assignment + excessive
      property exposure), API4:2023 (Unrestricted Resource Consumption),
      A01:2021 (Broken Access Control), OWASP IDOR / Mass Assignment / Authorization
      Cheat Sheets.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated, Literal, Optional, Protocol

from fastapi import Depends, HTTPException, Path, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

# =============================================================================
# 1. DOMAIN MODEL
#
# The full persisted row contains SENSITIVE and SERVER-OWNED fields that must
# NEVER be (a) writable from client input or (b) serialized to a response.
# This is a plain dataclass standing in for your ORM model (SQLAlchemy, etc.).
# =============================================================================

Visibility = Literal["private", "shared", "public"]


@dataclass
class DocumentRow:
    """The full DB row. Note the fields that must never leak or be client-set."""

    id: str
    owner_id: str          # SERVER-OWNED — never set or trusted from client input
    tenant_id: str         # SERVER-OWNED — multi-tenant isolation boundary
    title: str
    body: str
    visibility: Visibility  # SERVER-CONSTRAINED privileged field (e.g. "public")
    internal_risk_score: int  # SENSITIVE — internal only, must never reach a client
    storage_key: str          # SENSITIVE — must never appear in a client response
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class Subject:
    """The authenticated subject.

    CRITICAL: this MUST be derived from a trusted server-side source (a verified
    session or a JWT whose signature you verified — see patterns/authn-jwt) —
    NEVER from a request body, query string, cookie, or unverified header. The
    whole BOLA exploit is trusting a client-claimed identity/ownership value.
    """

    id: str
    tenant_id: str
    roles: tuple[str, ...] = ()


def _is_admin(subject: Subject) -> bool:
    return "admin" in subject.roles


# =============================================================================
# 2. INPUT ALLOWLISTS  (defeat MASS ASSIGNMENT / BOPLA — OWASP API3:2023)
#
# Each model names EXACTLY the fields a client may write. `extra="forbid"`
# makes unknown keys a validation error, so `role`, `owner_id`, `tenant_id`,
# `internal_risk_score`, "public" visibility, etc. smuggled in the body are
# REJECTED — not silently written. Privileged/server-owned fields are
# STRUCTURALLY ABSENT from these models, so they cannot be mass-assigned even
# if validation were bypassed. We construct the row from these validated fields
# only; we NEVER do `DocumentRow(**body)` / `Model.update(**body)`.
# =============================================================================


class CreateDocumentInput(BaseModel):
    """Fields the client may set when CREATING a document. Nothing else."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=100_000)
    # NOTE: visibility intentionally restricted to a NON-public subset. Publishing
    # ("public") requires a separate, explicitly authorized action — a client must
    # not be able to self-publish via create. The literal type makes "public"
    # structurally impossible to pass here.
    visibility: Literal["private", "shared"] = "private"


class UpdateDocumentInput(BaseModel):
    """Fields the client may change when UPDATING. All optional; none privileged."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    body: Optional[str] = Field(default=None, max_length=100_000)
    visibility: Optional[Literal["private", "shared"]] = None

    @field_validator("title", "body", "visibility", mode="after")
    @classmethod
    def _noop(cls, v: object) -> object:  # field-level rules live in Field(...)
        return v

    def has_updates(self) -> bool:
        """True only if the client actually sent at least one updatable field.
        `exclude_unset` distinguishes "field omitted" from "field set to None"."""
        return len(self.model_dump(exclude_unset=True)) > 0


# =============================================================================
# 3. OUTPUT DTO  (defeat EXCESSIVE DATA EXPOSURE — OWASP API3:2023)
#
# Never serialize the raw row. Map it through an explicit response model that
# allowlists safe fields. `internal_risk_score` and `storage_key` are ABSENT
# here, so they CANNOT leak even if a future dev forgets — they were never
# added. This is the allowlist on output mirroring the allowlist on input.
# =============================================================================


class DocumentDTO(BaseModel):
    """The ONLY shape a document should reach the client in. Allowlist on output."""

    # `extra="forbid"` here is a build-time guard: if someone tries to stuff an
    # unexpected attribute into the DTO it errors loudly rather than leaking.
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    body: str
    visibility: Visibility
    owner_id: str  # safe to echo to a viewer who may see the doc; useful to clients
    created_at: str
    updated_at: str


def to_document_dto(row: DocumentRow) -> DocumentDTO:
    """Project a raw row down to its safe, allowlisted representation.

    We construct the DTO field-by-field on purpose. We do NOT do
    `DocumentDTO(**vars(row))`, because that would re-introduce the very
    excessive-exposure risk this layer exists to prevent — a new sensitive
    column added to the row must NOT silently start flowing to clients.
    """
    return DocumentDTO(
        id=row.id,
        title=row.title,
        body=row.body,
        visibility=row.visibility,
        owner_id=row.owner_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class DocumentPageDTO(BaseModel):
    """A bounded page of documents plus an opaque cursor for the next page."""

    model_config = ConfigDict(extra="forbid")

    items: list[DocumentDTO]
    next_cursor: Optional[str] = None  # None when the result set is exhausted


# =============================================================================
# 4. PAGINATION CAP  (defeat UNBOUNDED QUERIES — OWASP API4:2023)
#
# Clamp the client-supplied limit to a hard maximum, fail-closed on garbage,
# and use opaque keyset (cursor) pagination so a request can never pull an
# unbounded result set. `?limit=999999999` is an exfiltration + DoS primitive;
# we never honor it.
# =============================================================================

PAGE_LIMIT_DEFAULT = 20
PAGE_LIMIT_MAX = 100   # hard cap — no request may exceed this
CURSOR_MAX_LEN = 256   # reject absurd cursor values fail-closed


@dataclass(frozen=True)
class PageParams:
    limit: int
    cursor: Optional[str] = None  # the id to read AFTER; None = first page


def parse_page_params(
    # FastAPI validates+clamps at the boundary: ge/le bound the limit so a value
    # outside [1, MAX] is a 422, and the default is a small page. We additionally
    # clamp in code below for defense-in-depth (callers may invoke this directly).
    limit: Annotated[int, Query(ge=1, le=PAGE_LIMIT_MAX)] = PAGE_LIMIT_DEFAULT,
    cursor: Annotated[Optional[str], Query(max_length=CURSOR_MAX_LEN)] = None,
) -> PageParams:
    """FastAPI dependency: parse + clamp pagination input, fail-closed.

    Never trusts the client's number directly:
      - out of [1, MAX] at the HTTP edge      -> 422 (FastAPI Query bounds)
      - belt-and-suspenders clamp in code     -> never exceeds the hard cap
      - empty / oversized cursor              -> treated as no cursor (first page)
    """
    safe_limit = max(1, min(int(limit), PAGE_LIMIT_MAX))  # clamp regardless of edge
    safe_cursor = cursor if (cursor and 0 < len(cursor) <= CURSOR_MAX_LEN) else None
    return PageParams(limit=safe_limit, cursor=safe_cursor)


@dataclass(frozen=True)
class Page:
    items: list[DocumentRow]
    next_cursor: Optional[str]


# =============================================================================
# 5. REPOSITORY  (ownership lives in the QUERY — defense in depth)
#
# Every read/write is SCOPED to the subject's tenant in the SQL itself, using
# PARAMETERIZED queries. Even if a handler forgot its ownership assert, a
# cross-tenant object simply isn't returned. This is the second layer that
# stops BOLA/IDOR.
#
# The in-memory dict below stands in for a real DB. The `Db` Protocol shows the
# PARAMETERIZED shape (`query(text, params)`) you must keep with your real data
# layer — params are bound, NEVER string-concatenated / f-stringed into SQL.
# =============================================================================


class Db(Protocol):
    """Parameterized query interface — params are bound, never interpolated."""

    async def query(self, text: str, params: tuple[object, ...]) -> list[dict]: ...


class DocumentRepository:
    """Reference repository.

    Production code routes through `self.db` (parameterized SQL/ORM). The
    in-memory dict here is FOR READABILITY/TESTS ONLY — it mirrors the exact
    same tenant/owner scoping semantics as the SQL.
    """

    def __init__(self, db: Optional[Db] = None) -> None:
        self._db = db
        self._store: dict[str, DocumentRow] = {}  # demo only; not durable

    async def find_owned_by_id(self, doc_id: str, subject: Subject) -> Optional[DocumentRow]:
        """Fetch ONE document, SCOPED to the subject's tenant.

        Returns None if it does not exist OR belongs to another tenant — the
        caller cannot tell which (no existence leak). This is the core BOLA/IDOR
        defense at the data layer. Note `tenant_id` is BOUND, never concatenated:

            SELECT * FROM documents WHERE id = $1 AND tenant_id = $2 LIMIT 1
                                                    -- ^ bound param, not f-string
        """
        if self._db is not None:
            rows = await self._db.query(
                "SELECT * FROM documents WHERE id = $1 AND tenant_id = $2 LIMIT 1",
                (doc_id, subject.tenant_id),  # parameterized — never interpolated
            )
            row = _row_from_record(rows[0]) if rows else None
        else:
            row = self._store.get(doc_id)
            if row is not None and row.tenant_id != subject.tenant_id:
                row = None  # tenant isolation enforced for EVERYONE, incl. admins

        if row is None:
            return None
        # Within the tenant: admins may cross OWNER boundaries; non-admins may not
        # see another user's PRIVATE doc. Fail-closed: hide it (-> 404 upstream).
        if (
            not _is_admin(subject)
            and row.owner_id != subject.id
            and row.visibility == "private"
        ):
            return None
        return row

    async def list_owned(self, subject: Subject, page: PageParams) -> Page:
        """List the subject's tenant docs, bounded by the (already-clamped) limit.

        Keyset (cursor) pagination, parameterized, fetching `limit + 1` to detect
        whether a next page exists. `tenant_id` is BOUND — never interpolated.
        """
        if self._db is not None:
            rows = await self._db.query(
                """
                SELECT * FROM documents
                 WHERE tenant_id = $1
                   AND ($2::text IS NULL OR id > $2)
                 ORDER BY id ASC
                 LIMIT $3
                """,
                (subject.tenant_id, page.cursor, page.limit + 1),
            )
            records = [_row_from_record(r) for r in rows]
        else:
            records = [
                r
                for r in self._store.values()
                if r.tenant_id == subject.tenant_id
                and (page.cursor is None or r.id > page.cursor)
            ]
            records.sort(key=lambda r: r.id)
            records = records[: page.limit + 1]

        return self._to_page(records, page.limit)

    @staticmethod
    def _to_page(rows: list[DocumentRow], limit: int) -> Page:
        has_more = len(rows) > limit
        items = rows[:limit] if has_more else rows
        next_cursor = items[-1].id if (has_more and items) else None
        return Page(items=items, next_cursor=next_cursor)

    async def create(self, data: CreateDocumentInput, subject: Subject) -> DocumentRow:
        """Create from an ALREADY-VALIDATED, allowlisted input.

        The SERVER sets owner_id / tenant_id / timestamps / internal fields —
        they are NOT taken from the client. This is the create-side mass-assignment
        defense: only `title`, `body`, and a constrained `visibility` come from the
        validated input model; everything privileged is set here.
        """
        now = _now_iso()
        row = DocumentRow(
            id=_crypto_random_id(),
            owner_id=subject.id,        # server-owned
            tenant_id=subject.tenant_id,  # server-owned
            title=data.title,
            body=data.body,
            visibility=data.visibility,   # constrained enum from the input model
            internal_risk_score=0,        # server-owned, never client-set
            storage_key=f"docs/{subject.tenant_id}/{_crypto_random_id()}",  # server
            created_at=now,
            updated_at=now,
        )
        if self._db is not None:
            await self._db.query(
                """
                INSERT INTO documents
                    (id, owner_id, tenant_id, title, body, visibility,
                     internal_risk_score, storage_key, created_at, updated_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                """,
                (
                    row.id, row.owner_id, row.tenant_id, row.title, row.body,
                    row.visibility, row.internal_risk_score, row.storage_key,
                    row.created_at, row.updated_at,
                ),
            )
        else:
            self._store[row.id] = row
        return row

    async def update(self, existing: DocumentRow, patch: UpdateDocumentInput) -> DocumentRow:
        """Apply an ALREADY-VALIDATED, allowlisted patch to an OWNED row.

        The patch model cannot contain privileged fields, so only safe columns
        can change. We apply ONLY the fields the client actually set
        (`exclude_unset`) onto the existing row — we never spread the raw body,
        and the server controls `updated_at`. The UPDATE is re-scoped by tenant
        in the WHERE clause (defense in depth).
        """
        changes = patch.model_dump(exclude_unset=True)
        existing.title = changes.get("title", existing.title)
        existing.body = changes.get("body", existing.body)
        existing.visibility = changes.get("visibility", existing.visibility)
        existing.updated_at = _now_iso()  # server-owned timestamp

        if self._db is not None:
            await self._db.query(
                """
                UPDATE documents
                   SET title = $1, body = $2, visibility = $3, updated_at = $4
                 WHERE id = $5 AND tenant_id = $6
                """,  # re-scoped by tenant — defense in depth
                (
                    existing.title, existing.body, existing.visibility,
                    existing.updated_at, existing.id, existing.tenant_id,
                ),
            )
        else:
            self._store[existing.id] = existing
        return existing


def _row_from_record(record: dict) -> DocumentRow:
    """Map a raw DB record (snake_case columns) to a DocumentRow. Adjust to your
    driver/ORM. Kept explicit so a new column never auto-flows anywhere."""
    return DocumentRow(
        id=record["id"],
        owner_id=record["owner_id"],
        tenant_id=record["tenant_id"],
        title=record["title"],
        body=record["body"],
        visibility=record["visibility"],
        internal_risk_score=record["internal_risk_score"],
        storage_key=record["storage_key"],
        created_at=record["created_at"],
        updated_at=record["updated_at"],
    )


def _crypto_random_id() -> str:
    """Cryptographically-strong opaque id (raises enumeration cost; NOT authz).

    Unguessable != authorized — a leaked/shared id still needs the ownership
    check above. This is a SECONDARY control only.
    """
    return secrets.token_hex(16)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# =============================================================================
# 6. CORE USE-CASES  (framework-agnostic; the security lives HERE)
#
# Each function takes an already-authenticated Subject and the raw/validated
# client input, and enforces, in order:
#     input allowlist -> ownership-scoped load -> ownership assert -> output DTO.
# Returning 404 (not 403) for foreign/missing objects avoids leaking which ids
# exist. These are wired into FastAPI in section 7, but hold all the security so
# they can be unit-tested and reused from any transport.
# =============================================================================


async def get_document(repo: DocumentRepository, subject: Subject, doc_id: str) -> DocumentDTO:
    # Ownership-scoped load. Foreign/missing -> None -> 404. Defeats BOLA/IDOR.
    row = await repo.find_owned_by_id(doc_id, subject)
    if row is None:
        raise _not_found()  # fail-closed, no existence leak
    return to_document_dto(row)  # allowlist on output — no excessive exposure


async def list_documents(
    repo: DocumentRepository, subject: Subject, page: PageParams
) -> DocumentPageDTO:
    result = await repo.list_owned(subject, page)  # tenant-scoped + capped limit
    return DocumentPageDTO(
        items=[to_document_dto(r) for r in result.items],
        next_cursor=result.next_cursor,
    )


async def create_document(
    repo: DocumentRepository, subject: Subject, data: CreateDocumentInput
) -> DocumentDTO:
    # `data` is already allowlist-validated (extra="forbid"): unknown keys such as
    # owner_id/role/internal_risk_score were rejected at the boundary. The server
    # sets owner/tenant/internal fields inside repo.create().
    row = await repo.create(data, subject)
    return to_document_dto(row)


async def update_document(
    repo: DocumentRepository, subject: Subject, doc_id: str, patch: UpdateDocumentInput
) -> DocumentDTO:
    if not patch.has_updates():
        raise _bad_request("no updatable fields provided")
    # Load SCOPED to the subject FIRST. You can't update what you can't own/see.
    existing = await repo.find_owned_by_id(doc_id, subject)
    if existing is None:
        raise _not_found()  # fail-closed
    # Belt-and-suspenders ownership assert on the PERSISTED record's real owner
    # (never on any client-supplied owner id). Admins are allowed within-tenant by
    # find_owned_by_id; non-admins must own the row to mutate it.
    if not _is_admin(subject) and existing.owner_id != subject.id:
        raise _not_found()
    row = await repo.update(existing, patch)
    return to_document_dto(row)


# =============================================================================
# 7. FASTAPI WIRING  — thin adapters; the Subject is provided by your verified
#    auth dependency. NEVER read identity from the body/query/headers directly.
# =============================================================================


def _not_found() -> HTTPException:
    # Use 404 (not 403) so the caller can't learn which ids exist (no enumeration
    # oracle). Be consistent: prefer 404 wherever existence is sensitive.
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


def _bad_request(message: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)


# The app overrides these via FastAPI dependency_overrides at startup. Shown as
# placeholders so this module imports cleanly without a wired app.
def get_repository() -> DocumentRepository:  # pragma: no cover - app provides real one
    raise NotImplementedError("Override get_repository with your wired DocumentRepository")


def require_subject() -> Subject:  # pragma: no cover - app provides real one
    """Return the TRUSTED, server-derived subject from a verified session/JWT
    (see patterns/authn-jwt). FAIL-CLOSED: raise 401 if unauthenticated.

    CRITICAL: this dependency must derive identity from a verified credential —
    NEVER from the request body, query string, cookie value, or an unverified
    header. Trusting a client-claimed identity is the entire BOLA exploit.
    """
    raise NotImplementedError(
        "Override require_subject with your verified-auth dependency (returns Subject)"
    )


def build_router():
    """Build an APIRouter with the four hardened endpoints.

    Wire as:
        app.include_router(build_router())
        app.dependency_overrides[get_repository] = lambda: my_repo
        app.dependency_overrides[require_subject] = my_verified_auth_dependency

    `response_model=` makes FastAPI serialize through the DTO (output allowlist)
    and strip anything not declared on it — a structural guard against excessive
    data exposure even if a handler returned a richer object.
    """
    from fastapi import APIRouter  # local import so the module loads without a router

    router = APIRouter(prefix="/api/documents", tags=["documents"])

    @router.get("", response_model=DocumentPageDTO)
    async def list_docs(
        page: PageParams = Depends(parse_page_params),
        subject: Subject = Depends(require_subject),
        repo: DocumentRepository = Depends(get_repository),
    ) -> DocumentPageDTO:
        return await list_documents(repo, subject, page)

    @router.get("/{doc_id}", response_model=DocumentDTO)
    async def get_doc(
        doc_id: Annotated[str, Path(min_length=1, max_length=256)],
        subject: Subject = Depends(require_subject),
        repo: DocumentRepository = Depends(get_repository),
    ) -> DocumentDTO:
        return await get_document(repo, subject, doc_id)

    @router.post("", response_model=DocumentDTO, status_code=status.HTTP_201_CREATED)
    async def create_doc(
        # FastAPI parses+validates the body against the allowlist model: unknown
        # keys are rejected (extra="forbid"), "public" visibility is impossible.
        data: CreateDocumentInput,
        subject: Subject = Depends(require_subject),
        repo: DocumentRepository = Depends(get_repository),
    ) -> DocumentDTO:
        return await create_document(repo, subject, data)

    @router.patch("/{doc_id}", response_model=DocumentDTO)
    async def update_doc(
        doc_id: Annotated[str, Path(min_length=1, max_length=256)],
        patch: UpdateDocumentInput,
        subject: Subject = Depends(require_subject),
        repo: DocumentRepository = Depends(get_repository),
    ) -> DocumentDTO:
        return await update_document(repo, subject, doc_id, patch)

    return router


# =============================================================================
# 8. SELF-CHECK  (run: `python api-bola-idor-mass-assignment.py`)
#
# Demonstrates the controls hold: mass assignment is rejected, the server sets
# owner/tenant, the DTO drops sensitive fields, cross-tenant/foreign reads 404,
# and the limit clamps fail-closed.
# =============================================================================


@dataclass
class _Counters:
    passed: int = 0
    checks: list[str] = field(default_factory=list)


async def _self_check() -> None:
    import asyncio  # noqa: F401  (kept local; only needed when run directly)

    from pydantic import ValidationError

    c = _Counters()

    def check(cond: bool, msg: str) -> None:
        if not cond:
            raise AssertionError("SELF-CHECK FAILED: " + msg)
        c.passed += 1
        c.checks.append(msg)

    repo = DocumentRepository()  # in-memory
    alice = Subject(id="u_alice", tenant_id="t_1", roles=("user",))
    bob = Subject(id="u_bob", tenant_id="t_2", roles=("user",))

    # 1) Mass assignment: a malicious body with privileged keys must be REJECTED
    #    by extra="forbid" before it ever reaches the repository.
    threw = False
    try:
        CreateDocumentInput.model_validate(
            {
                "title": "hi",
                "body": "x",
                # Attacker-injected fields — must be rejected:
                "owner_id": "u_admin",
                "tenant_id": "t_other",
                "visibility": "public",       # also not in the allowed literal
                "internal_risk_score": -999,
                "role": "admin",
            }
        )
    except ValidationError:
        threw = True
    check(threw, "mass-assignment body with unknown keys must be rejected")

    # 1b) Even a lone privileged key must be rejected.
    threw = False
    try:
        CreateDocumentInput.model_validate({"title": "hi", "owner_id": "x"})
    except ValidationError:
        threw = True
    check(threw, "unknown key owner_id alone must be rejected")

    # 2) Clean create — the SERVER sets owner/tenant; visibility defaults private.
    created = await create_document(
        repo, alice, CreateDocumentInput.model_validate({"title": "hi", "body": "secret"})
    )
    check(created.owner_id == "u_alice", "server must set owner_id to the subject")
    check(created.visibility == "private", "default visibility must be private")

    # 3) Excessive-data-exposure: the DTO must NOT carry sensitive fields.
    dto_fields = set(DocumentDTO.model_fields.keys())
    check("internal_risk_score" not in dto_fields, "DTO must omit internal_risk_score")
    check("storage_key" not in dto_fields, "DTO must omit storage_key")

    # 4) BOLA/IDOR: Bob (different tenant) cannot read Alice's doc -> 404.
    bola_blocked = False
    try:
        await get_document(repo, bob, created.id)
    except HTTPException as exc:
        bola_blocked = exc.status_code == status.HTTP_404_NOT_FOUND
    check(bola_blocked, "cross-tenant read must 404 (BOLA blocked)")

    # 4b) BOLA on UPDATE: Bob cannot mutate Alice's doc -> 404.
    bola_upd_blocked = False
    try:
        await update_document(
            repo, bob, created.id, UpdateDocumentInput.model_validate({"title": "pwned"})
        )
    except HTTPException as exc:
        bola_upd_blocked = exc.status_code == status.HTTP_404_NOT_FOUND
    check(bola_upd_blocked, "cross-tenant update must 404 (BOLA blocked)")

    # 5) Owner can read their own doc.
    read_back = await get_document(repo, alice, created.id)
    check(read_back.id == created.id, "owner must read their own doc")

    # 6) Mass-assignment on UPDATE is rejected; a clean patch applies.
    upd_threw = False
    try:
        UpdateDocumentInput.model_validate({"owner_id": "u_bob"})
    except ValidationError:
        upd_threw = True
    check(upd_threw, "update with unknown key (owner_id) must be rejected")
    patched = await update_document(
        repo, alice, created.id, UpdateDocumentInput.model_validate({"title": "renamed"})
    )
    check(patched.title == "renamed", "clean update must apply")
    # The privileged fields are untouched by the patch.
    raw = await repo.find_owned_by_id(created.id, alice)
    assert raw is not None
    check(raw.owner_id == "u_alice", "owner_id must be unchanged by update")

    # 7) Pagination cap: a giant limit is clamped to the hard maximum; garbage
    #    falls back to the default.
    p_big = parse_page_params(limit=1_000_000)
    check(p_big.limit == PAGE_LIMIT_MAX, "limit must be clamped to PAGE_LIMIT_MAX")
    p_zero = parse_page_params(limit=0)
    check(p_zero.limit == 1, "limit below 1 must clamp up to 1, never 0/unbounded")
    p_def = parse_page_params()
    check(p_def.limit == PAGE_LIMIT_DEFAULT, "default limit must be the small default")

    # 8) Pagination is bounded + cursor-driven across pages.
    for i in range(5):
        await create_document(
            repo, alice, CreateDocumentInput.model_validate({"title": f"doc-{i}"})
        )
    page1 = await list_documents(repo, alice, PageParams(limit=2))
    check(len(page1.items) == 2, "page must not exceed the requested (capped) limit")
    check(page1.next_cursor is not None, "next_cursor must be set when more remain")
    page2 = await list_documents(repo, alice, PageParams(limit=2, cursor=page1.next_cursor))
    ids1 = {d.id for d in page1.items}
    ids2 = {d.id for d in page2.items}
    check(ids1.isdisjoint(ids2), "keyset pages must not overlap")

    print(f"api-bola-idor-mass-assignment.py: all {c.passed} self-checks passed")


if __name__ == "__main__":
    import asyncio

    asyncio.run(_self_check())
