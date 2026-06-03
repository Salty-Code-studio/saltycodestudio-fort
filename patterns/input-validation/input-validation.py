"""
Pattern: Allow-list input validation at trust boundaries (python / FastAPI)
Toolkit: saltycodestudio-fort  ·  Slug: input-validation

Doctrine: defense-in-depth, secure-by-default, least privilege, fail-closed,
validate at trust boundaries, never trust client input, deny by default.

What this file is: a runnable-in-context reference for validating untrusted input
with pydantic v2 at the HTTP boundary in FastAPI. It is illustrative — read,
understand, adapt. It is NOT "unhackable"; it raises the bar. Pair it with
parameterized data access and output encoding (see the README's related
patterns). Maps to OWASP A03/A04, ASVS V5.

Dependencies:
    pip install "fastapi>=0.110" "pydantic>=2.6" "uvicorn[standard]"

Why pydantic (not hand-rolled checks or type hints):
    - Python type hints are NOT enforced at runtime. Only a real parse constrains
      hostile input. pydantic v2 parses input and RETURNS a typed model — "parse,
      don't validate", so the validated object is the only thing you pass on.
    - FastAPI uses pydantic for request validation natively, so the secure path
      is also the path of least resistance (secure-by-default).
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,  # requires `email-validator` (pulled in by pydantic[email])
    Field,
    StringConstraints,
    field_validator,
)

# ─────────────────────────────────────────────────────────────────────────
# 1) Hard limits (allow-list of acceptable sizes/ranges)
#
# Every bound is explicit. Unbounded strings/lists/ints are a DoS vector
# (OWASP A04 Insecure Design). Bounds are a security control, not a nicety.
# ─────────────────────────────────────────────────────────────────────────

SHORT_STR = 200          # names, titles, single-line fields
TEXT = 5_000             # free-text fields (comments, descriptions)
ARRAY_MAX = 100          # max elements in any client-supplied list
PAGE_SIZE_MAX = 100      # max rows a client may request per page
MAX_BODY_BYTES = 100 * 1024  # 100 KB hard cap on request bodies (anti-DoS)


# ─────────────────────────────────────────────────────────────────────────
# 2) Reusable, bounded, normalized primitives (allow-list building blocks)
#
# `StringConstraints(strip_whitespace=True, ...)` trims and bounds length as
# part of validation, so downstream code always sees canonical, bounded values.
# ─────────────────────────────────────────────────────────────────────────

# A bounded, trimmed short string. min_length=1 forbids empty strings.
ShortStr = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=SHORT_STR)
]

# A bounded, trimmed free-text string.
Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=TEXT)
]


class Locale(str, Enum):
    """Allow-list of permitted locales. Anything else is rejected, not coerced."""

    en = "en"
    nl = "nl"
    pap = "pap"


class Sort(str, Enum):
    """Allow-list of permitted sort keys (prevents injection via sort params)."""

    created_desc = "-createdAt"
    created_asc = "createdAt"
    name_asc = "name"
    name_desc = "-name"


# ─────────────────────────────────────────────────────────────────────────
# 3) A strict base model: forbid unknown fields + disable lax coercion
#
# model_config:
#   - extra="forbid"          -> REJECT unknown fields. Kills mass assignment /
#                                over-posting at the boundary (an injected
#                                "role":"admin" / "is_admin":true is rejected,
#                                never silently accepted). (OWASP Mass Assignment)
#   - strict=True             -> NO lax coercion. "1" is NOT silently accepted as
#                                int 1, "true" is NOT accepted as bool True in
#                                request BODIES. This prevents type-confusion
#                                where hostile input masquerades as a valid type.
#                                (Query/path params are strings by transport, so
#                                we coerce those DELIBERATELY and with bounds — see
#                                ListParams below.)
#   - str_strip_whitespace    -> defense-in-depth normalization.
# ─────────────────────────────────────────────────────────────────────────


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_strip_whitespace=True,
        str_max_length=TEXT,  # global ceiling so no str field is ever unbounded
    )


# ─────────────────────────────────────────────────────────────────────────
# 4) Example request body schemas (allow-list, strict, size-limited)
#
# Note what is ABSENT from CreateUser: no `role`, no `is_verified`. The client
# cannot set them because they are not in the allow-list and extra is forbidden.
# ─────────────────────────────────────────────────────────────────────────


class CreateUser(StrictModel):
    email: EmailStr  # format-validated email
    display_name: ShortStr
    locale: Locale = Locale.en

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        # Normalize before trust: lowercase + strip so uniqueness/comparison are
        # consistent downstream. (EmailStr already validated the format.)
        return v.strip().lower()


class CreateOrder(StrictModel):
    product_id: UUID  # typed ID — attacker cannot smuggle operators/paths
    # Bounded positive integer: rejects "-1", 0, 1e9, "abc", [] (strict=True).
    quantity: int = Field(ge=1, le=1_000)
    note: Text | None = None
    # Bounded list of bounded strings (anti-DoS: caps element count AND each item).
    tags: list[Annotated[str, StringConstraints(strip_whitespace=True, max_length=40)]] = (
        Field(default_factory=list, max_length=ARRAY_MAX)
    )


# ─────────────────────────────────────────────────────────────────────────
# 5) Query/param schema: deliberate, BOUNDED coercion from strings
#
# Query strings arrive as strings. We coerce intentionally via FastAPI's Query
# with explicit ge/le bounds. Unbounded coercion would accept page_size=10**9.
# ─────────────────────────────────────────────────────────────────────────


class ListParams:
    """Dependency that validates & bounds pagination/sort query params.

    Using a dependency centralizes the rules so every list endpoint reuses the
    same bounded, fail-closed parsing instead of re-implementing it ad hoc.
    """

    def __init__(
        self,
        page: Annotated[int, Query(ge=1, le=10_000)] = 1,
        page_size: Annotated[int, Query(ge=1, le=PAGE_SIZE_MAX)] = 20,
        sort: Sort = Sort.created_desc,
    ) -> None:
        self.page = page
        self.page_size = page_size
        self.sort = sort


# ─────────────────────────────────────────────────────────────────────────
# 6) App wiring: body-size limit middleware + fail-closed error shaping
# ─────────────────────────────────────────────────────────────────────────

app = FastAPI()


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    """Reject oversized request bodies BEFORE they are parsed (anti-DoS).

    Defense-in-depth: also enforce a body limit at the reverse proxy / ASGI
    server (e.g. nginx `client_max_body_size`, uvicorn `--limit-max-requests`).
    Do not trust Content-Length alone (it is spoofable) — but using it to reject
    early is a cheap first gate, and the body stream itself is bounded by the
    proxy layer. Fail closed on any ambiguity.
    """
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            return JSONResponse(status_code=400, content={"error": "invalid_content_length"})
        if declared > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"error": "payload_too_large", "max_bytes": MAX_BODY_BYTES},
            )
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def on_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Fail closed with a SAFE error body.

    We surface field location + error type + the constraint message, but NEVER
    echo the raw rejected input back (`exc.errors()` can include the offending
    value under "input"; we strip it) and never a stack trace.
    """
    issues = [
        {
            "path": ".".join(str(p) for p in err.get("loc", ())),
            "code": err.get("type", "value_error"),
            "message": err.get("msg", "Invalid value"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"error": "validation_failed", "issues": issues})


# ─────────────────────────────────────────────────────────────────────────
# 7) Endpoints — FastAPI parses the request through the model automatically.
#
# The handler receives a TYPED, validated model. There is no raw dict to misuse:
# the validated object is the only thing in scope. DB writes must be
# parameterized; authorization (ownership/tenant checks) is a SEPARATE control.
# ─────────────────────────────────────────────────────────────────────────


@app.post("/users", status_code=201)
async def create_user(payload: CreateUser) -> dict:
    # `payload` is validated, normalized, and bounded. Unknown fields were
    # rejected. Pass `payload` to your service; never re-introduce raw input.
    _ = payload  # ... service.create_user(payload) with parameterized DB access
    return {"ok": True}


@app.post("/orders", status_code=201)
async def create_order(payload: CreateOrder) -> dict:
    _ = payload
    return {"ok": True}


@app.get("/items")
async def list_items(params: Annotated[ListParams, Depends()]) -> dict:
    # params.page / params.page_size are bounded ints; params.sort is an enum.
    return {"page": params.page, "page_size": params.page_size, "sort": params.sort.value}


# ─────────────────────────────────────────────────────────────────────────
# 8) Standalone parse helper (for non-FastAPI boundaries: queue/worker, webhooks)
#
# At every trust boundary — not just HTTP — parse untrusted input through a model
# and fail closed. Returns the typed model or raises ValueError with safe detail.
# ─────────────────────────────────────────────────────────────────────────


def parse_or_raise(model: type[BaseModel], data: object) -> BaseModel:
    """Validate arbitrary untrusted `data` against `model`, failing closed.

    Raises ValueError with a sanitized message (no raw input) on failure.
    Use the RETURNED model downstream — never the raw `data`.
    """
    try:
        return model.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError (and anything else)
        # Do not leak the raw payload; surface only that validation failed.
        raise ValueError("invalid input: failed schema validation") from exc


# ─────────────────────────────────────────────────────────────────────────
# Note on type-confusion / NoSQL operator injection:
#   With strict=True + extra="forbid", a body like {"password": {"$ne": null}}
#   is rejected (a dict is not a valid str/typed field, and there is no such
#   field), denying the classic operator-injection path at the boundary. Still
#   use parameterized / safe query APIs at the data layer — defense-in-depth.
# ─────────────────────────────────────────────────────────────────────────


if __name__ == "__main__":
    # Local demo only. In production run behind a hardened ASGI server + proxy
    # with their own body/connection limits and TLS termination.
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
