"""
injection-prevention.py
saltycodestudio-fort -- pattern: injection-prevention

Hardened SQL / NoSQL access for Python + FastAPI.

Philosophy (see ../../PRINCIPLES.md):
  - Validate at trust boundaries; never trust client input.
  - Parameterized queries ONLY -- the query text is sent separately from the
    values, so input can never alter the parsed query structure.
  - Allow-list (deny by default) anything that cannot be a bound parameter
    (table/column names, sort direction).
  - Least privilege on the DB account; fail closed on bad input.
  - Defense-in-depth: input typing (Pydantic) + parameterization + a
    least-privilege DB role.

This raises the bar against OWASP A03:2021 (Injection). It does NOT make the
system "unhackable." Pair with code review, SAST/DAST, dependency scanning,
and pentesting.

Dependencies (install what you use):
    pip install fastapi "psycopg[binary]" sqlalchemy pydantic pymongo

Config comes from the environment -- never hardcode credentials. Use a
least-privilege role, e.g.
    DATABASE_URL=postgresql://app_ro:***@host/db
"""

from __future__ import annotations

import os
import re
from typing import Any, Literal, Optional

import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, EmailStr, Field, TypeAdapter, ValidationError

# Reusable validator for a bare email string at the trust boundary. Using a
# TypeAdapter (public Pydantic v2 API) keeps validation stable and explicit.
_EMAIL_ADAPTER = TypeAdapter(EmailStr)

# -----------------------------------------------------------------------------
# 0. Connection -- from env, never hardcoded. Use a LEAST-PRIVILEGE DB role:
#    the app account should not own the schema and should lack DDL / DELETE it
#    does not need. (PRINCIPLES section 5.)
# -----------------------------------------------------------------------------

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    # Fail closed: refuse to start without explicit configuration.
    raise RuntimeError("DATABASE_URL is not set")


def get_connection() -> psycopg.Connection:
    """Open a connection. In production use a pool (psycopg_pool) and a
    statement timeout so an expensive (possibly injected) query is bounded."""
    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        # Server-side cap: no single statement runs longer than 5s.
        options="-c statement_timeout=5000",
    )


# =============================================================================
# 1. INPUT TYPING AT THE TRUST BOUNDARY -- Pydantic
#    Typing is a defense in its own right: a field typed as an int/UUID/EmailStr
#    can never carry a SQL payload, and rejecting objects where a string is
#    expected shuts down NoSQL operator injection.
# =============================================================================


class CreateUserIn(BaseModel):
    model_config = {"extra": "forbid"}  # reject unexpected fields (deny by default)
    email: EmailStr = Field(max_length=320)
    display_name: str = Field(min_length=1, max_length=80)


class ListUsersQuery(BaseModel):
    model_config = {"extra": "forbid"}
    # Allow-list the sortable columns and direction via enums (deny by default).
    sort_by: Literal["created_at", "email", "display_name"] = "created_at"
    direction: Literal["ASC", "DESC"] = "DESC"
    # Clamp pagination so resource exhaustion / LIMIT abuse is bounded.
    limit: int = Field(default=20, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=100_000)


# =============================================================================
# 2. PARAMETERIZED SQL -- THE PRIMARY CONTROL (psycopg v3)
#    Placeholders are %s; values travel in a separate tuple. The driver never
#    parses the values as SQL, so   ' OR '1'='1' --   is treated as a literal
#    string, not as query structure.
# =============================================================================


def find_user_by_email(raw_email: str) -> Optional[dict[str, Any]]:
    """Look up a user by email -- safely.

    SAFE: the email is a bound parameter (%s). Input like
        anything' OR '1'='1
    is compared as a literal value and cannot change the query.
    """
    # Validate/coerce at the boundary BEFORE touching the DB (fail closed).
    # Raises pydantic.ValidationError on a malformed email.
    email = _EMAIL_ADAPTER.validate_python(raw_email)

    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name, created_at "
            "FROM users WHERE email = %s LIMIT 1",
            (email,),  # <-- parameter tuple, NOT string concatenation
        )
        return cur.fetchone()


# COUNTER-EXAMPLE -- DO NOT SHIP. Shown only so the unsafe shape is recognizable
# in review. This is exactly the bug this pattern prevents:
#
#   # NEVER: f-string / % / .format builds attacker input into the query text.
#   cur.execute(f"SELECT * FROM users WHERE email = '{raw_email}'")
#   cur.execute("SELECT * FROM users WHERE email = '%s'" % raw_email)
#   # Input  anything' OR '1'='1' --  bypasses the WHERE entirely.
#
# If you find an f-string, %, or .format building SQL, treat it as a defect.


def create_user(payload: CreateUserIn) -> dict[str, Any]:
    """Multi-value INSERT, fully parameterized."""
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO users (email, display_name)
            VALUES (%s, %s)
            RETURNING id, email, display_name, created_at
            """,
            (payload.email, payload.display_name),
        )
        row = cur.fetchone()
        conn.commit()
        return row  # type: ignore[return-value]


# =============================================================================
# 3. ALLOW-LIST IDENTIFIERS (deny by default)
#    Column names and sort direction CANNOT be bound parameters -- they are part
#    of the query structure. psycopg gives us sql.Identifier to compose them
#    SAFELY once we have validated against a fixed allow-list.
# =============================================================================

from psycopg import sql  # noqa: E402  (import here to keep section self-contained)

# The ONLY columns a client may sort by. Anything else is rejected upstream by
# the Pydantic Literal; this map ties the validated key to a real column name.
USER_SORT_COLUMNS: dict[str, str] = {
    "created_at": "created_at",
    "email": "email",
    "display_name": "display_name",
}


def list_users(query: ListUsersQuery) -> list[dict[str, Any]]:
    # query.sort_by is already constrained to the allow-list by the Literal.
    column_name = USER_SORT_COLUMNS[query.sort_by]
    direction = query.direction  # constrained to ASC|DESC by the Literal

    # sql.Identifier safely quotes the (already allow-listed) column name.
    # LIMIT/OFFSET remain bound parameters.
    statement = sql.SQL(
        "SELECT id, email, display_name, created_at "
        "FROM users ORDER BY {col} {dir} LIMIT %s OFFSET %s"
    ).format(
        col=sql.Identifier(column_name),
        dir=sql.SQL(direction),  # safe: value is the constant "ASC" or "DESC"
    )

    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(statement, (query.limit, query.offset))
        return cur.fetchall()


# =============================================================================
# 4. SAFE LIKE SEARCH
#    Parameterize the value (defeats injection) AND escape LIKE wildcards so
#    user-supplied % and _ do not change matching semantics.
# =============================================================================

_LIKE_METACHARS = re.compile(r"([\\%_])")


def _escape_like(value: str) -> str:
    return _LIKE_METACHARS.sub(r"\\\1", value)


def search_users_by_name(raw_term: str) -> list[dict[str, Any]]:
    term = raw_term.strip()
    if not (1 <= len(term) <= 80):
        # Fail closed on out-of-range input.
        raise ValueError("search term out of range")

    pattern = f"%{_escape_like(term)}%"
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name FROM users "
            "WHERE display_name ILIKE %s ESCAPE '\\' LIMIT 50",
            (pattern,),  # value bound; wildcards escaped
        )
        return cur.fetchall()


# =============================================================================
# 5. SAFE ORM / CORE USE -- SQLAlchemy
#    The ORM parameterizes the queries IT generates. Raw text() must STILL use
#    bind parameters (:name) -- never f-string the SQL.
# =============================================================================

# from sqlalchemy import create_engine, text
# engine = create_engine(DATABASE_URL)  # uses env, least-privilege role
#
# SAFE: text() with named bind parameters. :email is bound, not interpolated.
#
#   with engine.connect() as conn:
#       result = conn.execute(
#           text("SELECT id, email FROM users WHERE email = :email"),
#           {"email": email},
#       )
#
# SAFE (ORM): the query builder binds values for you.
#
#   session.query(User).filter(User.email == email).first()
#   select(User).where(User.email == email)
#
# UNSAFE -- DO NOT USE: f-string into text() concatenates attacker input.
#
#   conn.execute(text(f"SELECT * FROM users WHERE email = '{email}'"))  # NEVER


# =============================================================================
# 6. NoSQL -- MongoDB hardening (PyMongo)
#    NoSQL injection abuses the fact that a JSON body can substitute QUERY
#    OPERATORS ($gt, $ne, $where) where a scalar was expected. Defenses:
#      (a) Type the input -- reject objects where you expect a string/number.
#      (b) Never enable server-side JS ($where / $function / mapReduce) on
#          input -- that is code injection.
# =============================================================================


class MongoLoginIn(BaseModel):
    """Pydantic guarantees `email` is a primitive string. A body like
    {"email": {"$ne": null}} or {"email": {"$gt": ""}} fails validation, so an
    attacker cannot turn an equality check into an operator query that matches
    every document."""

    model_config = {"extra": "forbid"}
    email: EmailStr = Field(max_length=320)


def find_mongo_user_by_email(users_coll: Any, body: MongoLoginIn) -> Any:
    # `body.email` is a validated scalar string; operator injection is not
    # possible because the value is not a dict.
    return users_coll.find_one({"email": body.email})

    # NEVER: forwarding a raw request dict trusts client-controlled operators:
    #     users_coll.find_one(raw_request_json)
    # NEVER: $where / $function with input -- that evaluates attacker JS:
    #     users_coll.find({"$where": f"this.email == '{email}'"})


# =============================================================================
# 7. EXAMPLE WIRING -- FastAPI
#    Pydantic validates request bodies/params automatically and returns a 422
#    on bad input (fail closed). For hand-parsed input, map errors to a generic
#    message and NEVER leak DB error text to the client (information disclosure).
# =============================================================================

# from fastapi import Depends, FastAPI, HTTPException
#
# app = FastAPI()
#
# @app.post("/users", status_code=201)
# def create_user_endpoint(payload: CreateUserIn) -> dict[str, Any]:
#     # `payload` is already validated/typed at the boundary by FastAPI.
#     return create_user(payload)
#
# @app.get("/users")
# def list_users_endpoint(query: ListUsersQuery = Depends()) -> dict[str, Any]:
#     return {"users": list_users(query)}
#
# @app.exception_handler(ValidationError)
# def on_validation_error(_request, _exc):
#     # Generic, non-leaky 400. Details stay in server logs (no payload echo).
#     raise HTTPException(status_code=400, detail="Invalid request parameters")
