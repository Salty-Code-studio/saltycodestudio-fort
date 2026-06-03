"""
idempotency-concurrency.py — saltycodestudio-fort
---------------------------------------------------------------------------
Hardened IDEMPOTENCY KEYS + OPTIMISTIC CONCURRENCY CONTROL for FastAPI / async
Python (asyncpg-flavoured Postgres).

Solves two related production hazards:

  1. DOUBLE EXECUTION on retry. A client (double-click, flaky mobile network,
     load-balancer retry, queue redelivery) sends the SAME mutating request
     twice. Without protection you charge a card twice, ship twice, credit a
     wallet twice. The fix: an `Idempotency-Key` the SERVER records and replays
     — at-most-once side effects, the same response on every retry.

  2. LOST UPDATES / DOUBLE-SPEND under concurrency. Two requests read a row,
     both decide "balance is enough", both write — account goes negative. The
     fix: OPTIMISTIC LOCKING via a monotonic `version` column (compare-and-swap),
     or an atomic guarded DB update for the simple counter case.

Security posture (see ./README.md and ../../PRINCIPLES.md):
  - Atomic            : the idempotency record is INSERTed with a UNIQUE
                        constraint so the FIRST request wins the race in the
                        database, not in racy application code (no TOCTOU).
  - Fail closed       : on an in-flight duplicate we return 409, never silently
                        run the side effect twice; ambiguous state -> refuse.
  - Never trust input : the key is scoped to the authenticated principal and to
                        a fingerprint of the request; a replayed key with a
                        DIFFERENT body is rejected (422).
  - Least privilege   : only the recorded HTTP result is replayed — no internal
                        state leaks back to the client.
  - Deny by default   : every mutating / money-moving route REQUIRES a key;
                        missing/oversized/malformed keys are rejected at the edge.
  - Defense-in-depth  : idempotency stops duplicate REQUESTS; optimistic locking
                        stops concurrent WRITES; a DB CHECK / atomic guarded
                        update is the final backstop against negative balances.

Mitigates (OWASP):
  - A04:2021 Insecure Design (race conditions / TOCTOU are a named design flaw)
  - A01:2021 Broken Access Control (key scoped to principal -> no cross-tenant replay)
  - API6:2023 Unrestricted Access to Sensitive Business Flows (retry/replay abuse)
  - WSTG-BUSL-09 Test Defenses Against Race Conditions; CWE-362 (Race Condition),
    CWE-367 (TOCTOU), CWE-837 (Multiple uses of same one-time resource).

Dependencies (peer): `fastapi`, `asyncpg`.
    pip install fastapi asyncpg

Config comes from the environment — NO secrets in source:
    DATABASE_URL=postgres://user:pass@host:5432/db   (require TLS in prod)

One-time schema (run as a migration):

    CREATE TABLE idempotency_keys (
      id             BIGSERIAL PRIMARY KEY,
      principal_id   TEXT        NOT NULL,           -- scope: no cross-tenant replay
      idem_key       TEXT        NOT NULL,
      request_hash   TEXT        NOT NULL,           -- hash(method+path+canonical body)
      status         TEXT        NOT NULL DEFAULT 'in_flight'
                       CHECK (status IN ('in_flight','completed')),
      response_code  INT,
      response_body  JSONB,
      created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
      locked_until   TIMESTAMPTZ NOT NULL,           -- in-flight lease; stale leases recover
      UNIQUE (principal_id, idem_key)                -- THE atomic gate: first INSERT wins
    );
    CREATE INDEX ON idempotency_keys (created_at);

    CREATE TABLE accounts (
      id       TEXT PRIMARY KEY,
      balance  BIGINT NOT NULL CHECK (balance >= 0),  -- money in minor units (cents)
      version  BIGINT NOT NULL DEFAULT 0              -- bumped on every write
    );

NOTE: This raises the bar. It is not "unhackable." Pair with authentication,
authorization checks on every mutation, server-side amount validation, ledger /
double-entry accounting for money, and monitoring on 409/422 spikes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional, Protocol

# ---------------------------------------------------------------------------
# Structural DB protocols. We depend on a SHAPE, not a concrete driver, so this
# core works with asyncpg connections/pools or a thin wrapper. Every query MUST
# use parameterized SQL ($1, $2, ...) — string-built SQL is forbidden.
# ---------------------------------------------------------------------------


class SqlConn(Protocol):
    async def fetchrow(self, query: str, *args: Any) -> Optional[dict]: ...
    async def execute(self, query: str, *args: Any) -> str: ...


class SqlPool(Protocol):
    def transaction(self) -> "TxCtx": ...


class TxCtx(Protocol):
    async def __aenter__(self) -> SqlConn: ...
    async def __aexit__(self, *exc: Any) -> None: ...


# ===========================================================================
# Idempotency-key validation (validate at the trust boundary).
# ===========================================================================

# Opaque, client-supplied token. UUID/ULID/random 128-bit hex recommended.
# URL-safe chars only; length bounded to stop abuse / storage exhaustion.
_KEY_RE = re.compile(r"^[A-Za-z0-9._~-]{16,200}$")


def is_valid_idempotency_key(key: Optional[str]) -> bool:
    return isinstance(key, str) and bool(_KEY_RE.match(key))


def fingerprint_request(method: str, path: str, body: Any) -> str:
    """Canonicalize + hash the request so a replayed key with a DIFFERENT payload
    is detectable. Hash method + path + a stable JSON serialization of the body."""
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    blob = f"{method.upper()}\n{path}\n{canonical}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _constant_time_equal(a: str, b: str) -> bool:
    """Constant-time compare of fingerprints so timing cannot leak partial matches."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ===========================================================================
# Core: with_idempotency
#
# Canonical "at-most-once side effect, same response on retry" flow:
#   1. Atomically CLAIM the key with INSERT ... ON CONFLICT DO NOTHING. The DB
#      UNIQUE(principal_id, idem_key) makes exactly ONE concurrent request win —
#      the race-free gate (no application-level check-then-act).
#   2a. We won  -> run the side effect in the SAME transaction, persist response.
#   2b. We lost -> lock the row FOR UPDATE and branch:
#        completed + same hash      -> REPLAY stored response
#        completed + different hash -> 422 (key reuse abuse)
#        in_flight + valid lease    -> 409 (retry later)
#        in_flight + expired lease  -> reclaim and re-run (original worker died)
# ===========================================================================


@dataclass
class IdemResult:
    """Outcome of an idempotent operation. `kind` drives the HTTP response."""

    kind: str  # 'executed' | 'replayed' | 'conflict' | 'mismatch'
    status_code: int = 0
    body: Any = None


# The operation gets the SAME connection that owns the idempotency row, so its
# DB writes commit (or roll back) atomically with the 'completed' marker.
Operation = Callable[[SqlConn], Awaitable[tuple[int, Any]]]


async def with_idempotency(
    *,
    pool: SqlPool,
    principal_id: str,  # authenticated user/tenant — NEVER from the request body
    idem_key: str,  # already validated via is_valid_idempotency_key
    request_hash: str,  # from fingerprint_request(...)
    operation: Operation,
    lease_ms: int = 30_000,  # how long an in-flight claim is leased before reclaim
) -> IdemResult:
    async with pool.transaction() as tx:
        # Step 1 — atomically CLAIM the key. ON CONFLICT DO NOTHING => a concurrent
        # duplicate inserts nothing and `claimed` is None. Parameterized values.
        claimed = await tx.fetchrow(
            """
            INSERT INTO idempotency_keys
                (principal_id, idem_key, request_hash, status, locked_until)
            VALUES ($1, $2, $3, 'in_flight', now() + ($4::int * interval '1 millisecond'))
            ON CONFLICT (principal_id, idem_key) DO NOTHING
            RETURNING id
            """,
            principal_id,
            idem_key,
            request_hash,
            lease_ms,
        )

        if claimed is not None:
            # We won -> run the side effect inside THIS transaction.
            status_code, body = await operation(tx)
            await tx.execute(
                """
                UPDATE idempotency_keys
                   SET status = 'completed', response_code = $3, response_body = $4
                 WHERE principal_id = $1 AND idem_key = $2
                """,
                principal_id,
                idem_key,
                status_code,
                json.dumps(body),
            )
            return IdemResult("executed", status_code, body)

        # Step 2 — we lost the claim. Lock the existing row FOR UPDATE for a
        # consistent read and safe reclaim of a stale (crashed) in-flight lease.
        row = await tx.fetchrow(
            """
            SELECT request_hash, status, response_code, response_body,
                   (locked_until < now()) AS lease_expired
              FROM idempotency_keys
             WHERE principal_id = $1 AND idem_key = $2
             FOR UPDATE
            """,
            principal_id,
            idem_key,
        )

        # Rare: row vanished between conflict and SELECT (e.g. a cleanup job).
        # Fail closed — ask the client to retry rather than re-run.
        if row is None:
            return IdemResult("conflict")

        # Never trust the client: a reused key MUST carry the identical request.
        if not _constant_time_equal(row["request_hash"], request_hash):
            return IdemResult("mismatch")

        if row["status"] == "completed":
            # Idempotent replay: return the exact recorded response.
            body = row["response_body"]
            if isinstance(body, (str, bytes, bytearray)):
                body = json.loads(body)  # asyncpg may hand back raw JSONB text
            return IdemResult("replayed", row["response_code"] or 200, body)

        # status == 'in_flight'
        if not row["lease_expired"]:
            # A sibling request is genuinely still processing. Fail closed: 409.
            return IdemResult("conflict")

        # Lease expired -> original worker died. Reclaim (row is locked FOR UPDATE,
        # so only one reclaimer proceeds) and re-run safely.
        await tx.execute(
            """
            UPDATE idempotency_keys
               SET status = 'in_flight',
                   locked_until = now() + ($3::int * interval '1 millisecond')
             WHERE principal_id = $1 AND idem_key = $2
            """,
            principal_id,
            idem_key,
            lease_ms,
        )
        status_code, body = await operation(tx)
        await tx.execute(
            """
            UPDATE idempotency_keys
               SET status = 'completed', response_code = $3, response_body = $4
             WHERE principal_id = $1 AND idem_key = $2
            """,
            principal_id,
            idem_key,
            status_code,
            json.dumps(body),
        )
        return IdemResult("executed", status_code, body)


# ===========================================================================
# Optimistic concurrency control (row versioning / compare-and-swap).
#
# Use when two requests may legitimately update the SAME row. Read (version = V),
# compute new state, then write WHERE version = V AND id = ?. If another writer
# committed first, version moved, our UPDATE matches 0 rows, and we retry on
# FRESH state. Prevents LOST UPDATES without holding a long lock.
# ===========================================================================


class OptimisticLockError(Exception):
    """Raised when the row version changed under us past the retry budget."""


# Table identifiers cannot be parameterized, so they MUST match a strict
# allow-list pattern to prevent SQL injection via identifier. Never user input.
_SAFE_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


async def optimistic_update(
    *,
    conn: SqlConn,
    table: str,  # TRUSTED, allow-listed identifier — never request input
    row_id: str,
    read: Callable[[SqlConn, str], Awaitable[Optional[dict]]],  # returns row incl. 'version'
    compute_update: Callable[[dict], Optional[dict]],  # row -> column updates (or None)
    max_retries: int = 5,
) -> dict:
    # Deny by default: refuse a table name that is not a plain safe identifier.
    if not _SAFE_IDENT.match(table):
        raise ValueError(f"unsafe table identifier: {table!r}")

    for _ in range(max_retries):
        current = await read(conn, row_id)
        if current is None:
            raise LookupError(f"row not found: {table}#{row_id}")

        updates = compute_update(current)
        if updates is None:
            return current  # caller decided nothing to change

        # Parameterized SET clause. Column names come from caller code (not request
        # input); values are bound. The CAS predicate `version = $N` is the guard.
        cols = list(updates.keys())
        set_clause = ", ".join(f"{c} = ${i + 1}" for i, c in enumerate(cols))
        params = [updates[c] for c in cols]
        id_param = f"${len(params) + 1}"
        ver_param = f"${len(params) + 2}"
        params.extend([row_id, current["version"]])

        updated = await conn.fetchrow(
            f"""
            UPDATE {table}
               SET {set_clause}, version = version + 1
             WHERE id = {id_param} AND version = {ver_param}
            RETURNING *
            """,
            *params,
        )
        if updated is not None:
            return dict(updated)  # compare-and-swap succeeded
        # Lost the race: a newer version exists. Loop and re-read fresh state.

    raise OptimisticLockError()  # fail closed; caller maps to 409


# ===========================================================================
# Atomic guarded update — simplest, strongest backstop for "debit a balance".
# Do the check AND the write in ONE statement so the database enforces "never
# negative" with no read-then-write window. Returns the new balance, or None if
# insufficient funds (the row was NOT updated). The `balance >= 0` CHECK is the
# final guard even if application logic is wrong.
# ===========================================================================


async def debit_account_atomic(
    conn: SqlConn, account_id: str, amount_minor_units: int
) -> Optional[int]:
    if not isinstance(amount_minor_units, int) or amount_minor_units <= 0:
        # Never trust client input: amounts must be positive integers (cents).
        raise ValueError("amount must be a positive integer in minor units")

    # WHERE balance >= amount makes the decrement atomic and conditional:
    # concurrent debits cannot both succeed past zero. Parameterized values only.
    row = await conn.fetchrow(
        """
        UPDATE accounts
           SET balance = balance - $2, version = version + 1
         WHERE id = $1 AND balance >= $2
        RETURNING balance
        """,
        account_id,
        amount_minor_units,
    )
    return None if row is None else int(row["balance"])  # None => insufficient funds


# ===========================================================================
# FastAPI integration.
#
# A dependency that REQUIRES + validates the Idempotency-Key header (deny by
# default), and a helper that runs a handler idempotently and maps the outcome
# to the right HTTP status. Mount AFTER your auth dependency.
# ===========================================================================

try:
    # `Depends` is used only by callers in the example wiring below, so it is not
    # imported here (avoids an unused-import warning); import it in your routes.
    from fastapi import Header, HTTPException, Request
    from fastapi.responses import JSONResponse

    def require_idempotency_key(
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    ) -> str:
        """FastAPI dependency: enforce a valid Idempotency-Key on mutating routes.
        Deny by default — missing/malformed keys are rejected at the boundary."""
        if not is_valid_idempotency_key(idempotency_key):
            raise HTTPException(
                status_code=400,
                detail="Send a unique, URL-safe Idempotency-Key header (16-200 chars).",
            )
        return idempotency_key  # type: ignore[return-value]

    async def run_idempotent(
        *,
        request: Request,
        pool: SqlPool,
        principal_id: str,  # from your AUTH dependency, NEVER the request body
        idem_key: str,  # from require_idempotency_key
        body: Any,  # the parsed/validated request model (e.g. Pydantic .model_dump())
        operation: Operation,
    ) -> JSONResponse:
        """Execute `operation` at-most-once for (principal_id, idem_key) and return
        the correct JSONResponse (replaying the stored result on a duplicate)."""
        request_hash = fingerprint_request(request.method, request.url.path, body)
        result = await with_idempotency(
            pool=pool,
            principal_id=principal_id,
            idem_key=idem_key,
            request_hash=request_hash,
            operation=operation,
        )

        if result.kind == "executed":
            return JSONResponse(
                result.body, status_code=result.status_code,
                headers={"Idempotency-Replayed": "false"},
            )
        if result.kind == "replayed":
            # Same response the original request received — safe to return again.
            return JSONResponse(
                result.body, status_code=result.status_code,
                headers={"Idempotency-Replayed": "true"},
            )
        if result.kind == "conflict":
            # A request with this key is still in flight. Tell the client to retry.
            return JSONResponse(
                {"error": "request_in_progress"}, status_code=409,
                headers={"Retry-After": "2"},
            )
        # mismatch: key reused with a different body — reject; don't leak old result.
        return JSONResponse(
            {
                "error": "idempotency_key_reuse",
                "detail": "This Idempotency-Key was already used with a different request.",
            },
            status_code=422,
        )

except ImportError:  # pragma: no cover - FastAPI optional at import time
    # FastAPI not installed: the core (with_idempotency / optimistic_update /
    # debit_account_atomic) still works; only the FastAPI glue is unavailable.
    Header = HTTPException = Request = None  # type: ignore
    JSONResponse = None  # type: ignore


# ===========================================================================
# Example wiring (reference only — adapt to your app).
# ---------------------------------------------------------------------------
#
#   import asyncpg
#   from fastapi import Depends, FastAPI, Request
#   from pydantic import BaseModel, conint
#
#   app = FastAPI()
#   pool: asyncpg.Pool  # created on startup from os.environ["DATABASE_URL"]
#
#   class PaymentReq(BaseModel):
#       amount_cents: conint(gt=0)        # validate amount at the boundary
#
#   @app.post("/payments")
#   async def create_payment(
#       req: Request,
#       body: PaymentReq,
#       idem_key: str = Depends(require_idempotency_key),
#       principal_id: str = Depends(current_principal),   # your auth dependency
#   ):
#       async def op(tx):
#           new_balance = await debit_account_atomic(tx, principal_id, body.amount_cents)
#           if new_balance is None:
#               return 402, {"error": "insufficient_funds"}
#           # ... call PSP with the SAME idempotency key; write the ledger entry ...
#           return 201, {"status": "captured", "balance": new_balance}
#
#       return await run_idempotent(
#           request=req, pool=pool, principal_id=principal_id,
#           idem_key=idem_key, body=body.model_dump(), operation=op,
#       )
#
# Retention: periodically delete idempotency_keys older than your retry window
# (e.g. 24-72h). Keys are NOT secrets but they ARE attack surface — bound them.
# ===========================================================================
