/**
 * idempotency-concurrency.ts — saltycodestudio-fort
 * ---------------------------------------------------------------------------
 * Hardened IDEMPOTENCY KEYS + OPTIMISTIC CONCURRENCY CONTROL for Node/TypeScript.
 *
 * Solves two related production hazards:
 *
 *   1. DOUBLE EXECUTION on retry. A client (browser double-click, mobile flaky
 *      network, load-balancer retry, queue redelivery) sends the SAME mutating
 *      request twice. Without protection you charge a card twice, ship twice,
 *      credit a wallet twice. The fix: an `Idempotency-Key` the SERVER records
 *      and replays — at-most-once side effects, the same response on retry.
 *
 *   2. LOST UPDATES / DOUBLE-SPEND under concurrency. Two requests read a row,
 *      both decide "balance is enough", both write — and the account goes
 *      negative. The fix: OPTIMISTIC LOCKING via a monotonic `version` column,
 *      so the second writer's compare-and-swap fails and must retry on fresh
 *      state. (Or an atomic guarded DB update for the simple counter case.)
 *
 * Works as:
 *   - a framework-agnostic core    -> `withIdempotency(...)`, `optimisticUpdate(...)`
 *   - Express/Connect middleware   -> `idempotencyMiddleware(...)`
 *   - usable inside Fastify hooks and Next.js route handlers via the core API.
 *
 * Security posture (see ./README.md and ../../PRINCIPLES.md):
 *   - Atomic            : the idempotency record is INSERTed with a UNIQUE
 *                         constraint so the FIRST request wins the race in the
 *                         database, not in racy application code (no TOCTOU).
 *   - Fail closed       : on an in-flight duplicate we return 409, never silently
 *                         run the side effect twice; if state is ambiguous we
 *                         refuse rather than guess.
 *   - Never trust input : the key is scoped to the authenticated principal and
 *                         to a fingerprint of the request; a stolen/replayed key
 *                         with a DIFFERENT body is rejected (422), so one user
 *                         cannot reuse another user's key or smuggle a new payload.
 *   - Least privilege   : the stored response is the recorded HTTP result only —
 *                         no internal state is leaked back to the client.
 *   - Deny by default   : every mutating, money-moving, or side-effecting route
 *                         REQUIRES a key; missing/oversized/malformed keys are
 *                         rejected at the trust boundary.
 *   - Defense-in-depth  : idempotency stops duplicate REQUESTS; optimistic
 *                         locking stops concurrent WRITES; a DB CHECK / atomic
 *                         guarded update is the final backstop against negative
 *                         balances. Use all three.
 *
 * Mitigates (OWASP):
 *   - A04:2021 Insecure Design (race conditions / TOCTOU are a named design flaw)
 *   - A01:2021 Broken Access Control (key scoped to principal -> no cross-tenant replay)
 *   - API6:2023 Unrestricted Access to Sensitive Business Flows (retry/replay abuse)
 *   - WSTG-BUSL-09 Test Defenses Against Race Conditions; CWE-362 (Race Condition),
 *     CWE-367 (TOCTOU), CWE-837 (Multiple uses of same one-time resource).
 *
 * Dependencies (peer): a Postgres pool, e.g. `pg`. The SQL here is Postgres-
 * flavoured; the pattern is portable to any RDBMS with UNIQUE constraints and
 * transactions. Express types are optional/structural.
 *   npm i pg
 *
 * Config comes from the environment — NO secrets in source:
 *   DATABASE_URL=postgres://user:pass@host:5432/db   (set sslmode/ssl in prod)
 *
 * One-time schema (run as a migration). Note the UNIQUE key and the CHECK that
 * is the last line of defense against double-spend:
 *
 *   CREATE TABLE idempotency_keys (
 *     id             BIGSERIAL PRIMARY KEY,
 *     -- key is scoped to the principal so one tenant cannot replay another's key
 *     principal_id   TEXT        NOT NULL,
 *     idem_key       TEXT        NOT NULL,
 *     -- fingerprint = hash(method + path + canonical body); a replayed key with a
 *     -- DIFFERENT request must be rejected, never silently served the old result
 *     request_hash   TEXT        NOT NULL,
 *     status         TEXT        NOT NULL DEFAULT 'in_flight'
 *                      CHECK (status IN ('in_flight','completed')),
 *     response_code  INT,
 *     response_body  JSONB,
 *     created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
 *     locked_until   TIMESTAMPTZ NOT NULL,     -- in-flight lease; stale leases recover
 *     UNIQUE (principal_id, idem_key)          -- THE atomic gate: first INSERT wins
 *   );
 *   CREATE INDEX ON idempotency_keys (created_at);   -- for retention/cleanup
 *
 *   -- Example money table with optimistic-locking column + fail-closed CHECK:
 *   CREATE TABLE accounts (
 *     id       TEXT PRIMARY KEY,
 *     balance  BIGINT NOT NULL CHECK (balance >= 0),   -- money in minor units (cents)
 *     version  BIGINT NOT NULL DEFAULT 0               -- bumped on every write
 *   );
 *
 * NOTE: This raises the bar. It is not "unhackable." Pair with authentication,
 * authorization checks on every mutation, server-side amount validation, ledger/
 * double-entry accounting for money, and monitoring on 409/422 spikes.
 */

import { createHash, timingSafeEqual } from 'node:crypto';

/* ===========================================================================
 * Minimal structural DB interface.
 *
 * We depend on a SHAPE, not a concrete driver, so this core works with `pg`,
 * a transaction handle, or a thin wrapper. `query` MUST use parameterized SQL
 * ($1, $2, ...) — string-concatenated SQL is forbidden (injection).
 * ======================================================================== */
export interface SqlClient {
  query<R = any>(text: string, params?: readonly unknown[]): Promise<{ rows: R[]; rowCount: number | null }>;
}

export interface SqlPool extends SqlClient {
  /** Run `fn` inside a single transaction; commit on success, rollback on throw. */
  transaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T>;
}

/* ===========================================================================
 * Idempotency-key validation (validate at the trust boundary).
 * ======================================================================== */

/** Idempotency keys are opaque client-supplied tokens. We bound and shape them
 *  defensively: a UUID/ULID/random 128-bit hex is the recommended client format.
 *  We accept URL-safe characters only and cap the length to stop abuse. */
const KEY_RE = /^[A-Za-z0-9._~-]{16,200}$/;

export function isValidIdempotencyKey(key: unknown): key is string {
  return typeof key === 'string' && KEY_RE.test(key);
}

/** Canonicalize + hash the request so a replayed key with a DIFFERENT payload is
 *  detectable. We hash method + path + a stable JSON serialization of the body.
 *  (For untrusted/large bodies, hash the raw bytes instead.) */
export function fingerprintRequest(method: string, path: string, body: unknown): string {
  const canonicalBody = stableStringify(body ?? null);
  return createHash('sha256')
    .update(`${method.toUpperCase()}\n${path}\n${canonicalBody}`)
    .digest('hex');
}

/** Deterministic JSON: object keys sorted recursively so {a,b} and {b,a} match. */
function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

/** Constant-time string compare for the request fingerprint, so timing does not
 *  leak whether the stored hash partially matches. Both are fixed-length hex. */
function constantTimeEqualHex(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/* ===========================================================================
 * Core: withIdempotency
 *
 * The canonical "at-most-once side effect, same response on retry" flow:
 *
 *   1. Try to claim the key with an atomic INSERT ... ON CONFLICT DO NOTHING.
 *      The DB UNIQUE(principal_id, idem_key) makes exactly ONE concurrent
 *      request the winner — this is the race-free gate (no app-level check).
 *   2a. We won the claim     -> run the side effect inside the SAME transaction,
 *                               persist the response, return it.
 *   2b. We did NOT win:
 *       - existing record COMPLETED + same request_hash -> REPLAY stored response.
 *       - existing record COMPLETED + different hash     -> 422 (key reuse abuse).
 *       - existing record IN-FLIGHT (lease still valid)  -> 409 (retry later).
 *       - existing record IN-FLIGHT but lease EXPIRED     -> reclaim and re-run
 *         (the original worker crashed; recover instead of deadlocking forever).
 * ======================================================================== */

export type IdemOutcome<T> =
  | { kind: 'executed'; statusCode: number; body: T } // first time: side effect ran
  | { kind: 'replayed'; statusCode: number; body: T } // duplicate: stored result returned
  | { kind: 'conflict' } // duplicate still in-flight elsewhere; client should retry
  | { kind: 'mismatch' }; // key reused with a different request body -> reject

export interface WithIdempotencyOpts<T> {
  pool: SqlPool;
  principalId: string; // authenticated user/tenant — NEVER from the request body
  idemKey: string; // already validated via isValidIdempotencyKey
  requestHash: string; // from fingerprintRequest(...)
  /** How long an in-flight claim is leased before another worker may reclaim it. */
  leaseMs?: number;
  /** The actual side effect. Receives the SAME tx that owns the idempotency row,
   *  so the side effect and the "completed" marker commit (or roll back) together. */
  operation: (tx: SqlClient) => Promise<{ statusCode: number; body: T }>;
}

export async function withIdempotency<T>(opts: WithIdempotencyOpts<T>): Promise<IdemOutcome<T>> {
  const { pool, principalId, idemKey, requestHash, operation } = opts;
  const leaseMs = opts.leaseMs ?? 30_000; // 30s default lease for the operation

  return pool.transaction(async (tx) => {
    // Step 1 — atomically attempt to CLAIM the key. ON CONFLICT DO NOTHING means
    // a concurrent duplicate inserts nothing and rowCount === 0. Parameterized.
    const claim = await tx.query(
      `INSERT INTO idempotency_keys (principal_id, idem_key, request_hash, status, locked_until)
       VALUES ($1, $2, $3, 'in_flight', now() + ($4::int * interval '1 millisecond'))
       ON CONFLICT (principal_id, idem_key) DO NOTHING
       RETURNING id`,
      [principalId, idemKey, requestHash, leaseMs],
    );

    if (claim.rowCount && claim.rowCount > 0) {
      // We won the claim -> run the side effect in THIS transaction.
      const result = await operation(tx);
      await tx.query(
        `UPDATE idempotency_keys
            SET status = 'completed', response_code = $3, response_body = $4
          WHERE principal_id = $1 AND idem_key = $2`,
        [principalId, idemKey, result.statusCode, JSON.stringify(result.body)],
      );
      return { kind: 'executed', statusCode: result.statusCode, body: result.body };
    }

    // Step 2 — we lost the claim. Lock the existing row FOR UPDATE so we read a
    // consistent state and can safely reclaim a stale (crashed) in-flight lease.
    const existingRows = await tx.query<{
      request_hash: string;
      status: 'in_flight' | 'completed';
      response_code: number | null;
      response_body: T | null;
      lease_expired: boolean;
    }>(
      `SELECT request_hash, status, response_code, response_body,
              (locked_until < now()) AS lease_expired
         FROM idempotency_keys
        WHERE principal_id = $1 AND idem_key = $2
        FOR UPDATE`,
      [principalId, idemKey],
    );

    const row = existingRows.rows[0];
    // Extremely rare: row vanished between INSERT conflict and SELECT (e.g. a
    // cleanup job). Fail closed — tell the client to retry rather than re-run.
    if (!row) return { kind: 'conflict' };

    // Never trust the client: a reused key MUST carry the identical request.
    // Reject (do NOT serve the old response, do NOT run a new side effect).
    if (!constantTimeEqualHex(row.request_hash, requestHash)) {
      return { kind: 'mismatch' };
    }

    if (row.status === 'completed') {
      // Idempotent replay: return the exact recorded response.
      return {
        kind: 'replayed',
        statusCode: row.response_code ?? 200,
        body: row.response_body as T,
      };
    }

    // status === 'in_flight'
    if (!row.lease_expired) {
      // A sibling request is genuinely still processing. Fail closed: 409.
      return { kind: 'conflict' };
    }

    // Lease expired -> the original worker died. Reclaim and re-run safely
    // (this row is locked FOR UPDATE, so only one reclaimer proceeds).
    await tx.query(
      `UPDATE idempotency_keys
          SET status = 'in_flight',
              locked_until = now() + ($3::int * interval '1 millisecond')
        WHERE principal_id = $1 AND idem_key = $2`,
      [principalId, idemKey, leaseMs],
    );
    const result = await operation(tx);
    await tx.query(
      `UPDATE idempotency_keys
          SET status = 'completed', response_code = $3, response_body = $4
        WHERE principal_id = $1 AND idem_key = $2`,
      [principalId, idemKey, result.statusCode, JSON.stringify(result.body)],
    );
    return { kind: 'executed', statusCode: result.statusCode, body: result.body };
  });
}

/* ===========================================================================
 * Optimistic concurrency control (row versioning / compare-and-swap).
 *
 * Use when two requests may legitimately update the SAME row. Each row carries a
 * `version`. We read (version = V), compute the new state, then write WHERE
 * version = V AND id = ?. If another writer committed first, version moved, our
 * UPDATE matches 0 rows, and we retry on FRESH state. This prevents LOST UPDATES
 * without holding a long lock (which would hurt throughput and risk deadlocks).
 * ======================================================================== */

export class OptimisticLockError extends Error {
  constructor() {
    super('optimistic lock conflict: row version changed under us');
    this.name = 'OptimisticLockError';
  }
}

export interface OptimisticUpdateOpts<Row> {
  client: SqlClient;
  table: string; // a TRUSTED, allow-listed identifier — never user input (see guard)
  id: string;
  /** Reads the current row (must return its `version`); return null if not found. */
  read: (c: SqlClient, id: string) => Promise<(Row & { version: number }) | null>;
  /** Pure transform: given the current row, produce the column updates to apply. */
  computeUpdate: (current: Row & { version: number }) => Record<string, unknown> | null;
  maxRetries?: number;
}

/** Table identifiers cannot be parameterized in SQL, so they MUST be validated
 *  against a strict allow-list pattern to prevent SQL injection via identifier. */
const SAFE_IDENT = /^[a-z_][a-z0-9_]{0,62}$/;

export async function optimisticUpdate<Row>(opts: OptimisticUpdateOpts<Row>): Promise<Row & { version: number }> {
  const { client, table, id, read, computeUpdate } = opts;
  const maxRetries = opts.maxRetries ?? 5;

  // Deny by default: refuse a table name that is not a plain safe identifier.
  if (!SAFE_IDENT.test(table)) {
    throw new Error(`unsafe table identifier: ${JSON.stringify(table)}`);
  }

  for (let attempt = 0; attempt < maxRetries; attempt++) {
    const current = await read(client, id);
    if (!current) throw new Error(`row not found: ${table}#${id}`);

    const updates = computeUpdate(current);
    if (updates === null) return current; // no-op: caller decided nothing to change

    // Build a parameterized SET clause. Column names come from caller code (not
    // request input); values are bound as parameters ($1, $2, ...). The CAS
    // predicate `version = current.version` is what makes this safe under races.
    const cols = Object.keys(updates);
    const setClause = cols.map((c, i) => `${c} = $${i + 1}`).join(', ');
    const params: unknown[] = cols.map((c) => updates[c]);
    const idParam = `$${params.length + 1}`;
    const verParam = `$${params.length + 2}`;
    params.push(id, current.version);

    const res = await client.query<Row & { version: number }>(
      `UPDATE ${table}
          SET ${setClause}, version = version + 1
        WHERE id = ${idParam} AND version = ${verParam}
        RETURNING *`,
      params,
    );

    if (res.rowCount && res.rowCount > 0) {
      return res.rows[0]; // compare-and-swap succeeded
    }
    // Lost the race: someone committed a newer version. Loop and re-read fresh.
  }
  // Exhausted retries -> fail closed; let the caller decide (often a 409).
  throw new OptimisticLockError();
}

/* ===========================================================================
 * Atomic guarded update — the simplest, strongest backstop for the classic
 * "debit a balance" case. Do the check AND the write in ONE statement so the
 * database enforces "balance never goes negative" — no read-then-write window.
 *
 * Returns the new balance, or null if there were insufficient funds (the row
 * was NOT updated). The `balance >= 0` CHECK on the table is the final guard.
 * ======================================================================== */
export async function debitAccountAtomic(
  client: SqlClient,
  accountId: string,
  amountMinorUnits: number,
): Promise<{ ok: true; newBalance: number } | { ok: false; reason: 'insufficient_funds' }> {
  if (!Number.isInteger(amountMinorUnits) || amountMinorUnits <= 0) {
    // Never trust client input: amounts must be positive integers (cents).
    throw new Error('amount must be a positive integer in minor units');
  }
  // The WHERE balance >= amount makes the decrement atomic and conditional:
  // concurrent debits cannot both succeed past zero. Parameterized values only.
  const res = await client.query<{ balance: number }>(
    `UPDATE accounts
        SET balance = balance - $2, version = version + 1
      WHERE id = $1 AND balance >= $2
      RETURNING balance`,
    [accountId, amountMinorUnits],
  );
  if (res.rowCount && res.rowCount > 0) {
    return { ok: true, newBalance: res.rows[0].balance };
  }
  return { ok: false, reason: 'insufficient_funds' };
}

/* ===========================================================================
 * Express / Connect middleware.
 *
 * Wraps a mutating handler so that:
 *   - the Idempotency-Key header is REQUIRED and validated (deny by default),
 *   - the principal is taken from the AUTH context, never the body,
 *   - duplicates replay the stored response and never re-run the side effect.
 *
 * Mount AFTER authentication and body-parsing, only on mutating routes:
 *   app.post('/payments', authRequired, idempotencyMiddleware(pool), handler)
 * ======================================================================== */

// Structural Express types so we don't hard-depend on @types/express.
interface ReqLike {
  method: string;
  originalUrl?: string;
  url?: string;
  body?: unknown;
  headers: Record<string, string | string[] | undefined>;
  // Populated by your auth middleware. We REQUIRE it for money-moving routes.
  auth?: { principalId?: string };
}
interface ResLike {
  status(code: number): ResLike;
  json(body: unknown): unknown;
  setHeader(name: string, value: string): void;
}
type NextLike = (err?: unknown) => void;

/** A handler that produces the side effect and its HTTP result. It is given the
 *  transaction so its DB writes commit atomically with the idempotency record. */
export type IdempotentHandler = (
  req: ReqLike,
  tx: SqlClient,
) => Promise<{ statusCode: number; body: unknown }>;

export function idempotencyMiddleware(pool: SqlPool) {
  return function (handler: IdempotentHandler) {
    return async function (req: ReqLike, res: ResLike, next: NextLike): Promise<void> {
      try {
        // --- Trust boundary: principal MUST come from authenticated context. ---
        const principalId = req.auth?.principalId;
        if (!principalId) {
          // Fail closed: no identity, no idempotent mutation.
          res.status(401).json({ error: 'authentication_required' });
          return;
        }

        // --- Require + validate the Idempotency-Key header. ---
        const raw = req.headers['idempotency-key'];
        const key = Array.isArray(raw) ? raw[0] : raw;
        if (!isValidIdempotencyKey(key)) {
          res.status(400).json({
            error: 'idempotency_key_required',
            detail: 'Send a unique, URL-safe Idempotency-Key header (16-200 chars).',
          });
          return;
        }

        const path = req.originalUrl ?? req.url ?? '';
        const requestHash = fingerprintRequest(req.method, path, req.body);

        const outcome = await withIdempotency({
          pool,
          principalId,
          idemKey: key,
          requestHash,
          operation: (tx) => handler(req, tx),
        });

        switch (outcome.kind) {
          case 'executed':
            res.setHeader('Idempotency-Replayed', 'false');
            res.status(outcome.statusCode).json(outcome.body);
            return;
          case 'replayed':
            // Same response the original request received — safe to return again.
            res.setHeader('Idempotency-Replayed', 'true');
            res.status(outcome.statusCode).json(outcome.body);
            return;
          case 'conflict':
            // A request with this key is still in flight. Tell the client to retry.
            res.setHeader('Retry-After', '2');
            res.status(409).json({ error: 'request_in_progress' });
            return;
          case 'mismatch':
            // Key reused with a different body — reject; do not leak the old result.
            res.status(422).json({
              error: 'idempotency_key_reuse',
              detail: 'This Idempotency-Key was already used with a different request.',
            });
            return;
        }
      } catch (err) {
        next(err); // central error handler returns a generic 500 (no internal leak)
      }
    };
  };
}

/* ===========================================================================
 * Example wiring (reference only — adapt to your app).
 * ---------------------------------------------------------------------------
 *
 *   import express from 'express';
 *   import { Pool } from 'pg';
 *   import { idempotencyMiddleware, debitAccountAtomic } from './idempotency-concurrency';
 *
 *   // Adapt `pg` Pool to the SqlPool shape used above.
 *   const raw = new Pool({ connectionString: process.env.DATABASE_URL });
 *   const pool = {
 *     query: (t, p) => raw.query(t, p as any[]),
 *     async transaction(fn) {
 *       const c = await raw.connect();
 *       try {
 *         await c.query('BEGIN');
 *         const out = await fn({ query: (t, p) => c.query(t, p as any[]) });
 *         await c.query('COMMIT');
 *         return out;
 *       } catch (e) {
 *         await c.query('ROLLBACK');
 *         throw e;
 *       } finally {
 *         c.release();
 *       }
 *     },
 *   };
 *
 *   const app = express();
 *   app.use(express.json({ limit: '64kb' })); // bound body size
 *
 *   app.post('/payments', authRequired, idempotencyMiddleware(pool)(async (req, tx) => {
 *     const amount = Number((req.body as any)?.amountCents);   // validate amount
 *     const debit = await debitAccountAtomic(tx, (req as any).auth.principalId, amount);
 *     if (!debit.ok) return { statusCode: 402, body: { error: 'insufficient_funds' } };
 *     // ... call PSP with the SAME idempotency key, write the ledger entry ...
 *     return { statusCode: 201, body: { status: 'captured', balance: debit.newBalance } };
 *   }));
 *
 * Retention: periodically delete idempotency_keys older than your retry window
 * (e.g. 24-72h). Keys are NOT secrets but they ARE attack surface — bound them.
 * ======================================================================== */
