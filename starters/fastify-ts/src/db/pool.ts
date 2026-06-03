/**
 * PostgreSQL connection pool.
 *
 * SECURITY: All access goes through `query(text, params)` which uses the pg
 * driver's PARAMETERIZED queries ($1, $2, ...). String concatenation of user
 * input into SQL is forbidden (OWASP A03:2021 Injection). The pool should
 * connect with a LEAST-PRIVILEGE database role -- not a superuser.
 */
import { Pool, type PoolClient, type QueryResultRow } from 'pg';
import { env, IS_PRODUCTION } from '../config/env.js';

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  // Require TLS in production / managed databases.
  ssl: env.DATABASE_SSL ? { rejectUnauthorized: true } : undefined,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
  // Cap statement runtime to bound a single query's blast radius.
  statement_timeout: 10_000,
});

if (IS_PRODUCTION) {
  // Surface pool-level errors instead of crashing silently.
  pool.on('error', (err) => {
    // eslint-disable-next-line no-console -- pool error before request context
    console.error('[db] idle client error', err.message);
  });
}

/**
 * Run a parameterized query. ALWAYS pass user input via `params`, never
 * interpolate it into `text`.
 */
export async function query<T extends QueryResultRow>(
  text: string,
  params: ReadonlyArray<unknown> = [],
): Promise<T[]> {
  const res = await pool.query<T>(text, params as unknown[]);
  return res.rows;
}

/** Run a function inside a transaction, with automatic rollback on error. */
export async function withTransaction<T>(
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function closePool(): Promise<void> {
  await pool.end();
}
