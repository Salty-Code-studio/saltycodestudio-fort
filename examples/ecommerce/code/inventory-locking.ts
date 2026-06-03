/**
 * inventory-locking.ts — saltycodestudio-fort / examples/ecommerce
 * ===========================================================================
 * Transactional inventory reserve / confirm / release for Node (node-postgres).
 * The actual oversell defense lives in the SQL guards (../inventory-locking.sql);
 * this wraps them in a transaction and FAILS CLOSED — if the guarded decrement
 * affects 0 rows, the whole order attempt is rolled back, never half-committed.
 *
 * Security posture (../architecture.md §3 threat 7; ../../../PRINCIPLES.md §6):
 *   - Atomic guarded UPDATE        : no read-then-write TOCTOU window.
 *   - Fail closed                  : insufficient stock => throw => ROLLBACK.
 *   - Defense-in-depth             : app guard + DB CHECK(stock >= 0) constraint.
 *   - Parameterized queries only   : no string-built SQL (OWASP A03).
 *
 * Pattern: ../../../patterns/idempotency-concurrency
 *
 *   npm i pg
 */

import type { Pool, PoolClient } from "pg";

export class OutOfStockError extends Error {
  constructor(public readonly productId: string) {
    super(`insufficient stock: ${productId}`);
    this.name = "OutOfStockError";
  }
}

export interface StockLine {
  productId: string;
  quantity: number; // positive integer, validated upstream (server-pricing.ts)
}

/**
 * Atomically decrement stock for every line, inside one transaction. Either
 * ALL lines are debited or NONE are (the transaction rolls back on the first
 * line that can't be satisfied). Returns only after COMMIT.
 *
 * The `runInTx` callback receives the same client so order creation and stock
 * decrement commit together (no order without reserved stock — fail closed).
 */
export async function commitStockWithOrder<T>(
  pool: Pool,
  lines: StockLine[],
  runInTx: (client: PoolClient) => Promise<T>,
): Promise<T> {
  if (lines.length === 0) throw new Error("no lines to reserve");

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // Decrement deterministically (sorted) to avoid deadlocks between concurrent
    // transactions touching the same products in different orders.
    const ordered = [...lines].sort((a, b) => a.productId.localeCompare(b.productId));

    for (const line of ordered) {
      if (!Number.isInteger(line.quantity) || line.quantity < 1) {
        throw new Error("invalid quantity"); // defense-in-depth re-check
      }
      // Guarded atomic decrement. 0 rows => not enough stock => fail closed.
      const res = await client.query(
        `UPDATE products
            SET stock = stock - $1
          WHERE id = $2
            AND active = TRUE
            AND stock >= $1
        RETURNING id`,
        [line.quantity, line.productId],
      );
      if (res.rowCount === 0) {
        throw new OutOfStockError(line.productId); // triggers ROLLBACK below
      }
    }

    // Create the order (and anything else) in the SAME transaction. If this
    // throws, the stock decrements above roll back too.
    const result = await runInTx(client);

    await client.query("COMMIT");
    return result;
  } catch (err) {
    // Any failure -> roll back the whole unit of work. No partial decrement,
    // no order without paid+reserved stock.
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Idempotent restock on cancel/refund. Gate the CALL on a real state transition
 * (see ../order-state-machine.ts) so a replayed refund cannot double-restock.
 */
export async function restock(pool: Pool, lines: StockLine[]): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const line of lines) {
      await client.query(
        `UPDATE products SET stock = stock + $1 WHERE id = $2`,
        [line.quantity, line.productId],
      );
    }
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}
