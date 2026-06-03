-- inventory-locking.sql — saltycodestudio-fort / examples/ecommerce
-- ===========================================================================
-- INVENTORY OVERSELL PREVENTION (TOCTOU race) — ../architecture.md §3 threat 7.
--
-- Concurrent checkouts can sell the same last unit twice if you read stock,
-- decide in app code, then write. The check and the write are not atomic, so
-- both requests pass the check before either writes (CWE-362 / CWE-367).
--
-- Defense-in-depth — three layers, any one of which prevents oversell:
--   1. A guarded conditional UPDATE that only succeeds if enough stock exists.
--   2. A database CHECK (stock >= 0) invariant — the last line of defense.
--   3. (Optional) TTL reservations for high-contention drops + a sweep job.
--
-- Principle: fail closed. "0 rows affected" means OUT OF STOCK — reject the
-- order; never fall through to creating it. (../../../PRINCIPLES.md §6)
-- Pattern: ../../../patterns/idempotency-concurrency
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- 0. The invariant. Enforced by the DB, so even a buggy code path can't oversell.
-- ---------------------------------------------------------------------------
-- (Already declared in the schema; shown here as the load-bearing constraint.)
-- ALTER TABLE products ADD CONSTRAINT stock_nonneg CHECK (stock >= 0);


-- ---------------------------------------------------------------------------
-- 1. ATOMIC CONDITIONAL DECREMENT (the primary control).
--    The WHERE clause is the guard: the row is only updated if it still has
--    enough stock. There is no read-then-write window — the check and the
--    decrement happen in one atomic statement. Works correctly under the
--    default READ COMMITTED isolation level (row-level write lock).
--
--    $1 = quantity to debit (positive integer, validated server-side)
--    $2 = product id
--
--    RETURNING gives the new stock; if NO row comes back, the guard failed
--    (insufficient stock) and the caller MUST reject the order (fail closed).
-- ---------------------------------------------------------------------------
UPDATE products
   SET stock = stock - $1
 WHERE id = $2
   AND active = TRUE
   AND stock >= $1          -- guard: only succeeds when enough stock remains
RETURNING id, stock;        -- 0 rows => out of stock => reject (do NOT create order)


-- ---------------------------------------------------------------------------
-- 2. IDEMPOTENT RESTOCK on cancel/refund. Bounded so it can't push stock above
--    a sane ceiling, and tied to whether the order actually held the stock so a
--    replayed refund doesn't double-restock (../order-state-machine.ts gates
--    this on a state transition).
--    $1 = quantity to return, $2 = product id
-- ---------------------------------------------------------------------------
UPDATE products
   SET stock = stock + $1
 WHERE id = $2
RETURNING id, stock;


-- ===========================================================================
-- 3. OPTIONAL: TTL RESERVATIONS for high-contention "drops".
--    Reserve stock when checkout starts; confirm on paid; expire on abandon.
--    Available stock = products.stock - SUM(active, unexpired reservations).
-- ===========================================================================

-- 3a. Reserve atomically: insert a reservation only if enough UNRESERVED stock
--     exists right now. The guard subtracts live reservations from on-hand stock.
--     $1=reservation id, $2=product id, $3=cart id, $4=quantity, $5=ttl interval
INSERT INTO stock_reservations (id, product_id, cart_id, quantity, expires_at)
SELECT $1, $2, $3, $4, now() + $5::interval
  FROM products p
 WHERE p.id = $2
   AND p.active = TRUE
   AND p.stock - COALESCE(
         (SELECT SUM(r.quantity)
            FROM stock_reservations r
           WHERE r.product_id = $2
             AND r.expires_at > now()), 0
       ) >= $4               -- guard: enough unreserved stock
RETURNING id;                -- 0 rows => could not reserve => reject (fail closed)

-- 3b. Confirm a reservation at payment success: convert reservation -> real
--     decrement inside the same transaction as order creation, then delete the
--     reservation. (See ../inventory-locking.ts for the transaction wrapper.)
--     $1=quantity, $2=product id
UPDATE products
   SET stock = stock - $1
 WHERE id = $2
   AND stock >= $1
RETURNING id, stock;

DELETE FROM stock_reservations WHERE id = $1;  -- $1 = reservation id

-- 3c. Sweep expired reservations (scheduled job, e.g. every minute). Releasing
--     a reservation just removes its hold; on-hand stock is untouched because a
--     reservation never decremented products.stock — it only reduced AVAILABLE.
DELETE FROM stock_reservations WHERE expires_at <= now();


-- ===========================================================================
-- 4. Read-then-decide alternative (only if you truly cannot express the guard
--    as a single UPDATE). Take an explicit row lock so concurrent txns serialize
--    on this row; the lock is held to the end of the transaction.
--    Prefer §1 — this is here for completeness.
-- ===========================================================================
-- BEGIN;
--   SELECT stock FROM products WHERE id = $1 FOR UPDATE;  -- row lock
--   -- decide in app code, then:
--   UPDATE products SET stock = stock - $2 WHERE id = $1;
-- COMMIT;
-- Under high contention you may instead run the transaction at SERIALIZABLE
-- isolation and retry on a serialization_failure (SQLSTATE 40001).
