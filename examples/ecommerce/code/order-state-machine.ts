/**
 * order-state-machine.ts — saltycodestudio-fort / examples/ecommerce
 * ===========================================================================
 * IDEMPOTENT ORDERS + explicit state machine + AUTHORIZED, BOUNDED refunds.
 *
 * Two jobs:
 *   1. fulfillPaidOrder() — called only from the verified webhook. Creates or
 *      advances an order idempotently: a unique constraint on payment_intent_id
 *      means one PaymentIntent maps to exactly one order, no matter how many
 *      times Stripe delivers the event (../architecture.md §3 threats 4, 5).
 *   2. refundOrder() — a privileged money-moving action: object-level authz
 *      (the caller owns the order or holds an authorized role), amount bounded
 *      to captured - already_refunded, idempotent, and audit-logged (threat 6).
 *
 * Security posture (../../../PRINCIPLES.md §6):
 *   - Fail closed              : amount mismatch / illegal transition / unowned
 *                                order => deny, no fulfillment, no refund.
 *   - Never trust client input : refund authz uses the verified caller, NEVER a
 *                                userId/role from the request body.
 *   - Idempotent               : DB unique constraints + a status state machine;
 *                                re-running a transition is a no-op.
 *   - Deny by default          : illegal status transitions are rejected.
 *   - Parameterized queries only (OWASP A03).
 *
 * Patterns: ../../../patterns/idempotency-concurrency,
 *           ../../../patterns/authz-rbac-abac,
 *           ../../../patterns/api-bola-idor-mass-assignment,
 *           ../../../patterns/logging-audit-monitoring
 */

import type { Pool, PoolClient } from "pg";
import { stripe } from "./stripe-checkout";
import { restock } from "./inventory-locking";

// ---------------------------------------------------------------------------
// Order status state machine. Only these transitions are legal; anything else
// is rejected (deny by default). Fulfilling an unpaid order, or refunding a
// pending one, is impossible by construction.
// ---------------------------------------------------------------------------
export type OrderStatus = "pending" | "paid" | "fulfilled" | "cancelled" | "refunded";

const ALLOWED_TRANSITIONS: Record<OrderStatus, OrderStatus[]> = {
  pending: ["paid", "cancelled"],
  paid: ["fulfilled", "refunded"],
  fulfilled: ["refunded"],
  cancelled: [],
  refunded: [],
};

export function canTransition(from: OrderStatus, to: OrderStatus): boolean {
  return ALLOWED_TRANSITIONS[from]?.includes(to) ?? false;
}

export interface FulfillInput {
  paymentIntentId: string;
  amountReceivedCents: number; // from the re-fetched PaymentIntent (Stripe)
  currency: string;
  cartId: string | null;
  userId: string | null;
}

/**
 * Idempotently mark the order for this PaymentIntent as paid, decrement the
 * reserved stock, and queue fulfillment. Safe to call repeatedly (webhook
 * retries) — the second call is a no-op once the order is already paid.
 *
 * NOTE: this expects an order row to already exist in `pending` keyed by
 * payment_intent_id (written when the PaymentIntent was created in checkout).
 * If you create the order here instead, use INSERT ... ON CONFLICT
 * (payment_intent_id) DO NOTHING so duplicates can never create a second order.
 */
export async function fulfillPaidOrder(pool: Pool, input: FulfillInput): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // Lock the order row for the duration of the transaction so concurrent
    // webhook deliveries serialize on it (no double-fulfill race).
    const { rows } = await client.query(
      `SELECT id, status, currency, total_cents
         FROM orders
        WHERE payment_intent_id = $1
        FOR UPDATE`,
      [input.paymentIntentId],
    );
    if (rows.length === 0) {
      // No order to advance. Either it wasn't created at checkout, or this is a
      // PaymentIntent we don't own. Fail closed: do nothing, let it be retried
      // / investigated rather than fabricating an order.
      throw new Error("no order for payment_intent");
    }
    const order = rows[0] as { id: string; status: OrderStatus; currency: string; total_cents: string };

    // (1) Already advanced past pending => idempotent no-op.
    if (order.status !== "pending") {
      await client.query("COMMIT");
      return;
    }

    // (2) MONEY CROSS-CHECK (defense-in-depth, threat 1): the captured amount
    //     and currency MUST match what we computed and recorded. A mismatch is
    //     a hard stop — never fulfill an order for the wrong amount.
    if (
      input.currency.toLowerCase() !== order.currency.toLowerCase() ||
      input.amountReceivedCents !== Number(order.total_cents)
    ) {
      throw new Error("amount/currency mismatch — refusing to fulfill");
    }

    // (3) Legal transition pending -> paid.
    if (!canTransition(order.status, "paid")) throw new Error("illegal transition");
    await client.query(
      `UPDATE orders SET status = 'paid' WHERE id = $1 AND status = 'pending'`,
      [order.id],
    );

    // (4) Confirm the reserved stock for this order's lines, atomically, in the
    //     same transaction (../inventory-locking.sql §3b). 0 rows on any line
    //     => out of stock => ROLLBACK (fail closed).
    await confirmOrderStock(client, order.id);

    // (5) Audit (no card data). Then COMMIT — order is durably paid.
    await audit(client, input.userId, "order.paid", order.id, {
      amount_received_cents: input.amountReceivedCents,
      currency: input.currency,
    });

    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err; // bubble to the webhook handler -> 5xx -> Stripe retries
  } finally {
    client.release();
  }
}

async function confirmOrderStock(client: PoolClient, orderId: string): Promise<void> {
  const { rows } = await client.query(
    `SELECT product_id, quantity FROM order_items WHERE order_id = $1`,
    [orderId],
  );
  for (const line of rows as Array<{ product_id: string; quantity: number }>) {
    const res = await client.query(
      `UPDATE products
          SET stock = stock - $1
        WHERE id = $2 AND stock >= $1
      RETURNING id`,
      [line.quantity, line.product_id],
    );
    if (res.rowCount === 0) throw new Error(`insufficient stock at capture: ${line.product_id}`);
  }
}

// ---------------------------------------------------------------------------
// REFUNDS — privileged, money-moving, owner-or-admin only, amount-bounded.
// ---------------------------------------------------------------------------
export interface AuthedActor {
  userId: string; // verified session/JWT
  roles: string[]; // verified server-side; NEVER from the request body
}

export interface RefundRequest {
  orderId: string;
  amountCents?: number; // optional partial; defaults to full remaining
}

export async function refundOrder(
  pool: Pool,
  actor: AuthedActor,
  req: RefundRequest,
): Promise<{ refundedCents: number }> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // (1) Load + lock the order. Object-level authz: the actor MUST own the
    //     order, OR hold an authorized admin role. Scoping by user_id here is
    //     what stops BOLA/IDOR (../../../patterns/api-bola-idor-mass-assignment).
    const isAdmin = actor.roles.includes("refund_admin");
    const { rows } = await client.query(
      `SELECT id, user_id, status, currency, total_cents, payment_intent_id,
              COALESCE(
                (SELECT SUM((detail->>'amount_cents')::bigint)
                   FROM audit_log
                  WHERE object_id = orders.id::text AND action = 'refund.create'), 0
              ) AS already_refunded_cents
         FROM orders
        WHERE id = $1 ${isAdmin ? "" : "AND user_id = $2"}
        FOR UPDATE`,
      isAdmin ? [req.orderId] : [req.orderId, actor.userId],
    );
    if (rows.length === 0) {
      // Not found OR not owned — return the SAME outcome either way so the
      // endpoint can't be used to probe which order ids exist (no enumeration).
      throw new ForbiddenOrNotFound();
    }
    const order = rows[0] as {
      id: string;
      status: OrderStatus;
      currency: string;
      total_cents: string;
      payment_intent_id: string | null;
      already_refunded_cents: string;
    };

    // (2) Only paid/fulfilled orders can be refunded (state machine, deny-by-default).
    if (!canTransition(order.status, "refunded")) {
      throw new Error("order is not in a refundable state");
    }
    if (!order.payment_intent_id) throw new Error("order has no payment to refund");

    // (3) Bound the amount: 0 < amount <= captured - already_refunded.
    const captured = Number(order.total_cents);
    const alreadyRefunded = Number(order.already_refunded_cents);
    const remaining = captured - alreadyRefunded;
    const amount = req.amountCents ?? remaining; // default to full remaining
    if (!Number.isInteger(amount) || amount <= 0 || amount > remaining) {
      throw new Error("refund amount out of bounds"); // 422 at the edge
    }

    // (4) Idempotent refund call to Stripe (stable key per order+amount).
    const refund = await stripe.refunds.create(
      { payment_intent: order.payment_intent_id, amount },
      { idempotencyKey: `refund:${order.id}:${alreadyRefunded}:${amount}` },
    );

    // (5) Restock if this fully refunds the order (idempotent; gated on the
    //     transition we are making now, so a replay won't double-restock).
    const fullyRefunded = amount === remaining;
    if (fullyRefunded) {
      const items = await client.query(
        `SELECT product_id AS "productId", quantity FROM order_items WHERE order_id = $1`,
        [order.id],
      );
      await client.query(`UPDATE orders SET status = 'refunded' WHERE id = $1`, [order.id]);
      // restock() runs its own transaction; call it AFTER commit in production,
      // or move its UPDATEs into this client. Shown inline for clarity:
      for (const it of items.rows as Array<{ productId: string; quantity: number }>) {
        await client.query(`UPDATE products SET stock = stock + $1 WHERE id = $2`, [
          it.quantity,
          it.productId,
        ]);
      }
    }

    // (6) Audit the money movement (who, what, amount, when) — no card data.
    await audit(client, actor.userId, "refund.create", order.id, {
      amount_cents: amount,
      currency: order.currency,
      stripe_refund_id: refund.id,
      fully_refunded: fullyRefunded,
    });

    await client.query("COMMIT");
    return { refundedCents: amount };
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  // (restock import kept available for the cancel path; see ../inventory-locking.ts)
  void restock;
}

export class ForbiddenOrNotFound extends Error {
  constructor() {
    super("forbidden or not found");
    this.name = "ForbiddenOrNotFound";
  }
}

// ---------------------------------------------------------------------------
// Append-only audit log. Parameterized; the app DB role has INSERT only on
// audit_log (no UPDATE/DELETE) — least privilege. NEVER log PAN/CVV.
// ---------------------------------------------------------------------------
async function audit(
  client: PoolClient,
  actorId: string | null,
  action: string,
  objectId: string,
  detail: Record<string, unknown>,
): Promise<void> {
  await client.query(
    `INSERT INTO audit_log (actor_id, action, object_id, detail)
     VALUES ($1, $2, $3, $4::jsonb)`,
    [actorId, action, objectId, JSON.stringify(detail)],
  );
}
