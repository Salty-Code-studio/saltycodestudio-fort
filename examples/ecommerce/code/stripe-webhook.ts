/**
 * stripe-webhook.ts — saltycodestudio-fort / examples/ecommerce
 * ===========================================================================
 * WEBHOOK-DRIVEN FULFILLMENT. Goods/access are granted ONLY when a
 * signature-verified Stripe event arrives — never on the browser success
 * redirect (which is forgeable). This is the only place an order becomes paid.
 *
 * The classic mistakes this avoids (../architecture.md §3 threats 3 & 4):
 *   - Fulfilling on GET /checkout/success  -> attacker just visits the URL.
 *   - Verifying the signature against PARSED JSON -> the HMAC over the raw bytes
 *     no longer matches, devs "fix" it by skipping verification.
 *   - Trusting the payload's amount -> we RE-FETCH the PaymentIntent and check
 *     amount_received + currency against the order before fulfilling.
 *
 * Security posture (../../../PRINCIPLES.md §6):
 *   - Validate at trust boundary : verify HMAC + timestamp over the RAW body.
 *   - Fail closed                : bad/expired signature => 400, do nothing.
 *   - Idempotent                 : record event.id; duplicates are no-ops (threat 4).
 *   - Never trust client input   : re-fetch authoritative state from Stripe.
 *
 * Patterns: ../../../patterns/webhook-signing-replay,
 *           ../../../patterns/idempotency-concurrency,
 *           ../../../patterns/secrets-management
 *
 * Express wiring — the route MUST receive the RAW body, not parsed JSON:
 *   app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), stripeWebhookHandler)
 * Do NOT mount express.json() before this route.
 */

import type { Request, Response } from "express";
import { stripe } from "./stripe-checkout";
import type { Pool } from "pg";
import { fulfillPaidOrder } from "./order-state-machine";

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.trim() === "") throw new Error(`Missing required environment variable: ${name}`);
  return v;
}
const WEBHOOK_SECRET = requireEnv("STRIPE_WEBHOOK_SECRET"); // whsec_... from env, never source

// Events we ACT on. Everything else is acknowledged (200) but ignored
// (deny-by-default for side effects).
const HANDLED = new Set(["payment_intent.succeeded"]);

export function makeStripeWebhookHandler(pool: Pool) {
  return async function stripeWebhookHandler(req: Request, res: Response): Promise<void> {
    const sig = req.headers["stripe-signature"];
    if (typeof sig !== "string") {
      res.status(400).send("missing signature");
      return;
    }

    // (1) Verify HMAC signature + timestamp tolerance against the RAW body.
    //     constructEvent throws on a bad/expired signature -> fail closed.
    //     req.body MUST be a Buffer (express.raw), not a parsed object.
    let event: import("stripe").Stripe.Event;
    try {
      event = stripe.webhooks.constructEvent(req.body, sig, WEBHOOK_SECRET);
    } catch {
      // Do not leak details to the caller; log server-side without the body.
      console.warn("Rejected Stripe webhook: signature verification failed");
      res.status(400).send("invalid signature");
      return;
    }

    // (2) Idempotency: parameterized insert; the PK on event_id rejects replays.
    //     A duplicate delivery (at-least-once) becomes a no-op.
    try {
      const inserted = await pool.query(
        `INSERT INTO processed_webhook_events (event_id, type)
         VALUES ($1, $2)
         ON CONFLICT (event_id) DO NOTHING
         RETURNING event_id`,
        [event.id, event.type],
      );
      if (inserted.rowCount === 0) {
        res.status(200).send("duplicate ignored"); // already handled
        return;
      }
    } catch {
      // Could not record the event -> let Stripe retry (do NOT fulfill blindly).
      res.status(500).send("retry");
      return;
    }

    // (3) Act only on handled events. Re-FETCH authoritative state from Stripe;
    //     never trust amounts/status in the delivered payload.
    if (HANDLED.has(event.type)) {
      try {
        const pi = await stripe.paymentIntents.retrieve(
          (event.data.object as import("stripe").Stripe.PaymentIntent).id,
        );

        // Server-side guards before granting anything (fail closed):
        if (pi.status !== "succeeded") {
          res.status(200).send("not succeeded; nothing to do");
          return;
        }
        // amount_received is the captured amount in minor units; compare it to
        // the order total your DB recorded for this PaymentIntent.
        await fulfillPaidOrder(pool, {
          paymentIntentId: pi.id,
          amountReceivedCents: pi.amount_received ?? 0,
          currency: pi.currency,
          cartId: pi.metadata?.cart_id ?? null,
          userId: pi.metadata?.user_id ?? null,
        });
      } catch (err) {
        // Durable persistence failed -> 5xx so Stripe retries. The idempotency
        // row was inserted, so on retry we'd skip; in production, only insert
        // the event row AFTER successful fulfillment, or use a two-phase
        // (claimed -> done) marker. Keep fulfillment itself idempotent either way.
        console.error("Fulfillment failed; will retry", { eventId: event.id });
        // Remove the claim so the retry can re-process (idempotent fulfillment
        // makes this safe). Parameterized delete.
        await pool
          .query(`DELETE FROM processed_webhook_events WHERE event_id = $1`, [event.id])
          .catch(() => {});
        res.status(500).send("retry");
        return;
      }
    }

    // (4) Acknowledge only after durable handling. Unknown event types fall
    //     through here as a harmless 200 (we recorded them; we did nothing).
    res.status(200).send("ok");
  };
}
