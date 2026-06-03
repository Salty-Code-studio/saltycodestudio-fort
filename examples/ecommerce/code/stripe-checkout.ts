/**
 * stripe-checkout.ts — saltycodestudio-fort / examples/ecommerce
 * ===========================================================================
 * Create a Stripe PaymentIntent with the SERVER-COMPUTED amount and a STABLE
 * idempotency key. Card data never reaches this server — the browser collects
 * it in Stripe's hosted Payment Element and confirms with the client_secret
 * returned here, so we stay in PCI SAQ-A scope.
 *
 * Security posture (../architecture.md §3 threats 1, 2, 5, 8; ../../../PRINCIPLES.md):
 *   - Never trust client input : amount comes from priceOrder(), never the body.
 *   - Least privilege          : SECRET key from env only (prefer a Stripe
 *                                RESTRICTED key); the browser gets the client_secret,
 *                                never the secret key.
 *   - Idempotent               : stable key derived from the unit of work, so a
 *                                retry/double-click reuses the same PaymentIntent.
 *   - Fail closed              : missing secret at boot, zero amount, or currency
 *                                mismatch => throw, no charge.
 *
 * Patterns: ../../../patterns/payments-pci-ecom,
 *           ../../../patterns/idempotency-concurrency,
 *           ../../../patterns/secrets-management
 *
 *   npm i stripe
 *
 * Config from the ENVIRONMENT — NO secrets in source:
 *   STRIPE_SECRET_KEY=sk_live_...   (or a restricted rk_live_...)   server-only
 *   APP_CURRENCY=usd
 */

import { createHash } from "node:crypto";
import Stripe from "stripe";
import { priceOrder, type PricingDeps, type ShippingAddress, type PricedOrder } from "./server-pricing";

// ---------------------------------------------------------------------------
// 0. Config — fail closed if a required secret is missing. No defaults.
// ---------------------------------------------------------------------------
function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.trim() === "") throw new Error(`Missing required environment variable: ${name}`);
  return v;
}

export const stripe = new Stripe(requireEnv("STRIPE_SECRET_KEY"), {
  // Pin the API version so processor-side changes can't silently shift behavior;
  // bump deliberately, with tests. Set this to YOUR account's pinned version
  // string (the literal the installed SDK expects). Matches the value used in
  // ../../../patterns/payments-pci-ecom/payments-pci-ecom.ts.
  apiVersion: "2024-06-20",
  maxNetworkRetries: 2, // safe because the idempotency key (below) makes retries idempotent
  typescript: true,
});

const APP_CURRENCY = (process.env.APP_CURRENCY ?? "usd").toLowerCase();

// ---------------------------------------------------------------------------
// 1. Stable idempotency key. Derived from the UNIT OF WORK (cart + exact line
//    set + amount), NOT a fresh random per attempt — a real retry must collide
//    so Stripe returns the SAME PaymentIntent instead of creating a second one
//    (threat 5). A *different* cart/amount yields a different key, as it should.
// ---------------------------------------------------------------------------
export function checkoutIdempotencyKey(cartId: string, priced: PricedOrder): string {
  const canonical = JSON.stringify({
    cartId,
    currency: priced.currency,
    total: priced.totalCents,
    lines: priced.lines
      .map((l) => `${l.productId}:${l.quantity}:${l.unitCents}`)
      .sort(),
  });
  return `checkout:${createHash("sha256").update(canonical).digest("hex")}`;
}

export interface AuthedCaller {
  userId: string; // from the verified session/JWT — NEVER from the request body
}

export interface CheckoutResult {
  clientSecret: string; // returned to the browser to confirm the payment
  paymentIntentId: string;
  amountCents: number;
  currency: string;
}

/**
 * Create (or reuse, via idempotency) the PaymentIntent for a cart the caller owns.
 * `rawCartInput` is the untrusted client payload (items + optional coupon CODE);
 * the AMOUNT is recomputed server-side by priceOrder().
 */
export async function createCheckout(
  caller: AuthedCaller,
  cartId: string,
  rawCartInput: unknown,
  address: ShippingAddress,
  deps: PricingDeps,
): Promise<CheckoutResult> {
  // (a) Recompute the authoritative total. The client NEVER names a price.
  const priced = await priceOrder(rawCartInput, APP_CURRENCY, address, deps);

  // (b) Sanity bounds — never create a zero/negative charge (fail closed).
  if (priced.totalCents <= 0) throw new Error("non-positive total");
  if (priced.currency !== APP_CURRENCY) throw new Error("currency mismatch");

  // (c) Stable idempotency key for this exact unit of work.
  const idempotencyKey = checkoutIdempotencyKey(cartId, priced);

  // (d) Create the PaymentIntent with the SERVER amount. Metadata carries our
  //     own ids so the webhook can correlate; it is NOT trusted for money.
  const pi = await stripe.paymentIntents.create(
    {
      amount: priced.totalCents, // integer minor units, server-derived
      currency: priced.currency,
      // Let Stripe Radar score; require SCA/3-D Secure where the issuer asks.
      automatic_payment_methods: { enabled: true },
      metadata: {
        cart_id: cartId,
        user_id: caller.userId,
        // A digest of the priced order so the webhook can detect tampering of
        // its own metadata; the real cross-check is amount_received vs the order.
        order_digest: idempotencyKey,
      },
    },
    { idempotencyKey }, // <-- safe retries: same key => same PaymentIntent
  );

  if (!pi.client_secret) throw new Error("stripe did not return a client_secret"); // fail closed

  return {
    clientSecret: pi.client_secret, // browser-only; not the secret API key
    paymentIntentId: pi.id,
    amountCents: priced.totalCents,
    currency: priced.currency,
  };
}
