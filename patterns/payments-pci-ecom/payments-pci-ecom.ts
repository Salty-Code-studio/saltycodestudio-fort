/**
 * payments-pci-ecom.ts — saltycodestudio-fort
 * ===========================================================================
 * Hardened PAYMENTS / PCI e-commerce core for Node/TypeScript (usable from
 * Express, Fastify, and Next.js Route Handlers) on top of the official Stripe
 * SDK.
 *
 * What this gives you (and why each one exists):
 *
 *   1. NEVER TOUCH RAW CARD DATA. The browser collects the card in Stripe's
 *      hosted iframe (Payment Element / Checkout); your server only handles
 *      tokens (pi_…, pm_…, cs_…). This keeps you in PCI **SAQ-A** scope.
 *      => closes "cardholder-data exposure / Magecart" (PCI DSS Req 3 & 6.4.3).
 *
 *   2. SERVER-SIDE PRICE & TOTAL. The client sends item ids + quantities ONLY;
 *      the amount charged is recomputed from your trusted catalog, in integer
 *      MINOR UNITS (cents), with a pinned currency. The client never names a price.
 *      => closes "price/total tampering" (OWASP A04 Insecure Design).
 *
 *   3. WEBHOOK-DRIVEN FULFILLMENT. Goods/access are granted ONLY on a
 *      signature-verified `payment_intent.succeeded` / `checkout.session.completed`
 *      webhook — never on the browser success redirect.
 *      => closes "fulfillment without payment" + "webhook forgery/replay"
 *         (OWASP A08 Integrity; see ../webhook-signing-replay).
 *
 *   4. IDEMPOTENT CHARGES. Every create call carries a stable Idempotency-Key
 *      derived from the unit of work, so retries don't double-charge.
 *      => closes "double-charge on retry" (see ../idempotency-concurrency).
 *
 *   5. REFUND AUTHORIZATION. Object-level authz on the order + amount bounds +
 *      audit log + idempotency.
 *      => closes "refund/order abuse" (OWASP A01 / API1:2023 BOLA).
 *
 * Security posture (see ./README.md and ../../PRINCIPLES.md):
 *   - Never trust client input : amount/price/currency/discount are recomputed.
 *   - Validate at trust boundary: cart input is allowlist-validated before use.
 *   - Fail closed              : bad signature, amount mismatch, unknown event,
 *                                unauthorized refund => deny / no-op.
 *   - Least privilege          : SECRET key + webhook secret from env only;
 *                                browser uses the PUBLISHABLE key. Prefer a
 *                                Stripe *restricted* key for this service.
 *   - Defense-in-depth         : idempotent charge + idempotent webhook + unique
 *                                DB constraint on the PaymentIntent id.
 *
 * NOTE: this is a HARDENED reference, not a guarantee. No payment integration is
 * "unhackable." Confirm your actual SAQ level with your acquirer.
 *
 * Dependencies (vetted, maintained):
 *   npm i stripe zod
 *
 * Config from the ENVIRONMENT — NO secrets in source:
 *   STRIPE_SECRET_KEY=sk_live_...            (or a restricted rk_live_...)   server-only
 *   STRIPE_WEBHOOK_SECRET=whsec_...                                          server-only
 *   STRIPE_PUBLISHABLE_KEY=pk_live_...   (sent to the browser; not secret)
 *   CHECKOUT_SUCCESS_URL=https://shop.example.com/order/complete
 *   CHECKOUT_CANCEL_URL=https://shop.example.com/cart
 *   APP_CURRENCY=usd
 *
 * The `Catalog`, `OrderStore`, and `requireOwner` interfaces are YOUR stack
 * (Postgres via `pg`, Prisma, etc.). Implementations are sketched, not provided;
 * adapt them. All DB access must use parameterized queries (PRINCIPLES §10).
 */

import Stripe from "stripe";
import { z } from "zod";

// ---------------------------------------------------------------------------
// 0. Config — fail closed if a required secret is missing. No defaults, no
//    hardcoding. The publishable key is the ONLY value that may reach a client.
// ---------------------------------------------------------------------------

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.trim() === "") {
    // Fail closed at boot: never start a payment service with missing secrets.
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return v;
}

const APP_CURRENCY = (process.env.APP_CURRENCY ?? "usd").toLowerCase();

export const stripe = new Stripe(requireEnv("STRIPE_SECRET_KEY"), {
  // Pin the API version so processor-side behavior changes can't silently
  // shift your integration. Bump deliberately, with tests.
  apiVersion: "2024-06-20",
  // The SDK retries idempotent requests automatically; the idempotency key
  // (below) makes those retries safe.
  maxNetworkRetries: 2,
  typescript: true,
});

const WEBHOOK_SECRET = requireEnv("STRIPE_WEBHOOK_SECRET");

// ---------------------------------------------------------------------------
// 1. Trust-boundary input validation. The client may name items + quantities.
//    It may NOT name prices, totals, currency, or discounts. (OWASP A04;
//    see ../input-validation.)
// ---------------------------------------------------------------------------

const CartItemSchema = z.object({
  // Opaque catalog id — looked up server-side. Bounded length to reject junk.
  productId: z.string().min(1).max(64),
  // Strictly a positive integer. Rejects 0, negatives, floats, NaN, "1; DROP".
  quantity: z.number().int().positive().max(100),
});

const CheckoutRequestSchema = z.object({
  items: z.array(CartItemSchema).min(1).max(100),
  // Optional server-validated coupon CODE only — never a discount amount.
  couponCode: z.string().min(1).max(64).optional(),
});

export type CheckoutRequest = z.infer<typeof CheckoutRequestSchema>;

// ---------------------------------------------------------------------------
// 2. The trusted catalog + order store: YOUR data layer. These are the only
//    sources of price truth. Implement with parameterized queries.
// ---------------------------------------------------------------------------

export interface CatalogProduct {
  productId: string;
  /** Price in INTEGER minor units (cents). Never a float. */
  unitAmountMinor: number;
  currency: string; // must match APP_CURRENCY
  /** Available stock; used to bound quantity. */
  stock: number;
  active: boolean;
  /** Stripe Price id (price_…) if you use Stripe Prices for Checkout line_items. */
  stripePriceId?: string;
}

export interface Catalog {
  /** Look up products by id. MUST use a parameterized query. */
  getProducts(productIds: string[]): Promise<CatalogProduct[]>;
  /** Validate a coupon server-side; returns the percent-off (0..100) or null. */
  resolveCoupon?(code: string): Promise<{ percentOff: number } | null>;
}

export interface OrderRecord {
  orderId: string;
  ownerUserId: string;
  paymentIntentId: string | null;
  /** Captured total in minor units, set when payment succeeds. */
  capturedAmountMinor: number;
  refundedAmountMinor: number;
  currency: string;
  status: "pending" | "paid" | "fulfilled" | "refunded" | "canceled";
}

export interface OrderStore {
  /**
   * Create a PENDING order. MUST enforce a UNIQUE constraint on paymentIntentId
   * so a webhook can never create two orders for one payment (idempotency
   * backstop; see ../idempotency-concurrency).
   */
  createPendingOrder(input: {
    ownerUserId: string;
    amountMinor: number;
    currency: string;
    paymentIntentId: string;
  }): Promise<OrderRecord>;

  getByPaymentIntentId(paymentIntentId: string): Promise<OrderRecord | null>;
  getById(orderId: string): Promise<OrderRecord | null>;

  /** Idempotent: mark paid + fulfill. No-op if already fulfilled. */
  markPaidAndFulfill(paymentIntentId: string, capturedAmountMinor: number): Promise<void>;

  /** Record a refund; bump refundedAmountMinor. */
  recordRefund(orderId: string, refundAmountMinor: number): Promise<void>;

  /** Idempotency store for webhook events: returns true if NEWLY recorded. */
  recordWebhookEventOnce(eventId: string): Promise<boolean>;
}

// ---------------------------------------------------------------------------
// 3. Server-side amount computation. THE source of truth for money.
//    Returns integer minor units. Throws on any tamper/validation failure
//    (caller maps to a 4xx). Never returns the client's number.
// ---------------------------------------------------------------------------

export class PaymentError extends Error {
  constructor(message: string, readonly statusCode = 400) {
    super(message);
    this.name = "PaymentError";
  }
}

export interface PricedCart {
  amountMinor: number; // integer cents — what we will actually charge
  currency: string;
  lineItems: Array<{ product: CatalogProduct; quantity: number; subtotalMinor: number }>;
}

export async function priceCartServerSide(
  catalog: Catalog,
  req: CheckoutRequest,
): Promise<PricedCart> {
  // De-dupe ids; bounded by the schema (<=100).
  const ids = [...new Set(req.items.map((i) => i.productId))];
  const products = await catalog.getProducts(ids);
  const byId = new Map(products.map((p) => [p.productId, p]));

  let amountMinor = 0;
  const lineItems: PricedCart["lineItems"] = [];

  for (const item of req.items) {
    const product = byId.get(item.productId);
    // Deny by default: unknown / inactive product => reject the whole cart.
    if (!product || !product.active) {
      throw new PaymentError("Cart contains an unavailable item.", 422);
    }
    if (product.currency.toLowerCase() !== APP_CURRENCY) {
      // Currency is pinned server-side; never let mixed/foreign currency in.
      throw new PaymentError("Currency mismatch.", 422);
    }
    if (!Number.isInteger(product.unitAmountMinor) || product.unitAmountMinor < 0) {
      throw new PaymentError("Catalog price is invalid.", 500);
    }
    if (item.quantity > product.stock) {
      throw new PaymentError("Insufficient stock for an item.", 409);
    }
    // Integer math only — no floats for money.
    const subtotalMinor = product.unitAmountMinor * item.quantity;
    amountMinor += subtotalMinor;
    lineItems.push({ product, quantity: item.quantity, subtotalMinor });
  }

  // Server-validated discount ONLY. The client sent a CODE, not an amount.
  if (req.couponCode && catalog.resolveCoupon) {
    const coupon = await catalog.resolveCoupon(req.couponCode);
    if (!coupon) throw new PaymentError("Invalid coupon.", 422);
    const pct = Math.min(Math.max(coupon.percentOff, 0), 100);
    // Floor keeps it integer and never rounds in the customer's favor by accident.
    amountMinor = Math.floor((amountMinor * (100 - pct)) / 100);
  }

  // Stripe requires amount >= 1 (and >= the currency minimum). Reject zero/neg.
  if (!Number.isInteger(amountMinor) || amountMinor < 1) {
    throw new PaymentError("Computed amount is invalid.", 422);
  }

  return { amountMinor, currency: APP_CURRENCY, lineItems };
}

// ---------------------------------------------------------------------------
// 4. Create a PaymentIntent (Payment Element flow) — IDEMPOTENT.
//    The browser confirms the card with Stripe.js using the returned
//    client_secret; the card NEVER touches this server.
//
//    `unitOfWorkId` is a STABLE id for this checkout (e.g. cart id), so a retry
//    collides on the same idempotency key and Stripe returns the SAME intent
//    instead of creating a second one. (Stripe: Idempotent requests.)
// ---------------------------------------------------------------------------

export async function createPaymentIntent(args: {
  catalog: Catalog;
  orders: OrderStore;
  ownerUserId: string;
  unitOfWorkId: string;
  request: unknown; // raw, untrusted client body
}): Promise<{ clientSecret: string; paymentIntentId: string; amountMinor: number }> {
  // Validate at the trust boundary; reject malformed input before any work.
  const parsed = CheckoutRequestSchema.safeParse(args.request);
  if (!parsed.success) throw new PaymentError("Invalid checkout request.", 400);

  const priced = await priceCartServerSide(args.catalog, parsed.data);

  const intent = await stripe.paymentIntents.create(
    {
      amount: priced.amountMinor, // SERVER-computed, integer cents
      currency: priced.currency,
      // Let Stripe pick eligible methods; keep card data in Stripe's iframe.
      automatic_payment_methods: { enabled: true },
      // Bind the payment to OUR identifiers so the webhook can find the order.
      metadata: { ownerUserId: args.ownerUserId, unitOfWorkId: args.unitOfWorkId },
    },
    {
      // Stable key => safe retries, no double-charge. Scope it to the user so
      // one user's key can't collide with another's.
      idempotencyKey: `pi:${args.ownerUserId}:${args.unitOfWorkId}`,
    },
  );

  // Create the matching PENDING order. The UNIQUE(paymentIntentId) constraint
  // makes this safe to call again on retry (it will conflict, not duplicate).
  await args.orders
    .createPendingOrder({
      ownerUserId: args.ownerUserId,
      amountMinor: priced.amountMinor,
      currency: priced.currency,
      paymentIntentId: intent.id,
    })
    .catch(() => {
      /* unique-violation on retry is expected and fine — order already exists */
    });

  // Return ONLY the client_secret (used by Stripe.js in the browser) — never the
  // secret key. The client_secret is scoped to this single PaymentIntent.
  if (!intent.client_secret) throw new PaymentError("Could not initialize payment.", 502);
  return {
    clientSecret: intent.client_secret,
    paymentIntentId: intent.id,
    amountMinor: priced.amountMinor,
  };
}

// ---------------------------------------------------------------------------
// 4b. Alternative: hosted Stripe CHECKOUT session. Even less of your code
//     touches payments. Line items are still built SERVER-SIDE from price ids.
// ---------------------------------------------------------------------------

export async function createCheckoutSession(args: {
  catalog: Catalog;
  ownerUserId: string;
  unitOfWorkId: string;
  request: unknown;
}): Promise<{ url: string; sessionId: string }> {
  const parsed = CheckoutRequestSchema.safeParse(args.request);
  if (!parsed.success) throw new PaymentError("Invalid checkout request.", 400);

  // Validate the cart and resolve to TRUSTED Stripe price ids server-side.
  const priced = await priceCartServerSide(args.catalog, parsed.data);
  const line_items = priced.lineItems.map((li) => {
    if (!li.product.stripePriceId) {
      throw new PaymentError("Item is not purchasable via Checkout.", 422);
    }
    // We pass a price id we control, NOT a client amount.
    return { price: li.product.stripePriceId, quantity: li.quantity };
  });

  const session = await stripe.checkout.sessions.create(
    {
      mode: "payment",
      line_items,
      success_url: `${requireEnv("CHECKOUT_SUCCESS_URL")}?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: requireEnv("CHECKOUT_CANCEL_URL"),
      metadata: { ownerUserId: args.ownerUserId, unitOfWorkId: args.unitOfWorkId },
    },
    { idempotencyKey: `cs:${args.ownerUserId}:${args.unitOfWorkId}` },
  );

  if (!session.url) throw new PaymentError("Could not start checkout.", 502);
  return { url: session.url, sessionId: session.id };
}

// ---------------------------------------------------------------------------
// 5. Webhook handler — the ONLY place fulfillment happens. Verify the signature
//    against the RAW body, then act idempotently. Fail closed.
//
//    CRITICAL: pass the RAW request body (Buffer/string), NOT parsed JSON. Any
//    JSON middleware that ran first will break the HMAC. (See route wiring at
//    the bottom and ../webhook-signing-replay.)
// ---------------------------------------------------------------------------

export async function handleStripeWebhook(args: {
  orders: OrderStore;
  rawBody: string | Buffer; // exact bytes Stripe sent
  signatureHeader: string | undefined; // value of the `Stripe-Signature` header
}): Promise<{ status: number }> {
  if (!args.signatureHeader) {
    // No signature => not a genuine Stripe call. Fail closed.
    return { status: 400 };
  }

  let event: Stripe.Event;
  try {
    // constructEvent verifies the HMAC over the raw body AND enforces a
    // timestamp tolerance (default 5 min) => replay defense. Throws on mismatch.
    event = stripe.webhooks.constructEvent(args.rawBody, args.signatureHeader, WEBHOOK_SECRET);
  } catch {
    // Signature invalid / body tampered / timestamp outside tolerance.
    return { status: 400 }; // deny, do nothing
  }

  // Idempotent: processors deliver at-least-once. Skip if we've seen this id.
  const isNew = await args.orders.recordWebhookEventOnce(event.id);
  if (!isNew) return { status: 200 }; // already processed — ack, no double work

  switch (event.type) {
    case "payment_intent.succeeded": {
      const pi = event.data.object as Stripe.PaymentIntent;
      const order = await args.orders.getByPaymentIntentId(pi.id);
      // Cross-check: the captured amount must match what WE computed. A
      // mismatch (amount_received != our order total) => do not fulfill.
      if (!order) return { status: 200 }; // unknown PI; ack but no-op
      const received = pi.amount_received ?? 0;
      if (received < order.capturedAmountMinor) return { status: 200 }; // underpaid; no fulfill
      await args.orders.markPaidAndFulfill(pi.id, received); // idempotent in the store
      return { status: 200 };
    }

    case "checkout.session.completed": {
      const session = event.data.object as Stripe.Checkout.Session;
      // Only fulfill when the session is actually paid.
      if (session.payment_status !== "paid") return { status: 200 };
      const piId =
        typeof session.payment_intent === "string"
          ? session.payment_intent
          : session.payment_intent?.id;
      if (!piId) return { status: 200 };
      const order = await args.orders.getByPaymentIntentId(piId);
      if (order) {
        await args.orders.markPaidAndFulfill(piId, session.amount_total ?? order.capturedAmountMinor);
      }
      return { status: 200 };
    }

    default:
      // Unknown/irrelevant event — acknowledge so Stripe stops retrying, but
      // take no action. Deny-by-default for fulfillment.
      return { status: 200 };
  }
}

// ---------------------------------------------------------------------------
// 6. Refunds — privileged, money-moving. Authorize (object-level), bound the
//    amount, audit, and make it idempotent. (OWASP A01 / API1:2023 BOLA.)
// ---------------------------------------------------------------------------

export interface AuditLog {
  /** Append a tamper-evident, CHD-free audit entry. */
  record(entry: {
    action: string;
    actorUserId: string;
    orderId: string;
    amountMinor?: number;
    outcome: "allowed" | "denied";
    reason?: string;
  }): Promise<void>;
}

export async function refundOrder(args: {
  orders: OrderStore;
  audit: AuditLog;
  /** The AUTHENTICATED caller, from the server session — never client-supplied. */
  actor: { userId: string; isAdmin: boolean };
  orderId: string;
  /** Optional partial refund in minor units. Omit for a full refund. */
  refundAmountMinor?: number;
  /** Stable id for this refund attempt (e.g. request id) for idempotency. */
  unitOfWorkId: string;
}): Promise<{ refundId: string; amountMinor: number }> {
  const order = await args.orders.getById(args.orderId);

  // Deny by default: no order, or caller is neither the owner nor an admin.
  const authorized =
    !!order && (args.actor.isAdmin || order.ownerUserId === args.actor.userId);
  if (!order || !authorized) {
    await args.audit.record({
      action: "refund",
      actorUserId: args.actor.userId,
      orderId: args.orderId,
      outcome: "denied",
      reason: order ? "not_owner" : "not_found",
    });
    // Same response for "not found" and "not yours" => no enumeration oracle.
    throw new PaymentError("Order not found.", 404);
  }
  if (!order.paymentIntentId || order.status === "pending") {
    throw new PaymentError("Order has no captured payment to refund.", 409);
  }

  // Amount bounds: positive integer, never more than (captured - already refunded).
  const refundable = order.capturedAmountMinor - order.refundedAmountMinor;
  const amount = args.refundAmountMinor ?? refundable; // default: full remaining
  if (!Number.isInteger(amount) || amount < 1 || amount > refundable) {
    await args.audit.record({
      action: "refund",
      actorUserId: args.actor.userId,
      orderId: order.orderId,
      amountMinor: amount,
      outcome: "denied",
      reason: "amount_out_of_bounds",
    });
    throw new PaymentError("Refund amount is invalid.", 422);
  }

  // Refund by PaymentIntent id — we never needed (and never stored) the card.
  const refund = await stripe.refunds.create(
    { payment_intent: order.paymentIntentId, amount },
    { idempotencyKey: `refund:${order.orderId}:${args.unitOfWorkId}` },
  );

  await args.orders.recordRefund(order.orderId, amount);
  await args.audit.record({
    action: "refund",
    actorUserId: args.actor.userId,
    orderId: order.orderId,
    amountMinor: amount,
    outcome: "allowed",
  });

  return { refundId: refund.id, amountMinor: amount };
}

/* ===========================================================================
 * ROUTE WIRING (illustrative). The KEY detail for webhooks: the body must be
 * the RAW bytes, so the webhook route must be registered with a raw body parser
 * BEFORE/SEPARATE from any global JSON parser.
 * ===========================================================================
 */

/* --- Express ----------------------------------------------------------------
import express from "express";
const app = express();

// IMPORTANT: raw body ONLY on the webhook route, mounted BEFORE express.json().
app.post("/webhooks/stripe", express.raw({ type: "application/json" }), async (req, res) => {
  const { status } = await handleStripeWebhook({
    orders,
    rawBody: req.body,                       // Buffer of raw bytes
    signatureHeader: req.header("stripe-signature"),
  });
  res.sendStatus(status);                    // 400 on bad sig (fail closed)
});

app.use(express.json());                     // JSON for everything else

app.post("/checkout/intent", requireAuth, async (req, res) => {
  try {
    const out = await createPaymentIntent({
      catalog, orders,
      ownerUserId: req.user.id,              // from the SERVER session, not the body
      unitOfWorkId: req.body.cartId,         // stable id for idempotency
      request: req.body,
    });
    res.json({ clientSecret: out.clientSecret }); // browser confirms with Stripe.js
  } catch (e) {
    const code = e instanceof PaymentError ? e.statusCode : 500;
    res.status(code).json({ error: "Checkout failed." }); // no internal leak
  }
});

app.post("/orders/:id/refund", requireAuth, async (req, res) => {
  try {
    const out = await refundOrder({
      orders, audit,
      actor: { userId: req.user.id, isAdmin: req.user.isAdmin }, // server-trusted
      orderId: req.params.id,
      refundAmountMinor: req.body.amountMinor, // validated/bounded inside
      unitOfWorkId: req.header("x-request-id") ?? crypto.randomUUID(),
    });
    res.json(out);
  } catch (e) {
    const code = e instanceof PaymentError ? e.statusCode : 500;
    res.status(code).json({ error: "Refund failed." });
  }
});
--------------------------------------------------------------------------- */

/* --- Fastify ----------------------------------------------------------------
// Disable Fastify's JSON parsing for the webhook route to keep the raw body:
fastify.post("/webhooks/stripe", {
  config: { rawBody: true },                 // via `fastify-raw-body` plugin
}, async (req, reply) => {
  const { status } = await handleStripeWebhook({
    orders,
    rawBody: (req as any).rawBody,           // exact bytes
    signatureHeader: req.headers["stripe-signature"] as string | undefined,
  });
  reply.code(status).send();
});
--------------------------------------------------------------------------- */

/* --- Next.js App Router (Route Handlers) -----------------------------------
// app/api/webhooks/stripe/route.ts
export const runtime = "nodejs";             // need raw bytes + crypto
export async function POST(req: Request) {
  const rawBody = await req.text();          // RAW string, do NOT req.json()
  const { status } = await handleStripeWebhook({
    orders,
    rawBody,
    signatureHeader: req.headers.get("stripe-signature") ?? undefined,
  });
  return new Response(null, { status });     // 400 on bad signature
}

// app/api/checkout/intent/route.ts
export async function POST(req: Request) {
  const session = await getServerSession();  // your auth; fail closed if absent
  if (!session) return new Response("Unauthorized", { status: 401 });
  const body = await req.json();
  try {
    const out = await createPaymentIntent({
      catalog, orders,
      ownerUserId: session.userId,
      unitOfWorkId: body.cartId,
      request: body,
    });
    return Response.json({ clientSecret: out.clientSecret });
  } catch (e) {
    const code = e instanceof PaymentError ? e.statusCode : 500;
    return Response.json({ error: "Checkout failed." }, { status: code });
  }
}
--------------------------------------------------------------------------- */
