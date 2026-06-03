/**
 * stripe-billing-webhook.ts — saltycodestudio-fort / examples/saas-multitenant
 * =============================================================================
 * Hardened Stripe BILLING webhook for the multi-tenant SaaS backend. This is the
 * ONLY place tenant entitlements (plan, seats, status, feature flags) change.
 * It composes three patterns:
 *   - `webhook-signing-replay` : verify the signature over the RAW body + a
 *     timestamp tolerance + event-id idempotency (forgery & replay defense).
 *   - `payments-pci-ecom`      : server-side price truth, SAQ-A scope, restricted
 *     keys, secrets from the environment only.
 *   - `idempotency-concurrency`: at-least-once delivery + replay both handled by a
 *     UNIQUE event-id constraint; entitlement application is idempotent.
 *
 * Why entitlements change ONLY on a verified webhook (architecture.md §5):
 *   The browser success redirect is fully client-controlled. Granting a plan/seat
 *   change on it = "free upgrade" via a crafted GET. Entitlements are granted only
 *   on a signature-verified `customer.subscription.*` / `invoice.*` event.
 *
 * Security philosophy enforced here (PRINCIPLES.md):
 *   - Fail closed            : missing/invalid signature, timestamp outside the
 *                              tolerance, or any verification failure => 400, NO
 *                              entitlement change.
 *   - Validate at trust boundary : verify the HMAC over the EXACT raw bytes BEFORE
 *                              parsing into the domain model.
 *   - Never trust client input : the tenant is mapped from the Stripe
 *                              customer/subscription id WE stored, not from a
 *                              client-influenced field; downgrades fail closed to
 *                              the locked/free tier.
 *   - Least privilege        : STRIPE_SECRET_KEY (prefer a restricted rk_...) and
 *                              STRIPE_WEBHOOK_SECRET come from env; the browser only
 *                              ever sees the publishable key. No hardcoded secrets.
 *   - Defense in depth        : idempotent by event.id (UNIQUE constraint) AND
 *                              entitlement writes are idempotent AND transactional.
 *
 * OWASP: API2:2023 (the signature IS the auth); API8:2023 (security
 *        misconfiguration); A08:2021 (Software & Data Integrity Failures);
 *        A04:2021 (Insecure Design — server-side price/entitlement truth).
 *
 * Dependencies (vetted): npm i stripe
 *
 * Config from the ENVIRONMENT — NO secrets in source:
 *   STRIPE_SECRET_KEY=sk_live_...     (prefer a restricted rk_live_...)  server-only
 *   STRIPE_WEBHOOK_SECRET=whsec_...                                      server-only
 *   STRIPE_PUBLISHABLE_KEY=pk_live_...   (sent to the browser; not secret)
 *
 * NOTE: Hardened, not unhackable. Confirm your actual PCI SAQ level with your
 * acquirer; keep webhook monitoring + reconciliation (architecture.md §5/§11).
 * -----------------------------------------------------------------------------
 */

import Stripe from "stripe";

/* =============================================================================
 * 0. Config — fail closed at boot if a required secret is missing. No defaults,
 *    no hardcoding. The publishable key is the ONLY value that may reach a client.
 * ========================================================================== */

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.trim() === "") {
    // Never start the billing service with a missing secret. Fail closed.
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return v;
}

export const stripe = new Stripe(requireEnv("STRIPE_SECRET_KEY"), {
  // Pin the API version so processor-side changes can't silently shift behavior.
  apiVersion: "2024-06-20",
  maxNetworkRetries: 2,
  typescript: true,
});

const WEBHOOK_SECRET = requireEnv("STRIPE_WEBHOOK_SECRET");

/* =============================================================================
 * 1. Entitlement model + the store (YOUR data layer; parameterized queries only)
 * -----------------------------------------------------------------------------
 * Entitlements are the product gates derived from billing. They are tenant-scoped
 * and live in your DB. The store is the ONLY writer of entitlements, and every
 * write is idempotent so out-of-order / duplicate webhooks converge correctly.
 * ========================================================================== */

export type PlanTier = "free" | "pro" | "enterprise";

export interface Entitlements {
  tenantId: string;
  plan: PlanTier;
  seats: number;
  /** Mirrors the Stripe subscription status that drives access. */
  status: "active" | "trialing" | "past_due" | "canceled" | "unpaid";
  /** Monotonic guard: ignore events older than what we've already applied. */
  currentPeriodEnd: number; // unix seconds; from the subscription
}

export interface BillingStore {
  /**
   * Map a Stripe customer id -> our tenant id, using the binding WE stored when we
   * created the customer/subscription. The tenant is NEVER taken from a
   * client-influenced field. Returns null if unknown (then we ack + no-op).
   */
  getTenantIdByStripeCustomerId(customerId: string): Promise<string | null>;

  /**
   * Idempotency gate for webhook events. Returns true ONLY if `eventId` was newly
   * recorded. MUST be backed by a UNIQUE constraint (e.g. a processed_webhook_events
   * table with PRIMARY KEY (event_id)) — not just an in-memory set — so it survives
   * restarts and concurrent delivery. (idempotency-concurrency pattern.)
   */
  recordWebhookEventOnce(eventId: string): Promise<boolean>;

  /**
   * Apply entitlements for a tenant, IDEMPOTENTLY and transactionally. Implement
   * as an UPSERT that ONLY writes when the incoming `currentPeriodEnd` is >= the
   * stored one (monotonic guard) so an out-of-order older event can't clobber a
   * newer state. All SQL parameterized.
   */
  applyEntitlements(next: Entitlements): Promise<void>;

  /** Append a tenant-tagged billing audit entry (logging-audit-monitoring). */
  recordAudit(entry: {
    tenantId: string | null;
    action: string;
    stripeEventId: string;
    stripeObjectId: string;
    outcome: "applied" | "ignored" | "rejected";
    reason?: string;
  }): Promise<void>;
}

/* =============================================================================
 * 2. Map a Stripe Price id -> our PlanTier + seat count.
 * -----------------------------------------------------------------------------
 * Price ids are OUR server-controlled identifiers (the client never names a price
 * or plan — server-side truth). Configure the mapping from the environment, not
 * hardcoded, so test/live ids differ without code changes. An unknown price id
 * fails closed (treated as the free/locked tier — never silently "enterprise").
 * ========================================================================== */

interface PlanDef {
  plan: PlanTier;
  /** Seats included at this price (override per-seat plans via quantity below). */
  baseSeats: number;
}

/**
 * Build the price->plan map from env JSON, e.g.
 *   STRIPE_PRICE_MAP='{"price_pro":{"plan":"pro","baseSeats":5},
 *                      "price_ent":{"plan":"enterprise","baseSeats":50}}'
 * Parsed once at boot; validated; unknown ids resolve to the locked tier.
 */
function loadPlanMap(): Readonly<Record<string, PlanDef>> {
  const raw = process.env.STRIPE_PRICE_MAP;
  if (!raw) throw new Error("Missing required environment variable: STRIPE_PRICE_MAP");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("STRIPE_PRICE_MAP is not valid JSON");
  }
  if (parsed === null || typeof parsed !== "object") {
    throw new Error("STRIPE_PRICE_MAP must be an object");
  }
  const out: Record<string, PlanDef> = {};
  for (const [priceId, def] of Object.entries(parsed as Record<string, unknown>)) {
    const d = def as { plan?: unknown; baseSeats?: unknown };
    const plan = d.plan;
    if (plan !== "pro" && plan !== "enterprise" && plan !== "free") {
      throw new Error(`STRIPE_PRICE_MAP: invalid plan for ${priceId}`);
    }
    const baseSeats = Number(d.baseSeats);
    if (!Number.isInteger(baseSeats) || baseSeats < 0) {
      throw new Error(`STRIPE_PRICE_MAP: invalid baseSeats for ${priceId}`);
    }
    out[priceId] = { plan, baseSeats };
  }
  return Object.freeze(out);
}

const PLAN_MAP = loadPlanMap();

/** Resolve a subscription's plan+seats from its first active item. Fails closed. */
function entitlementsFromSubscription(
  tenantId: string,
  sub: Stripe.Subscription,
): Entitlements {
  const item = sub.items?.data?.[0];
  const priceId = item?.price?.id;
  const def = priceId ? PLAN_MAP[priceId] : undefined;

  // Unknown/missing price OR a non-active status => LOCK to the free tier
  // (deny by default; never silently grant a paid plan).
  const grantsAccess = sub.status === "active" || sub.status === "trialing";
  if (!def || !grantsAccess) {
    return {
      tenantId,
      plan: "free",
      seats: 0,
      status: normalizeStatus(sub.status),
      currentPeriodEnd: sub.current_period_end ?? 0,
    };
  }

  // Per-seat plans set quantity; otherwise the plan's base seat count applies.
  const qty = typeof item?.quantity === "number" && item.quantity > 0 ? item.quantity : 1;
  const seats = def.baseSeats > 0 ? def.baseSeats : qty;

  return {
    tenantId,
    plan: def.plan,
    seats,
    status: normalizeStatus(sub.status),
    currentPeriodEnd: sub.current_period_end ?? 0,
  };
}

function normalizeStatus(s: Stripe.Subscription.Status): Entitlements["status"] {
  switch (s) {
    case "active":
    case "trialing":
    case "past_due":
    case "canceled":
    case "unpaid":
      return s;
    // incomplete / incomplete_expired / paused => treat as no access (fail closed).
    default:
      return "canceled";
  }
}

/* =============================================================================
 * 3. THE WEBHOOK HANDLER — verify raw body, dedupe by event id, apply idempotently
 * -----------------------------------------------------------------------------
 * CRITICAL: pass the RAW request body (Buffer/string), NOT parsed JSON. Any JSON
 * middleware that ran first will alter the bytes and BREAK the HMAC. See the route
 * wiring at the bottom and the webhook-signing-replay pattern.
 * ========================================================================== */

export async function handleStripeBillingWebhook(args: {
  store: BillingStore;
  rawBody: string | Buffer; // exact bytes Stripe sent
  signatureHeader: string | undefined; // value of the `Stripe-Signature` header
}): Promise<{ status: number }> {
  // No signature => not a genuine Stripe call. Fail closed, do nothing.
  if (!args.signatureHeader) return { status: 400 };

  let event: Stripe.Event;
  try {
    // constructEvent verifies the HMAC over the RAW body AND enforces a timestamp
    // tolerance (default 5 min) => forgery + replay defense. Throws on any mismatch.
    event = stripe.webhooks.constructEvent(args.rawBody, args.signatureHeader, WEBHOOK_SECRET);
  } catch {
    // Invalid signature / tampered body / timestamp outside tolerance => deny.
    return { status: 400 };
  }

  // Idempotency: processors deliver at-least-once, and replay is the attack. If
  // we've already recorded this event id, ack with 200 and do NO work.
  const isNew = await args.store.recordWebhookEventOnce(event.id);
  if (!isNew) return { status: 200 };

  try {
    switch (event.type) {
      case "customer.subscription.created":
      case "customer.subscription.updated":
      case "customer.subscription.deleted": {
        const sub = event.data.object as Stripe.Subscription;
        const customerId = asCustomerId(sub.customer);
        const tenantId = customerId
          ? await args.store.getTenantIdByStripeCustomerId(customerId)
          : null;
        if (!tenantId) {
          // Unknown customer mapping => ack but no-op (don't guess a tenant).
          await args.store.recordAudit({
            tenantId: null, action: event.type, stripeEventId: event.id,
            stripeObjectId: sub.id, outcome: "ignored", reason: "unknown_customer",
          });
          return { status: 200 };
        }

        // Defense in depth: re-fetch the subscription from Stripe for the
        // authoritative current state (events may arrive out of order). The
        // monotonic guard in applyEntitlements rejects stale updates.
        const fresh = await stripe.subscriptions.retrieve(sub.id);
        const next = entitlementsFromSubscription(tenantId, fresh);
        await args.store.applyEntitlements(next); // idempotent + monotonic + scoped

        await args.store.recordAudit({
          tenantId, action: event.type, stripeEventId: event.id,
          stripeObjectId: sub.id, outcome: "applied",
          reason: `plan=${next.plan} seats=${next.seats} status=${next.status}`,
        });
        return { status: 200 };
      }

      case "invoice.payment_failed": {
        // Dunning signal. Reflect past_due but DON'T immediately revoke — Stripe's
        // retry/grace logic drives the eventual subscription.updated. We record it.
        const invoice = event.data.object as Stripe.Invoice;
        const customerId = asCustomerId(invoice.customer);
        const tenantId = customerId
          ? await args.store.getTenantIdByStripeCustomerId(customerId)
          : null;
        await args.store.recordAudit({
          tenantId, action: event.type, stripeEventId: event.id,
          stripeObjectId: invoice.id, outcome: tenantId ? "applied" : "ignored",
          reason: "payment_failed",
        });
        return { status: 200 };
      }

      case "invoice.paid": {
        // The authoritative entitlement change still comes from subscription.updated;
        // we just record the successful payment for the audit/billing trail.
        const invoice = event.data.object as Stripe.Invoice;
        const customerId = asCustomerId(invoice.customer);
        const tenantId = customerId
          ? await args.store.getTenantIdByStripeCustomerId(customerId)
          : null;
        await args.store.recordAudit({
          tenantId, action: event.type, stripeEventId: event.id,
          stripeObjectId: invoice.id, outcome: tenantId ? "applied" : "ignored",
          reason: "invoice_paid",
        });
        return { status: 200 };
      }

      default:
        // Unknown/irrelevant event: ack so Stripe stops retrying, take NO action.
        // Deny-by-default for entitlement changes.
        return { status: 200 };
    }
  } catch (err) {
    // A transient failure applying entitlements: return 500 so Stripe RETRIES.
    // The event id was recorded, but a robust store records it in the SAME
    // transaction as the entitlement write (so a rollback un-records it and the
    // retry can succeed). Surface nothing sensitive to the caller.
    await args.store.recordAudit({
      tenantId: null, action: event.type, stripeEventId: event.id,
      stripeObjectId: "unknown", outcome: "rejected",
      reason: err instanceof Error ? err.name : "error",
    });
    return { status: 500 };
  }
}

/** Stripe `customer` may be a string id, an expanded object, or deleted. */
function asCustomerId(
  customer: string | Stripe.Customer | Stripe.DeletedCustomer | null,
): string | null {
  if (!customer) return null;
  return typeof customer === "string" ? customer : customer.id;
}

/* ===========================================================================
 * 4. ROUTE WIRING (illustrative). The KEY detail: the webhook body must be the
 *    RAW bytes, so the webhook route uses a raw body parser, mounted BEFORE /
 *    SEPARATE from any global JSON parser.
 * ===========================================================================
 */

/* --- Express ----------------------------------------------------------------
import express from "express";
const app = express();

// IMPORTANT: raw body ONLY on the webhook route, mounted BEFORE express.json().
app.post("/webhooks/stripe", express.raw({ type: "application/json" }), async (req, res) => {
  const { status } = await handleStripeBillingWebhook({
    store,
    rawBody: req.body,                          // Buffer of raw bytes
    signatureHeader: req.header("stripe-signature"),
  });
  res.sendStatus(status);                       // 400 on bad sig (fail closed)
});

app.use(express.json());                        // JSON for every other route
--------------------------------------------------------------------------- */

/* --- Fastify ----------------------------------------------------------------
// Keep the raw body for the webhook route via the `fastify-raw-body` plugin.
fastify.post("/webhooks/stripe", { config: { rawBody: true } }, async (req, reply) => {
  const { status } = await handleStripeBillingWebhook({
    store,
    rawBody: (req as any).rawBody,              // exact bytes
    signatureHeader: req.headers["stripe-signature"] as string | undefined,
  });
  reply.code(status).send();
});
--------------------------------------------------------------------------- */

/* --- Next.js App Router (Route Handler) ------------------------------------
// app/api/webhooks/stripe/route.ts
export const runtime = "nodejs";                // need raw bytes + node crypto
export async function POST(req: Request) {
  const rawBody = await req.text();             // RAW string — do NOT req.json()
  const { status } = await handleStripeBillingWebhook({
    store,
    rawBody,
    signatureHeader: req.headers.get("stripe-signature") ?? undefined,
  });
  return new Response(null, { status });        // 400 on bad signature
}
--------------------------------------------------------------------------- */
