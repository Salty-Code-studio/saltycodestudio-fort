# Blueprint: E-commerce Backend

> **Part of [saltycodestudio-fort](../../README.md).** A reference architecture
> for a hardened e-commerce backend: catalog, cart, checkout, payments, orders,
> and inventory. It shows how the repo's [patterns](../../patterns/) and
> [principles](../../PRINCIPLES.md) compose into one money-moving system.
>
> **This blueprint raises the bar. It is hardened best-practice, not a
> guarantee.** No e-commerce system is "unhackable." Pair it with the
> program-level work in the repo [`README.md`](../../README.md) — threat
> modeling, independent review, pentesting, dependency/supply-chain scanning,
> monitoring, and an actual SAQ/QSA conversation with your acquirer. The
> [E-commerce & Payments checklist](../../checklists/ecommerce-security.md) is
> the release gate for a system like this; the
> [OWASP Top 10](https://owasp.org/Top10/) is the lens.

---

## 1. What we are building (and the one rule that drives the design)

A backend for an online store. A shopper browses a **catalog**, builds a
**cart**, runs **checkout**, pays via **Stripe**, and an **order** is created and
**fulfilled**; **inventory** is debited without overselling.

The single rule that drives every decision below:

> **The server is the source of truth for money and entitlement. The client
> sends *intent* — which items, which quantities, which coupon *code*. The
> server decides what it costs, whether stock exists, whether payment really
> happened, and whether the caller may act on the order. Nothing the client
> sends about price, total, currency, discount amount, stock, or paid-status is
> ever trusted.**

This is the
[never-trust-client-input](../../PRINCIPLES.md#1-security-philosophy) and
[validate-at-trust-boundaries](../../PRINCIPLES.md#3-trust-boundaries)
principles applied to commerce. It maps to
[OWASP A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
and [A08:2021 Software & Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/).

---

## 2. System map & trust boundaries

```text
                    ┌──────────────────────────────────────────────── trust boundary
   (untrusted)      │                    (your servers — trusted)
                    │
  ┌───────────┐     │   ┌──────────┐    ┌──────────┐    ┌─────────────┐
  │  Browser  │─────┼──▶│   API    │───▶│  Domain  │───▶│  Postgres   │
  │  / app    │ TLS │   │  (edge)  │    │ services │    │ (catalog,   │
  └─────┬─────┘     │   └────┬─────┘    └────┬─────┘    │ cart, order,│
        │           │        │ validate      │ authz    │ inventory)  │
        │ card data │        │ rate-limit    │ tx       └─────────────┘
        │ (NEVER    │        │ authn         │
        │  to us)   │        │               │
        ▼           │        │               ▼ create PaymentIntent (server amount)
  ┌───────────┐     │        │          ┌──────────┐
  │  Stripe   │◀────┼────────┼──────────│  Stripe  │   (Idempotency-Key)
  │  hosted   │     │        │          │   SDK    │
  │  fields   │     │        │          └────┬─────┘
  └─────┬─────┘     │        │               │
        │           │        ▼               ▼
        │  signed    ┌──────────────────────────────┐
        └───────────▶│  POST /webhooks/stripe       │  verify signature on RAW body,
           webhook   │  (raw body, fail-closed)     │  idempotent, re-fetch state,
                     └──────────────────────────────┘  then fulfill
```

Four trust boundaries cross a privilege gradient — each is a place to validate,
authenticate, authorize, and **fail closed**
([PRINCIPLES §3](../../PRINCIPLES.md#3-trust-boundaries)):

1. **Browser → API.** Hostile by default. Everything is allow-list validated
   ([input-validation](../../patterns/input-validation/)), authenticated, and
   rate-limited ([rate-limiting](../../patterns/rate-limiting/)) here.
2. **API → domain → Postgres.** Authorization is re-checked server-side from the
   session/JWT, never from the body. All access is parameterized
   ([injection-prevention](../../patterns/injection-prevention/)) and
   tenant/owner-scoped ([api-bola-idor-mass-assignment](../../patterns/api-bola-idor-mass-assignment/)).
3. **Server → Stripe.** Card data never reaches us; we send a **server-computed**
   amount with a stable `Idempotency-Key`
   ([payments-pci-ecom](../../patterns/payments-pci-ecom/),
   [idempotency-concurrency](../../patterns/idempotency-concurrency/)).
4. **Stripe webhook → server.** An unauthenticated public endpoint until the
   signature is proven over the **raw body**
   ([webhook-signing-replay](../../patterns/webhook-signing-replay/)).

---

## 3. Threat model (STRIDE)

Run a [STRIDE](../../PRINCIPLES.md#2-stride--threat-model-overview) pass over the
data flows above. The high-value, repeatedly-exploited threats for a store:

| # | Threat | STRIDE | Where | Control (and pattern) | OWASP |
|---|--------|--------|-------|-----------------------|-------|
| 1 | **Price / total tampering** — client edits cart JSON or a hidden `amount` so a $999 item charges $0.01 | Tampering | Browser → API | Server recomputes the total from the DB catalog in integer cents; client never names a price. [`payments-pci-ecom`](../../patterns/payments-pci-ecom/), [`input-validation`](../../patterns/input-validation/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/) |
| 2 | **Cardholder-data exposure / Magecart** — skimmer reads the card field, or the backend logs/stores a PAN | Info disclosure | Browser, server logs | Tokenize in Stripe's hosted iframe → SAQ-A; backend sees only tokens; strict CSP + SRI; PAN/CVV redaction in logs. [`payments-pci-ecom`](../../patterns/payments-pci-ecom/), [`secure-headers-csp`](../../patterns/secure-headers-csp/), [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/) | [A02](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/); PCI DSS Req 3, 6.4.3 |
| 3 | **Fulfillment without payment** — attacker hits the success URL / fakes "I paid" and gets the goods | Spoofing / Tampering | Browser → API | Fulfillment is driven only by a **signature-verified webhook**; the success redirect grants nothing. [`payments-pci-ecom`](../../patterns/payments-pci-ecom/), [`webhook-signing-replay`](../../patterns/webhook-signing-replay/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/); [A08](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/) |
| 4 | **Webhook forgery / replay** — unsigned or replayed `payment_intent.succeeded` flips an order to paid | Spoofing / Tampering | Webhook → server | Verify HMAC + timestamp tolerance over the **raw body**; record processed `event.id` (idempotent). [`webhook-signing-replay`](../../patterns/webhook-signing-replay/) | [A08](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/) |
| 5 | **Double-charge / double-fulfill on retry** — a retry creates two PaymentIntents / two orders | Tampering (Insecure Design) | Browser → API, webhook | Stable `Idempotency-Key` derived from the unit of work + unique DB constraint on `payment_intent_id`. [`idempotency-concurrency`](../../patterns/idempotency-concurrency/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/); CWE-837 |
| 6 | **Refund / order abuse (BOLA / IDOR)** — refund *another* user's order, or refund more than captured | Elevation / Tampering | API → domain | Object-level authz scoped to the owner; amount bounds; audit log. [`api-bola-idor-mass-assignment`](../../patterns/api-bola-idor-mass-assignment/), [`authz-rbac-abac`](../../patterns/authz-rbac-abac/) | [A01](https://owasp.org/Top10/A01_2021-Broken_Access_Control/); [API1:2023 BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) |
| 7 | **Inventory oversell race** — two checkouts buy the same last unit (TOCTOU) | Tampering (Insecure Design) | Domain → DB | Atomic conditional `UPDATE … WHERE stock >= qty`; `CHECK (stock >= 0)`; reservations with TTL. [`idempotency-concurrency`](../../patterns/idempotency-concurrency/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/); CWE-362/367 |
| 8 | **Currency / rounding / negative-quantity tricks** — `quantity: -1`, mismatched currency, float rounding | Tampering | Browser → API | Integer minor units only; pinned currency; quantity is a positive bounded integer. [`input-validation`](../../patterns/input-validation/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/) |
| 9 | **Coupon / discount abuse** — stacking, expired, reused-past-limit, applied to ineligible items | Tampering | Domain | Server validates code: active window, usage + per-customer limits, min spend, eligibility, stacking rules; amount derived server-side. | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/) |
| 10 | **Account takeover → saved tokens/addresses** | Spoofing / Elevation | Auth, API | Argon2id hashing, MFA/re-auth on sensitive actions, session rotation, generic auth errors, per-object authz. [`password-hashing`](../../patterns/password-hashing/), [`authn-session`](../../patterns/authn-session/), [`account-security`](../../patterns/account-security/) | [A07](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/); [A01](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| 11 | **Card-testing / payment-attempt abuse** — bots fire many small auths to validate stolen cards | DoS / abuse | Browser → API | Rate-limit per IP/email/card-fingerprint/BIN; Stripe Radar + 3-D Secure/SCA; alert on bursts. [`rate-limiting`](../../patterns/rate-limiting/) | [A04](https://owasp.org/Top10/A04_2021-Insecure_Design/); [API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/) |
| 12 | **Mass assignment** — client sets `isAdmin`, `price`, `status`, `userId` via the request body | Tampering / Elevation | Browser → API | Allow-list DTOs; bind only whitelisted fields; server owns `price`, `status`, ownership. [`api-bola-idor-mass-assignment`](../../patterns/api-bola-idor-mass-assignment/), [`input-validation`](../../patterns/input-validation/) | [A01](https://owasp.org/Top10/A01_2021-Broken_Access_Control/); [A08](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/) |

**Why it matters:** threats 1, 3, 5, 7, 9 are *direct financial loss* (theft at
scale or oversell liability); threat 2 is a *reportable breach* with PCI fines.
These are business-logic flaws — they pass SAST/DAST and land in your ledger, so
they must be designed out, not scanned for.

---

## 4. Data model (the shape that makes the controls enforceable)

Money is stored in **integer minor units** (cents) everywhere — never floats
(threat 8). Ownership and idempotency are enforced by the **database**, not app
logic, so they cannot be forgotten in a code path.

```sql
-- Catalog: the only source of price truth (threat 1).
CREATE TABLE products (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  price_cents  BIGINT NOT NULL CHECK (price_cents >= 0),  -- integer minor units
  currency     TEXT NOT NULL,                              -- pinned per product
  active       BOOLEAN NOT NULL DEFAULT TRUE,
  stock        BIGINT NOT NULL CHECK (stock >= 0)          -- DB is last line vs oversell (threat 7)
);

-- Carts are server-owned; the client references a cart it owns, never raw prices.
CREATE TABLE carts (
  id          UUID PRIMARY KEY,
  user_id     UUID,                 -- nullable for guest carts (session-bound)
  status      TEXT NOT NULL DEFAULT 'open',  -- open | converting | converted
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE cart_items (
  cart_id     UUID NOT NULL REFERENCES carts(id) ON DELETE CASCADE,
  product_id  TEXT NOT NULL REFERENCES products(id),
  quantity    INT  NOT NULL CHECK (quantity > 0 AND quantity <= 100),
  PRIMARY KEY (cart_id, product_id)
);

-- Orders. Money snapshotted server-side at capture; status is a state machine.
CREATE TABLE orders (
  id                 UUID PRIMARY KEY,
  user_id            UUID NOT NULL,                 -- owner; authz scopes on this (threat 6)
  status             TEXT NOT NULL DEFAULT 'pending',  -- pending|paid|fulfilled|cancelled|refunded
  currency           TEXT NOT NULL,
  subtotal_cents     BIGINT NOT NULL CHECK (subtotal_cents >= 0),
  discount_cents     BIGINT NOT NULL DEFAULT 0 CHECK (discount_cents >= 0),
  tax_cents          BIGINT NOT NULL DEFAULT 0 CHECK (tax_cents >= 0),
  total_cents        BIGINT NOT NULL CHECK (total_cents >= 0),
  payment_intent_id  TEXT UNIQUE,                   -- one order per PaymentIntent (threat 5)
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE order_items (
  order_id     UUID NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id   TEXT NOT NULL REFERENCES products(id),
  quantity     INT  NOT NULL CHECK (quantity > 0),
  unit_cents   BIGINT NOT NULL CHECK (unit_cents >= 0),  -- price snapshot at capture
  PRIMARY KEY (order_id, product_id)
);

-- Idempotency ledger for inbound webhooks (threat 4) — at-least-once delivery.
CREATE TABLE processed_webhook_events (
  event_id     TEXT PRIMARY KEY,                    -- unique => replays are no-ops
  type         TEXT NOT NULL,
  received_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Idempotency ledger for outbound checkout attempts (threat 5).
CREATE TABLE checkout_attempts (
  idempotency_key   TEXT PRIMARY KEY,               -- stable per unit of work
  cart_id           UUID NOT NULL,
  payment_intent_id TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Optional: stock reservations with TTL for high-contention drops (threat 7).
CREATE TABLE stock_reservations (
  id          UUID PRIMARY KEY,
  product_id  TEXT NOT NULL REFERENCES products(id),
  cart_id     UUID NOT NULL,
  quantity    INT  NOT NULL CHECK (quantity > 0),
  expires_at  TIMESTAMPTZ NOT NULL
);

-- Append-only audit log for money-moving + auth events (PAN/PII-redacted).
CREATE TABLE audit_log (
  id          BIGSERIAL PRIMARY KEY,
  actor_id    UUID,
  action      TEXT NOT NULL,            -- 'refund.create', 'order.fulfill', ...
  object_id   TEXT,
  detail      JSONB NOT NULL DEFAULT '{}'::jsonb,   -- never store PAN/CVV
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

**Database-as-enforcer** (defense-in-depth,
[PRINCIPLES §6](../../PRINCIPLES.md#6-fail-closed)): `CHECK (stock >= 0)`,
`payment_intent_id UNIQUE`, and `processed_webhook_events.event_id PK` mean that
even if an application path is wrong, the DB rejects oversell, double-orders, and
replays. Least-privilege DB roles back this up: the app role can `SELECT`/`INSERT`
on `audit_log` but never `UPDATE`/`DELETE` it; migrations run as a separate role.

---

## 5. Flows (where each control fires)

### 5.1 Catalog (read)
- Public, cacheable reads. Only `active` products are exposed; `price_cents` is
  read-only output. Parameterized queries only
  ([injection-prevention](../../patterns/injection-prevention/)). Rate-limited to
  blunt scraping ([rate-limiting](../../patterns/rate-limiting/)).

### 5.2 Cart
- The cart is **server-owned state**. The client sends `{productId, quantity}`;
  the server validates the product is `active`, the quantity is a bounded
  positive integer (threat 8), and writes to `cart_items`. **No price ever enters
  the cart from the client** (threat 1). Guest carts are bound to a signed
  session; user carts are scoped by `user_id` (threat 6).

### 5.3 Checkout (create PaymentIntent)
1. Authenticate the caller; resolve the cart they own (deny-by-default — a cart
   id from the body is verified against the session, never trusted; threat 6/12).
2. **Recompute the total server-side** from the catalog in integer cents, pin the
   currency, validate the coupon *code* server-side (threat 9), recompute tax
   from the resolved address — see [`server-pricing.ts`](./code/server-pricing.ts).
3. **Reserve stock** atomically inside a transaction (threat 7) —
   [`inventory-locking.sql`](./code/inventory-locking.sql) /
   [`inventory-locking.ts`](./code/inventory-locking.ts).
4. Create the Stripe **PaymentIntent with the server amount** and a **stable
   `Idempotency-Key`** derived from `(cartId, lineItemsHash)` (threat 5) —
   [`stripe-checkout.ts`](./code/stripe-checkout.ts).
5. Return the `client_secret` to the browser. **Card data goes browser → Stripe**;
   our backend never sees a PAN (threat 2).

> Fulfillment does **not** happen here. The browser confirming the payment is UX
> only. We fulfill on the webhook (threat 3).

### 5.4 Payment confirmation → webhook fulfillment
1. Stripe POSTs to `/webhooks/stripe`. We read the **raw body**, verify the
   signature + timestamp tolerance, and **fail closed** (400, no-op) on any
   failure (threat 3/4) — [`stripe-webhook.ts`](./code/stripe-webhook.ts).
2. Record `event.id` in `processed_webhook_events`; a duplicate is a no-op
   (threat 4).
3. **Re-fetch the PaymentIntent from Stripe** (don't trust the payload's amount),
   verify `amount_received` and `currency` match the order, then create/advance
   the order via an **idempotent state machine** and confirm the reserved stock —
   [`order-state-machine.ts`](./code/order-state-machine.ts).
4. Return `2xx` only after the order is durably persisted; otherwise return `5xx`
   and let Stripe retry.

### 5.5 Refunds
- A privileged, money-moving action: object-level authz (caller owns the order or
  holds an authorized role; threat 6), amount bounded to
  `captured − already_refunded`, idempotent refund call, and an `audit_log` entry
  — never logging card data
  ([authz-rbac-abac](../../patterns/authz-rbac-abac/),
  [logging-audit-monitoring](../../patterns/logging-audit-monitoring/)).

---

## 6. How this blueprint uses the repo's patterns

| Concern in this blueprint | Pattern slug |
|---------------------------|--------------|
| Server-side pricing, tokenization, SAQ-A, refund authz | [`payments-pci-ecom`](../../patterns/payments-pci-ecom/) |
| Signature + timestamp verification on raw body, replay defense | [`webhook-signing-replay`](../../patterns/webhook-signing-replay/) |
| Stable idempotency keys, atomic stock decrement, lost-update / TOCTOU | [`idempotency-concurrency`](../../patterns/idempotency-concurrency/) |
| Allow-list DTO validation at the edge | [`input-validation`](../../patterns/input-validation/) |
| Parameterized queries everywhere | [`injection-prevention`](../../patterns/injection-prevention/) |
| Object-level / owner-scoped access; anti-mass-assignment | [`api-bola-idor-mass-assignment`](../../patterns/api-bola-idor-mass-assignment/) |
| Refund / admin role checks, deny-by-default | [`authz-rbac-abac`](../../patterns/authz-rbac-abac/) |
| Card-testing & scraping defense | [`rate-limiting`](../../patterns/rate-limiting/) |
| Strict CSP + SRI on payment pages (anti-Magecart) | [`secure-headers-csp`](../../patterns/secure-headers-csp/) |
| Secret/restricted Stripe keys, webhook secret from env | [`secrets-management`](../../patterns/secrets-management/) |
| Argon2id, MFA/re-auth on sensitive actions | [`password-hashing`](../../patterns/password-hashing/), [`account-security`](../../patterns/account-security/) |
| Session cookies, rotation on privilege change | [`authn-session`](../../patterns/authn-session/) |
| State-changing-endpoint CSRF / origin checks | [`csrf-protection`](../../patterns/csrf-protection/) |
| Audit log of money-moving events (PAN-redacted) | [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/) |

Build the runnable baseline from a hardened [starter](../../starters/)
(`express-ts`, `fastify-ts`, `nextjs-route-handlers`, or `fastapi`) and graft the
code below on top.

---

## 7. Security posture summary (the seven principles, applied)

- **Defense-in-depth** — server-side pricing *and* an `amount_received`
  cross-check on the webhook *and* a unique `payment_intent_id` constraint; any
  one can fail and the others still hold.
- **Secure-by-default** — orders start `pending` and only a verified webhook
  advances them; the success redirect grants nothing.
- **Least privilege** — restricted Stripe key scoped to this service; DB role
  cannot mutate the audit log; the browser holds only the publishable key.
- **Fail closed** — bad signature, amount mismatch, unknown event, out-of-stock,
  or unauthorized refund → deny / no-op, never "best-effort fulfill"
  ([PRINCIPLES §6](../../PRINCIPLES.md#6-fail-closed)).
- **Validate at trust boundaries** — allow-list DTOs at the edge; re-fetch
  authoritative state from Stripe at the webhook boundary.
- **Never trust client input** — price, total, currency, discount amount, stock,
  and paid-status are all server-derived.
- **Deny by default** — every order/refund query is scoped by the authenticated
  `user_id`; authorization starts from "nothing allowed."

---

## 8. Verify it works (adversarial tests to run)

- **Price-tamper:** submit `amount: 1` / a $0.01 line → server recomputes and
  charges the catalog total (or rejects the mismatch).
- **Negative/zero quantity & currency swap:** `quantity: -1`, `quantity: 0`, a
  foreign `currency` → rejected at validation.
- **Forged success:** hit the success URL with no real payment → nothing
  fulfilled.
- **Webhook forgery/replay:** wrong/missing `Stripe-Signature` → 400, no-op;
  re-deliver a valid event → second delivery is a no-op (event id seen).
- **Double-charge:** fire the same checkout twice with the same idempotency key →
  one PaymentIntent, one order.
- **Oversell:** fire N concurrent checkouts for the last unit → exactly one
  succeeds; the rest get "out of stock"; `stock` never goes negative.
- **Refund BOLA:** refund another user's order id → 403/404; refund more than
  captured → 422.
- **Secret hygiene:** grep the client bundle + repo for the **secret** and
  **webhook** keys → absent. Use the
  [Stripe CLI](https://docs.stripe.com/stripe-cli) (`stripe listen` /
  `stripe trigger`) for the happy path.

---

## 9. Files in this blueprint

- [`architecture.md`](./architecture.md) — this document.
- [`code/server-pricing.ts`](./code/server-pricing.ts) — server-side total
  computation (client sends only ids + quantities + a coupon *code*).
- [`code/inventory-locking.sql`](./code/inventory-locking.sql) — atomic
  conditional stock decrement + non-negative invariant + reservation sweep.
- [`code/inventory-locking.ts`](./code/inventory-locking.ts) — transactional
  reserve/confirm/release in Node, fail-closed.
- [`code/stripe-checkout.ts`](./code/stripe-checkout.ts) — create PaymentIntent
  with the server amount + a stable idempotency key (no card data on the server).
- [`code/stripe-webhook.ts`](./code/stripe-webhook.ts) — raw-body signature
  verification, replay-safe, re-fetch-then-fulfill.
- [`code/order-state-machine.ts`](./code/order-state-machine.ts) — idempotent
  order creation + explicit allowed status transitions + authorized, bounded
  refunds.

> These excerpts are illustrative, production-grade references: read them,
> understand them, adapt the storage/session wiring to your stack. They favor
> clarity and correctness over framework cleverness, use the official `stripe`
> SDK, parameterized queries only, and **fail closed** by default. They are a
> baseline — you still owe this system the audit/pentest/scanning/monitoring
> work from the repo [`README.md`](../../README.md).
