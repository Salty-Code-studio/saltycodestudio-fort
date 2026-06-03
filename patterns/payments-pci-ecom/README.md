# Pattern: Payments & PCI for E-commerce — never touch raw card data

> Accept card payments without your servers ever seeing a PAN. Tokenize in the
> browser (Stripe Elements / Checkout → **PCI SAQ-A**), compute every price and
> total **server-side**, drive fulfillment from **signed webhooks**, make charges
> **idempotent**, and **authorize every refund**.
>
> **Slug:** `payments-pci-ecom` · **Category:** payments / e-commerce
>
> This pattern raises the bar. It is *hardened best practice*, not a guarantee.
> No payment integration is "unhackable." Pair it with the program-level
> disclaimer in the repo [`README.md`](../../README.md) and the
> [E-commerce & Payments checklist](../../checklists/ecommerce-security.md)
> (audits, pentests, dependency scanning, monitoring, and an actual QSA/SAQ
> conversation with your acquirer).

---

## TL;DR

1. **Raw card data never reaches your backend.** The card number, CVC, and expiry
   are entered into the processor's iframe (Stripe Elements / Checkout). You only
   ever handle opaque tokens (`pm_…`, `pi_…`, `cus_…`) and the last-4 + brand for
   display. This keeps you in **PCI DSS SAQ-A** scope.
2. **The server is the source of truth for money.** Never trust a client-sent
   price, total, currency, quantity, or discount. Recompute the amount from your
   catalog/DB at charge time. The client may *name* the items; the **server**
   decides what they cost.
3. **Fulfillment is webhook-driven, not redirect-driven.** Grant access / ship
   goods only when a **signature-verified** `payment_intent.succeeded` /
   `checkout.session.completed` webhook arrives — never on the browser
   "success" redirect, which is forgeable and unreliable.
4. **Charges are idempotent.** Every create-payment call carries an
   `Idempotency-Key` so a retry (double-click, flaky network, load-balancer
   retry) cannot double-charge.
5. **Refunds are authorized and bounded.** Object-level authz on the order,
   amount validated against the captured total, and the action is audit-logged.
6. **Fail closed.** Unverifiable signature, amount mismatch, unknown event,
   unreachable processor → deny / do nothing, never "best-effort" fulfill.

---

## The threat — what can go wrong, and why it matters

A checkout flow crosses several **trust boundaries**: browser → your server,
your server → the payment processor, and the processor's webhook → your server.
Money and goods move across those lines, so each is a target. The classic,
repeatedly-exploited failures:

| # | Threat | What the attacker does | STRIDE | OWASP |
|---|--------|------------------------|--------|-------|
| 1 | **Price / total tampering** | Edits the cart payload, a hidden `amount` field, or the JSON body so a $999 item charges $0.99 (or $0.00). Server trusts the client number. | Tampering | A04 Insecure Design; [API1:2023 BOLA-adjacent](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) |
| 2 | **Cardholder-data exposure / Magecart** | A skimmer script (formjacking) reads the card field, or your backend logs/stores the PAN/CVV — turning any leak into a CHD breach and massive PCI liability. | Info disclosure | A02 Cryptographic Failures; [PCI DSS Req 3 & 6.4.3](https://www.pcisecuritystandards.org/) |
| 3 | **Forged "success" / fulfillment without payment** | Hits your success URL or fakes a webhook with no real, captured payment, and walks away with the goods/access. | Spoofing / Tampering | A04; A08 Software & Data Integrity |
| 4 | **Webhook forgery / replay** | Sends an unsigned or replayed `payment_intent.succeeded` to trigger fulfillment or flip an order to paid. | Spoofing / Tampering | A08; A04; [API security](https://owasp.org/API-Security/) |
| 5 | **Double-charge / double-fulfill on retry** | A retried request creates two PaymentIntents / two orders; the customer is charged twice or you ship twice. | — (Insecure Design) | A04; CWE-837 Multiple uses of a one-time resource |
| 6 | **Refund / order abuse (Broken Object-Level Authz)** | Calls `POST /refunds` for *another* user's order, or refunds more than was captured, or refunds repeatedly. | Elevation / Tampering | A01 Broken Access Control; [API1:2023 BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) |
| 7 | **Currency / rounding / negative-quantity tricks** | Sends `quantity: -1`, a different `currency`, or floats that round in their favor. | Tampering | A04 |

**Why it matters:** these are direct **financial loss** and **regulatory** bugs.
A price-tampering or fulfillment-without-payment flaw is theft at scale. A CHD
exposure (threat 2) is a reportable breach with PCI fines, forensic costs, and
brand damage — which is exactly why the winning move is to *never hold card data
in the first place*.

---

## The secure approach (controls mapped to the threats)

Defense-in-depth: each layer assumes the one in front of it can fail.

### 1. Tokenize in the browser → SAQ-A — *closes threat 2*
Card data is entered into the processor's hosted, PCI-DSS-validated iframe:

- **Stripe Elements / Payment Element** (you keep your own page) or
  **Stripe Checkout** (fully hosted page). In both, the PAN/CVC/expiry go
  **browser → Stripe**; your server only ever receives a token
  (`PaymentMethod` `pm_…`, `PaymentIntent` `pi_…`, `Customer` `cus_…`).
- Store **only** tokens + last-4 + brand + expiry month/year for display. Those
  are **not** cardholder data under PCI scope.
- **Never** store, log, or transmit the full PAN, CVV/CVC, full track data, or
  PIN. CVV must never be persisted after authorization, even encrypted
  ([PCI DSS Req 3.2](https://www.pcisecuritystandards.org/)).
- Set a strict **Content-Security-Policy** (+ Subresource Integrity where you can)
  on payment pages so a compromised third-party script can't skim the form
  (Magecart / formjacking) — [PCI DSS v4.0 Req 6.4.3 & 11.6.1](https://www.pcisecuritystandards.org/).
- Result: you target **SAQ-A** (smallest PCI scope). Hosted fields / full
  redirect keep you there; if your page *includes* processor JS but still owns
  the form you may be in **SAQ A-EP** — confirm with your acquirer.

### 2. Server-side price & total computation — *closes threats 1 & 7*
The amount charged is **derived on the server** from trusted catalog data:

- The client sends only item identifiers and quantities (or, with Checkout, you
  build the `line_items` server-side from price IDs).
- The server **looks up each price from the DB/catalog**, validates quantity
  (integer, `>= 1`, within stock/limits), pins the **currency**, applies only
  **server-validated** discounts, and computes the total in **integer minor
  units** (cents) — never floats. (See [`idempotency-concurrency`](../idempotency-concurrency/)
  for the concurrency angle on stock.)
- The client-proposed total, if any, is treated as a *hint to cross-check*, and a
  mismatch is rejected — never used as the charge amount.

### 3. Webhook-driven fulfillment — *closes threats 3 & 4*
Fulfillment (grant entitlement, mark paid, ship) happens **only** when a
**signature-verified** event arrives from the processor:

- Verify the webhook signature with the processor's library against the **raw
  request body** and your webhook signing secret (`whsec_…` from env). Stripe's
  `constructEvent` enforces both the HMAC signature and a **timestamp tolerance**
  (replay defense). See the [`webhook-signing-replay`](../webhook-signing-replay/)
  pattern for the general control.
- Act on `payment_intent.succeeded` / `checkout.session.completed`. The browser
  success redirect is **UX only** — it never grants anything.
- Webhook handling is **idempotent**: record the processed event id and skip
  duplicates (processors deliver at-least-once).
- Fail closed: bad signature or unparsable body → **400**, do nothing.

### 4. Idempotent charges — *closes threat 5*
Every PaymentIntent/charge creation carries a stable **`Idempotency-Key`** so
retries are safe:

- Derive the key from a stable unit of work (e.g. cart/checkout id), not a random
  per-attempt value, so a genuine retry collides and the processor returns the
  *same* PaymentIntent instead of creating a second one.
- Pair with an idempotent order-creation in your own DB (unique constraint on the
  PaymentIntent id) so you never create two orders for one payment.

### 5. Refund authorization — *closes threat 6*
Refunds are a privileged, money-moving action:

- **Object-level authz**: the caller must own the order (or be an
  authorized admin role) — re-checked server-side, never from a client-sent
  `userId`/role. (OWASP API1:2023 BOLA.)
- **Amount bounds**: refund amount must be a positive integer `<=` (captured −
  already-refunded). Default to a full refund; validate any partial.
- **Idempotent + audited**: use an idempotency key on the refund call and write
  an audit-log entry (who, what, amount, when) — without logging card data.

### 6. Least privilege & secrets hygiene
- Use a **restricted** processor API key scoped to only the resources the service
  needs; the **secret** key lives in a secrets manager / env, never in client
  code, the repo, or logs. The browser uses only the **publishable** key.
- Separate keys per environment; rotate on suspected exposure.

### 7. Fail closed everywhere
Amount mismatch, bad signature, unknown event type, unreachable processor,
ambiguous order state → **deny / no-op**. An error path must never fall through
to "charged" or "fulfilled".

---

## DO

- **DO** collect card data **only** through the processor's hosted fields
  (Stripe Elements/Checkout). Your backend sees tokens, never a PAN.
- **DO** target **SAQ-A**; confirm the applicable SAQ with your acquirer.
- **DO** compute the charge amount **server-side** from trusted catalog prices,
  in integer minor units, with a pinned currency.
- **DO** validate quantity (integer `>= 1`), stock, and discounts server-side.
- **DO** fulfill **only** on a **signature-verified** webhook; verify against the
  **raw body** with the processor's library and enforce the timestamp tolerance.
- **DO** make webhook handling and order creation **idempotent** (record event/PI
  ids; unique DB constraints).
- **DO** send a stable **`Idempotency-Key`** on every charge/refund create call.
- **DO** authorize refunds at the **object level**, bound the amount, and
  **audit-log** them.
- **DO** keep the **secret** key in env/secrets manager; expose only the
  **publishable** key to the browser; prefer **restricted** keys.
- **DO** set a strict **CSP** on payment pages (anti-skimming).
- **DO** redact card-pattern data (16-digit PANs, CVV) at the logging layer,
  default-on.

## DON'T

- **DON'T** ever send raw card numbers, CVV, or expiry to your own server, store
  them, or log them — even "encrypted". (CVV must never be stored at all.)
- **DON'T** trust a client-supplied **amount/total/price/currency/discount**. Recompute.
- **DON'T** fulfill on the browser **success redirect** or a client "I paid" call.
- **DON'T** process a webhook without verifying its **signature** against the raw
  body, or skip the **timestamp/replay** check.
- **DON'T** parse the request body to JSON *before* signature verification — that
  breaks the HMAC over the raw bytes.
- **DON'T** create charges without an **idempotency key**, or use a fresh random
  key per attempt (that defeats the point).
- **DON'T** allow a refund without re-checking **ownership** and **amount bounds**
  server-side; don't trust a client `role`/`userId`.
- **DON'T** use floats for money. Use integer minor units (cents).
- **DON'T** hardcode the secret/webhook key, commit it, or ship it to the client.
- **DON'T** claim the integration is "unhackable" — it's hardened.

---

## Common mistakes (seen in real codebases)

1. **`amount` comes from the request body.** The single most common e-commerce
   bug: `stripe.paymentIntents.create({ amount: req.body.amount })`. The client
   sets it to `1`. Always recompute from the catalog.
2. **Fulfilling on the success page.** `GET /checkout/success` marks the order
   paid. An attacker just visits that URL. Use the verified webhook.
3. **Verifying the webhook against parsed JSON.** Running `express.json()` before
   the webhook route mutates/re-serializes the body, so the HMAC no longer
   matches — teams then "fix" it by skipping verification. Use the **raw body**.
4. **Storing the PAN/CVV "to make refunds easier".** You never need it — refund by
   PaymentIntent/charge id. Storing it puts you in full PCI DSS scope and creates
   breach liability. CVV storage is flatly prohibited.
5. **No idempotency key.** A double-click or retry creates two PaymentIntents and
   charges twice. See [`idempotency-concurrency`](../idempotency-concurrency/).
6. **Random idempotency key per attempt.** Defeats idempotency — every retry is
   "new". Derive it from the unit of work.
7. **Refund endpoint without object-level authz.** `POST /orders/:id/refund`
   refunds *any* order id you pass. Classic BOLA. Scope to the owner.
8. **Floats for money.** `19.99 * 3` → `59.96999…`. Use integer cents.
9. **Trusting the redirect's `session_id` query param** as proof of payment.
   It's forgeable; re-fetch the session from the processor and check
   `payment_status`, or rely on the webhook.
10. **Publishable vs. secret key confusion.** Shipping the *secret* key to the
    browser (full account compromise) or trying to charge with the *publishable*
    key. Publishable → client; secret → server-only.
11. **Failing open on webhook errors.** Signature lib throws, code `catch`es and
    returns 200 + fulfills anyway. Fail closed (400, no-op).

---

## How to verify it works

- **Price-tamper test:** submit a cart with `amount: 1` / a $0.01 price → server
  recomputes and charges the catalog total (or rejects the mismatch).
- **Negative/zero quantity:** `quantity: -1` or `0` → rejected at validation.
- **Forged success:** hit the success URL with no real payment → nothing is
  fulfilled (only the verified webhook fulfills).
- **Webhook signature test:** POST a body with a wrong/missing `Stripe-Signature`
  → 400, no fulfillment. Use the [Stripe CLI](https://docs.stripe.com/stripe-cli)
  `stripe listen` / `stripe trigger` to test the happy path.
- **Replay test:** re-deliver a verified event → handler is a no-op the second
  time (event id already processed).
- **Double-charge test:** fire the same checkout twice with the same idempotency
  key → one PaymentIntent, one order.
- **Refund authz test:** call refund for another user's order id → 403/404; refund
  more than captured → 422.
- **Secret hygiene:** grep the client bundle and repo for the **secret** and
  **webhook** keys → must be absent.

---

## OWASP, PCI & SDK references

- [OWASP Top 10 — A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Top 10 — A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- [OWASP Top 10 — A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/) (CHD at rest/in transit)
- [OWASP Top 10 — A08:2021 Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/) (webhook integrity)
- [OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) (refund authz)
- [OWASP Cheat Sheet — Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) (redact CHD)
- [PCI DSS v4.0](https://www.pcisecuritystandards.org/) — Req 3 (don't store CHD/CVV), Req 4 (encrypt in transit), Req 6.4.3 & 11.6.1 (payment-page script integrity / change detection)
- [PCI SAQ A](https://www.pcisecuritystandards.org/document_library/) — eligibility for fully-outsourced card handling
- [Stripe — Payment Element / Elements](https://docs.stripe.com/payments/payment-element) · [Checkout](https://docs.stripe.com/payments/checkout)
- [Stripe — Idempotent requests](https://docs.stripe.com/api/idempotent_requests)
- [Stripe — Webhook signatures](https://docs.stripe.com/webhooks/signatures) · [Fulfill orders](https://docs.stripe.com/checkout/fulfillment)
- [Stripe — Integration security guide / SAQ-A](https://docs.stripe.com/security/guide)
- Related patterns in this repo: [`webhook-signing-replay`](../webhook-signing-replay/),
  [`idempotency-concurrency`](../idempotency-concurrency/),
  [`input-validation`](../input-validation/), [`authz-rbac-abac`](../authz-rbac-abac/),
  [`secrets-management`](../secrets-management/), and the
  [E-commerce & Payments checklist](../../checklists/ecommerce-security.md).

---

## Files in this pattern

- [`payments-pci-ecom.ts`](./payments-pci-ecom.ts) — TypeScript (Node, framework-
  agnostic core usable from Express / Fastify / Next.js Route Handlers), using the
  official `stripe` SDK.
- [`payments-pci-ecom.py`](./payments-pci-ecom.py) — Python (FastAPI), using the
  official `stripe` SDK.
- [`meta.json`](./meta.json) — machine-readable metadata.

> The snippets are illustrative reference implementations: read them, understand
> them, adapt the storage/catalog/session wiring to your stack. They favor clarity
> and correctness over framework cleverness, and they **fail closed** by default.
> They use the official Stripe SDK; the same shape applies to Adyen, Braintree,
> Square, and others with their own hosted fields + webhook signing.
