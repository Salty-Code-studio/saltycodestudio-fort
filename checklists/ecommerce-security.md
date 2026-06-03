# E-commerce & Payments Security Checklist

> **Philosophy:** Defense-in-depth, secure-by-default, least privilege, fail-closed,
> validate at every trust boundary, never trust client input, deny by default.
>
> **Honesty:** Nothing here is "unhackable." These controls *harden* the system and
> *raise the bar* for an attacker. Assume breach; layer controls so one failure is not fatal.
>
> **References:** [OWASP Top 10 (2021)](https://owasp.org/Top10/),
> [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/),
> [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/),
> [PCI DSS v4.0](https://www.pcisecuritystandards.org/),
> [PCI SAQ A](https://www.pcisecuritystandards.org/document_library/).

---

## 1. Never Store Card Data (PCI Scope Minimization)

The cheapest way to secure cardholder data is to never touch it. Push all card data
through the processor so your servers never see a PAN.

- [ ] **Never** store, log, or transmit the full PAN, CVV/CVC, full track data, or PIN.
      CVV/CVC must **never** be stored after authorization, even encrypted (PCI DSS Req 3.2).
- [ ] Use a PCI-compliant processor's hosted fields / client-side tokenization so raw card
      data goes **browser → processor**, never through your backend:
      - Stripe: **Payment Element** / **Checkout** (card data hits Stripe's iframe, you get a token)
      - Braintree / Adyen / Square: equivalent hosted/drop-in components
- [ ] Target **PCI SAQ A** eligibility: all payment pages and card-input fields are fully
      served/controlled by the PCI-DSS-validated third party (hosted fields or full redirect).
      Confirm with your acquirer which SAQ applies; SAQ A-EP applies if your page *includes*
      processor JS but still controls the form — minimize this.
- [ ] Store only processor-issued **tokens** (e.g. `pm_…`, `cus_…`) and the last 4 digits +
      brand + expiry for display. These are not cardholder data under PCI scope.
- [ ] Scrub request/response logs of any field that could contain a PAN (16-digit patterns),
      CVV, or full magnetic-stripe data. Add a redaction filter at the logging layer, default-on.
- [ ] Do not put card data in URLs, query strings, analytics events, error trackers
      (Sentry/Datadog), session storage, or third-party tag managers.
- [ ] Set a Content-Security-Policy and Subresource Integrity (SRI) so a compromised script
      can't skim the payment form (Magecart / formjacking). PCI DSS v4.0 Req 6.4.3 & 11.6.1
      require script integrity + change detection on payment pages.
- [ ] Use **network tokenization** / processor card-on-file vaulting for repeat customers
      instead of any self-managed card storage.
- [ ] If you believe you *must* store a PAN: stop, re-architect. If truly unavoidable, that
      puts you in SAQ D / full PCI DSS (encryption at rest with managed KMS, key rotation,
      segmentation, quarterly ASV scans, annual pentest) — out of scope for most studios.

---

## 2. Webhook Signature Verification (Fail-Closed)

Webhooks are an unauthenticated public endpoint until you prove the payload's origin.
Treat every unverified webhook as hostile. OWASP A08:2021 (Software & Data Integrity Failures).

- [ ] Verify the cryptographic signature on **every** inbound webhook **before** parsing or
      acting on the body. Reject (HTTP 400) and do nothing on failure — **fail closed**.
- [ ] Verify against the **raw request body bytes**, not a re-serialized/parsed object.
      Body parsers that re-encode JSON will break signature verification and tempt devs to
      skip it. Configure the raw body for the webhook route only.
- [ ] Use the SDK's constant-time verifier (it handles HMAC + timestamp). Do **not** hand-roll
      `==` string comparison — use `crypto.timingSafeEqual` to prevent timing attacks.
- [ ] Enforce a timestamp tolerance (e.g. 5 minutes) to limit replay windows.
- [ ] Make handlers **idempotent**: store the processed event ID and ignore duplicates
      (processors retry and may deliver out of order / more than once). See §3.
- [ ] Treat the webhook as a trigger to **re-fetch authoritative state** from the processor's
      API, rather than trusting amounts/status in the webhook body alone.
- [ ] Return 2xx only after the event is durably persisted; let the processor retry otherwise.
- [ ] Keep the webhook signing secret in a secrets manager / env var — never in source.

```js
// Express + Stripe — production-grade webhook verification (fail-closed, idempotent)
// Route MUST receive the raw body, not parsed JSON:
//   app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), handler)
import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);          // from secrets manager
const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET;          // never hardcoded

export async function handler(req, res) {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    // constructEvent verifies HMAC signature + timestamp against the RAW body.
    // Throws on bad/expired signature -> we fail closed.
    event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  } catch (err) {
    // Do not leak details to the caller; log server-side.
    console.warn('Rejected webhook: signature verification failed');
    return res.status(400).send('invalid signature');
  }

  // Idempotency: parameterized insert; unique constraint on event_id rejects replays.
  try {
    const inserted = await db.query(
      `INSERT INTO processed_webhook_events (event_id, type)
       VALUES ($1, $2) ON CONFLICT (event_id) DO NOTHING RETURNING event_id`,
      [event.id, event.type]
    );
    if (inserted.rowCount === 0) {
      return res.status(200).send('duplicate ignored'); // already handled
    }
  } catch (err) {
    return res.status(500).send('retry'); // let the processor retry
  }

  // Re-fetch authoritative state instead of trusting the payload's amounts.
  if (event.type === 'payment_intent.succeeded') {
    const pi = await stripe.paymentIntents.retrieve(event.data.object.id);
    await fulfillOrderIfPaid(pi); // verify pi.amount_received & currency server-side
  }

  return res.status(200).send('ok');
}
```

---

## 3. Idempotent Charges & Order Operations

Network retries, double-clicks, and processor retries cause duplicate charges and duplicate
orders. Make money-moving operations safe to retry.

- [ ] Generate a client-supplied **idempotency key** (UUID v4) per checkout attempt and pass it
      to the processor's `Idempotency-Key` header so retrying the same request returns the same
      charge instead of charging twice.
- [ ] Persist the idempotency key with the order intent so your own retries reuse it.
- [ ] Use a DB **unique constraint** (e.g. on `(cart_id, idempotency_key)` or `payment_intent_id`)
      so a duplicate order can never be inserted — let the constraint be the enforcer, not app logic.
- [ ] Use a **state machine** for order status (`pending → paid → fulfilled → refunded`) with
      explicit allowed transitions; reject illegal transitions (e.g. fulfilling an unpaid order).
- [ ] Make fulfillment idempotent: fulfilling an already-fulfilled order is a no-op, not a
      second shipment.
- [ ] Disable the submit button on click **and** enforce idempotency server-side (client guards
      are not a security control — never trust the client).

---

## 4. Order & Price Integrity (Never Trust Client Prices)

OWASP A04:2021 (Insecure Design) / A08 (Integrity Failures). The client sends *intent*
(which items, which quantities); the **server** decides the price. Always.

- [ ] **Never** accept the price, total, tax, shipping, or discount amount from the client.
      Recompute everything server-side from trusted catalog data at checkout time.
- [ ] The client may send only **product IDs + quantities** (and optionally a coupon *code*,
      not a discount *amount*). Look up the canonical price from the DB.
- [ ] Validate the currency server-side; reject mismatched or unexpected currencies.
- [ ] Validate every coupon/discount server-side: existence, active window, usage limits,
      per-customer limits, minimum spend, product/collection eligibility, stacking rules.
- [ ] Recompute tax via your tax engine (e.g. Stripe Tax / Avalara) from the resolved address —
      never from a client-supplied tax figure.
- [ ] Create the `PaymentIntent` / charge with the **server-computed amount**; compare the
      amount the processor reports captured against your recomputed total before fulfilling.
- [ ] Validate quantities: positive integers, sane upper bound, within per-order limits;
      reject negative quantities (which could create credits) and absurd values.
- [ ] Re-verify item availability, active status, and price **at capture time** — prices and
      stock can change between cart creation and payment.
- [ ] Use **parameterized queries / an ORM** for all catalog and order lookups — never string
      concatenation (OWASP A03:2021 Injection).

```js
// Server-side total computation — client supplies only items, never prices.
async function computeOrderTotal(clientCart, currency, couponCode, db) {
  // 1. Validate shape & bounds. Never trust client numbers beyond identifiers/quantities.
  if (!Array.isArray(clientCart) || clientCart.length === 0) throw new Error('empty cart');

  // 2. Parameterized lookup of authoritative prices (no string interpolation).
  const ids = clientCart.map((l) => String(l.productId));
  const rows = await db.query(
    `SELECT id, price_cents, currency, active, stock
       FROM products WHERE id = ANY($1::text[])`,
    [ids]
  );
  const catalog = new Map(rows.rows.map((r) => [r.id, r]));

  let subtotal = 0;
  for (const line of clientCart) {
    const p = catalog.get(String(line.productId));
    const qty = Number.isInteger(line.qty) ? line.qty : 0;
    if (!p || !p.active) throw new Error('unavailable item');
    if (qty < 1 || qty > 100) throw new Error('invalid quantity');     // sane bounds
    if (p.currency !== currency) throw new Error('currency mismatch');
    if (qty > p.stock) throw new Error('insufficient stock');
    subtotal += p.price_cents * qty;                                   // server price only
  }

  // 3. Discounts validated & computed server-side (code in, amount derived here).
  const discount = await resolveValidatedDiscount(couponCode, subtotal, clientCart, db);
  const tax = await computeTax(subtotal - discount, /* resolved address */);
  const total = subtotal - discount + tax;
  if (total < 0) throw new Error('invalid total');
  return { subtotalCents: subtotal, discountCents: discount, taxCents: tax, totalCents: total };
}
```

---

## 5. Inventory Race Conditions (Oversell Prevention)

Concurrent checkouts can sell the same last unit twice. Enforce stock at the database,
not in application memory.

- [ ] Decrement stock **atomically** with a conditional write; never read-then-write in app code.
      A guarded `UPDATE … WHERE stock >= qty` that affects 0 rows means "out of stock."
- [ ] Wrap order creation + stock decrement in a single **DB transaction**; roll back fully if
      payment authorization or any step fails (fail-closed — no order without paid + reserved stock).
- [ ] Add a **non-negative stock** constraint (`CHECK (stock >= 0)`) so the DB is the last line
      of defense against oversell.
- [ ] For high-contention drops, use **reservations** with TTL: reserve stock when payment starts,
      confirm on success, auto-expire on abandonment (and reconcile via a scheduled sweep).
- [ ] Choose isolation deliberately: conditional `UPDATE` works under `READ COMMITTED`; if you
      must read-then-decide, use `SELECT … FOR UPDATE` row locks or `SERIALIZABLE` + retry on
      conflict.
- [ ] Make stock release on cancel/refund idempotent so you never double-restock.
- [ ] Rate-limit add-to-cart / checkout per session+IP to blunt inventory-hoarding bots.

```sql
-- Atomic conditional decrement: row count 0 == out of stock. No read-then-write window.
UPDATE products
   SET stock = stock - $1
 WHERE id = $2
   AND stock >= $1            -- guard: only succeeds if enough stock
RETURNING stock;              -- 0 rows affected => reject the order, fail closed

-- Belt-and-suspenders invariant enforced by the database itself:
-- ALTER TABLE products ADD CONSTRAINT stock_nonneg CHECK (stock >= 0);
```

---

## 6. Fraud Signals & Payment Abuse

OWASP A04:2021 (Insecure Design). Layer signals; no single signal is decisive. Fail toward
review/decline for high-risk transactions, not silent approval.

- [ ] Enable the processor's fraud engine (e.g. **Stripe Radar**) and tune rules; pass the
      client IP, email, and device fingerprint so it can score accurately.
- [ ] Require **3-D Secure / SCA** where applicable (EU PSD2 mandates it); let the issuer
      challenge risky transactions and shift liability.
- [ ] Enforce **AVS** (address verification) and **CVC** checks; decline on mismatch for
      high-risk orders per your risk policy.
- [ ] **Card testing defense:** rate-limit payment attempts per IP, per email, per card
      fingerprint, and per BIN; add CAPTCHA / proof-of-work after N failed attempts; alert on
      bursts of small-amount auths and high decline ratios.
- [ ] Throttle and monitor failed-payment velocity; auto-block IPs/emails that exceed thresholds.
- [ ] Flag mismatches: billing vs shipping country, high-risk geos, freshly created accounts
      placing large first orders, many cards on one account (or one card across many accounts).
- [ ] Hold/queue high-risk orders for **manual review** before fulfilling physical/high-value or
      instantly-deliverable digital goods (gift cards, top-ups) — fail-closed for risky orders.
- [ ] Watch for refund/chargeback abuse; track chargeback ratio and keep it under network limits.
- [ ] Verify **refunds and payouts** server-side with authorization checks and amount caps; never
      let a client trigger an arbitrary refund amount.
- [ ] Log fraud decisions (allow/review/block) with reasons for dispute evidence and tuning.

---

## 7. Account Takeover (ATO) Prevention

OWASP A07:2021 (Identification & Authentication Failures), A01:2021 (Broken Access Control).
The account holds saved payment tokens, addresses, and order history — protect it accordingly.
See OWASP Authentication & Session Management Cheat Sheets.

- [ ] Hash passwords with **Argon2id** (or bcrypt/scrypt) with sane work factors. Never MD5/SHA-1,
      never plaintext, never reversible encryption.
- [ ] Check new/changed passwords against **breached-password lists** (e.g. HIBP k-anonymity API);
      enforce length over arbitrary composition rules (NIST 800-63B).
- [ ] Offer / enforce **MFA** (TOTP or WebAuthn/passkeys). Require MFA or re-auth for sensitive
      actions: changing email/password, adding payout details, large refunds.
- [ ] **Credential-stuffing defense:** rate-limit logins per IP and per account; exponential
      backoff / lockout with care; CAPTCHA after failures; device/anomaly detection.
- [ ] Use **constant-time** credential comparison and **generic** error messages
      ("invalid email or password") to prevent username enumeration — also on signup,
      password reset, and login.
- [ ] Session security: server-side or signed sessions; cookies `HttpOnly` + `Secure` +
      `SameSite=Lax/Strict`; rotate the session ID on login and on privilege change; idle +
      absolute timeouts; show & allow revoking active sessions.
- [ ] Password reset tokens: high-entropy, single-use, short TTL, hashed at rest, invalidated
      after use; **invalidate all active sessions** on password change.
- [ ] On email change, require password/MFA, notify the **old** address, and require confirmation
      via the new address before it becomes the login identity.
- [ ] **Enforce authorization on every object access (server-side):** scope every order, address,
      saved card, and invoice query by the authenticated user ID to prevent IDOR
      (e.g. `WHERE order_id = $1 AND user_id = $2`). Deny by default.
- [ ] Send security notifications (new device login, password/email change, new shipping address,
      payment method added) so users can react to takeover.
- [ ] Never expose saved card data beyond brand + last4 + expiry; never return full tokens to
      the client.
- [ ] Protect state-changing endpoints with **CSRF** tokens (or SameSite cookies + origin checks);
      do not rely on cookies alone for auth on mutating requests.

```sql
-- IDOR-safe order fetch: ALWAYS scope by the authenticated user. Parameterized, deny-by-default.
SELECT id, status, total_cents, created_at
  FROM orders
 WHERE id = $1
   AND user_id = $2;   -- $2 from the verified session/JWT, NEVER from the request body/path
```

---

## 8. Transport, Secrets & Platform Hardening (Cross-Cutting)

- [ ] **TLS everywhere:** HTTPS-only, HSTS with `includeSubDomains` + `preload`, modern cipher
      suites, redirect all HTTP→HTTPS. No mixed content on payment pages.
- [ ] **Secrets management:** API keys, webhook secrets, DB creds in a secrets manager / env vars —
      never in source, never in client bundles, never committed. Rotate on exposure.
- [ ] Use **restricted / least-privilege API keys** (e.g. Stripe restricted keys scoped per
      service); separate test vs live keys; the publishable key is the only key in the browser.
- [ ] Send security headers: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
      `Referrer-Policy`, `Permissions-Policy`, and a strict CSP on checkout pages (anti-Magecart).
- [ ] **Validate all input** at the trust boundary with an allowlist schema (type, range, format,
      length); reject by default. Use parameterized queries / ORM (no string-built SQL),
      contextual output encoding (anti-XSS, OWASP A03).
- [ ] **No dangerous primitives:** never `eval`, never deserialize untrusted data into objects,
      never shell-interpolate user input.
- [ ] Patch dependencies; run **SCA / `npm audit` / Dependabot**; pin and verify integrity of
      third-party scripts on payment pages (SRI). OWASP A06:2021 (Vulnerable Components).
- [ ] **Audit log** money-moving and auth events (logins, payments, refunds, role/permission
      changes, payout-detail changes) — immutable, PII/PAN-redacted, time-synced.
- [ ] **Rate-limit & WAF** public endpoints; bot management on login, checkout, and coupon
      validation.
- [ ] **Test before launch:** automated tests for price-tampering, IDOR, oversell, duplicate-charge,
      and webhook-forgery scenarios; an external pentest before handling real payments.
- [ ] **Incident readiness:** documented response plan, processor/acquirer contacts, and a
      breach-notification process. Assume breach; rehearse the response.
```

