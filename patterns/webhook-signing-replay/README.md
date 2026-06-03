# Webhook Signature Verification & Replay Protection

> **saltycodestudio-fort** security pattern · slug `webhook-signing-replay`
> Defense-in-depth · Secure-by-default · Fail-closed · Deny by default

## The Threat

A **webhook** is an inbound HTTP request your server receives from a third party
(Stripe, GitHub, Shopify, Slack, a partner API) to notify you that something happened —
a payment succeeded, a push landed, an order shipped. Webhook endpoints are, by
necessity, **publicly reachable**: the sender must be able to POST to them from the
internet. That public reachability is exactly what makes them dangerous.

If you act on a webhook **without cryptographically verifying who sent it**, an attacker
can hit the endpoint directly and **forge events**:

- `POST /webhooks/stripe` with `{"type":"invoice.payment_succeeded"}` → you mark an
  order paid that was never paid.
- `POST /webhooks/billing` with a crafted `{"plan":"enterprise"}` → free privilege upgrade.
- `POST /webhooks/github` with a fake `push` → you trigger a deploy of attacker content.

There are three distinct attacks this pattern defends against:

1. **Forgery / spoofing** — a request that did not originate from the real sender.
   The body and headers are fully attacker-controlled. Defended by **HMAC signature
   verification** with a shared secret only you and the sender know.
2. **Tampering** — a *real* event the attacker intercepted and modified in flight
   (amount changed, recipient changed). Defended by the signature covering the **exact
   raw body**.
3. **Replay** — the attacker captures one legitimately-signed request and **re-sends
   it**, possibly many times. The signature is still valid (it is a real, signed
   payload), so signature checking alone does **not** stop this. Defended by a
   **timestamp tolerance window** plus a **nonce / event-ID dedupe store**.

## Why It Matters

- **Webhooks usually drive money and state.** "Payment received", "subscription
  upgraded", "refund issued", "deploy now" — these are high-value, state-changing
  actions. A forged or replayed webhook is a direct path to financial loss, privilege
  escalation, or unauthorized code execution.
- **The endpoint is unauthenticated by design.** There is no logged-in user, no session
  cookie, no bearer token from *your* IdP. The signature **is** the authentication. If
  you skip it, the endpoint is an open RPC into your business logic.
- **Replay is easy and silent.** Anyone who observes one valid delivery (a leaky proxy,
  a logged request, a compromised CDN edge, a malicious browser extension on a debug
  dashboard) can resend it. Without replay protection, "process payment success" can be
  fired N times → duplicate fulfillment, double credits, refund loops.
- **Idempotency is not optional.** Even *legitimate* senders retry on timeout and can
  deliver the same event more than once. The same dedupe machinery that stops malicious
  replay also gives you correctness against honest at-least-once delivery.

This maps to OWASP **API8:2023 — Security Misconfiguration**, **API2:2023 — Broken
Authentication** (the signature is the auth), and the integrity/anti-replay requirements
in **ASVS V13 (API & Web Service)** and **V11 (Business Logic / anti-automation)**.

## The Secure Approach (Defense-in-Depth)

No single check is sufficient. Layer them; a gap in one is covered by the next. **Verify
at the trust boundary** — before the payload is parsed into your domain model, before any
side effect.

### Layer 0 — Capture the *raw* request body (this is the #1 footgun)

The signature is computed over the **exact bytes** the sender transmitted. If your
framework's JSON body parser runs first, it deserializes and re-serializes the body —
key order, whitespace, and number formatting can change, and the bytes you re-encode are
**not** the bytes that were signed. Your HMAC will never match.

You **must** read the raw body as `Buffer`/`bytes` for signature endpoints, verify, and
*only then* parse JSON. In Express use `express.raw()` on the webhook route; in Next.js
read `await req.text()` / `req.arrayBuffer()` (and disable the body parser on Pages API
routes); in FastAPI use `await request.body()`.

### Layer 1 — HMAC signature verification (constant-time)

The sender and you share a **per-endpoint secret**. The sender computes
`HMAC-SHA256(secret, signed_payload)` and sends it in a header
(`Stripe-Signature`, `X-Hub-Signature-256`, etc.). You recompute the same HMAC over the
raw body and compare.

- Use **HMAC-SHA256** (or stronger). HMAC is the keyed-hash MAC standard; a bare
  `sha256(secret + body)` is **not** equivalent and is vulnerable to length-extension —
  always use a real HMAC construction.
- Compare with a **constant-time** comparison (`crypto.timingSafeEqual` /
  `hmac.compare_digest`). A normal `==` / `===` short-circuits on the first differing
  byte and leaks the correct signature one byte at a time via timing.
- Support **multiple active secrets** so you can rotate without downtime: accept the
  signature if it matches *any* currently-valid secret, then retire the old one.

### Layer 2 — Timestamp tolerance window (anti-replay, part 1)

Sign a **timestamp** alongside the body and reject deliveries whose timestamp is outside
a small tolerance (Stripe's default is **5 minutes / 300 s**). This bounds the window in
which a captured request can be replayed and forces the attacker into near-real-time.

- The timestamp **must be part of the signed payload** (Stripe signs `"{t}.{body}"`),
  otherwise the attacker just rewrites the timestamp header.
- Reject **future** timestamps beyond a tiny skew allowance too — a far-future timestamp
  is either a bug or an attempt to extend the replay window.

### Layer 3 — Nonce / event-ID dedupe (anti-replay, part 2)

The tolerance window still allows replay *within* those few minutes. Close it by
recording a unique per-event identifier — the provider's event ID (`evt_...`,
GitHub's `X-GitHub-Delivery` GUID) or the signature itself — in a short-TTL store
(Redis `SET key val NX EX <ttl>`, or a unique DB column). **First seen → process and
record. Seen again → drop as a replay.** The store TTL should be **≥ the tolerance
window** so nothing can be replayed after its record expires but while its timestamp is
still valid.

This also delivers **idempotency** for honest retries: process each event **exactly once**.

### Layer 4 — Fail-closed everywhere

Missing header, malformed signature, unknown scheme, no raw body, expired timestamp,
secret not configured at boot → **reject (4xx) and do nothing**. Never fail open. Never
"process anyway and log a warning." The default decision is **deny**.

### Putting it together (the canonical Stripe/GitHub-style flow)

```
1. Read raw body bytes (no JSON parse yet).
2. Parse the signature header → { timestamp, signature(s) }.
3. Check |now - timestamp| <= tolerance.            (else reject)
4. signed_payload = "{timestamp}.{rawBody}"          (Stripe style)
   expected = HMAC-SHA256(secret, signed_payload)
5. constant_time_equal(expected, provided)?          (else reject)
6. event_id seen before in dedupe store? -> drop.    (replay / retry)
7. Record event_id with TTL >= tolerance.
8. NOW parse JSON and run business logic. Return 2xx.
```

## DO

- **DO** read and verify against the **raw request body bytes**, before any JSON parse.
- **DO** use **HMAC-SHA256** (a real keyed MAC), recomputed server-side.
- **DO** compare signatures with a **constant-time** function (`timingSafeEqual` /
  `compare_digest`).
- **DO** include the **timestamp in the signed payload** and enforce a small **tolerance
  window** (≈ 5 min), rejecting too-old *and* too-far-future timestamps.
- **DO** **dedupe by event ID / nonce** in a TTL store so each event is processed exactly
  once (stops in-window replay *and* gives idempotency for honest retries).
- **DO** load the webhook secret from the **environment / secrets manager**, and
  **fail-closed at boot** if it is missing or weak.
- **DO** support **multiple active secrets** to enable zero-downtime rotation.
- **DO** scope a **distinct secret per endpoint/provider**, and return a fast `2xx` only
  after the event is durably recorded (so retries are safe).
- **DO** treat the signature as the *only* trust signal — verify it even on "internal"
  or "test" deliveries.

## DON'T

- **DON'T** parse JSON first and verify the re-serialized body — the bytes won't match.
- **DON'T** compare signatures with `==` / `===` / `!=` — that leaks the signature via
  timing. Always constant-time.
- **DON'T** roll your own MAC as `sha256(secret + body)` — that is length-extension
  vulnerable. Use HMAC.
- **DON'T** rely on signature verification alone for replay — a valid captured request
  re-sent is still validly signed. You **need** timestamp + nonce.
- **DON'T** sign/verify the body without binding the timestamp — an unsigned timestamp
  header is attacker-rewritable and defeats the tolerance window.
- **DON'T** trust source **IP allowlists** as your primary auth — IPs change, rotate,
  and can be spoofed at some layers; treat IP filtering as an *optional extra* layer only.
- **DON'T** hardcode the secret, log it, or echo it in errors.
- **DON'T** do heavy/irreversible work synchronously before you've recorded the event ID
  — record first (idempotently), then process; otherwise a crash-and-retry double-acts.
- **DON'T** fail open on any error path (missing header, parse error, store outage) —
  reject.
- **DON'T** reuse the same secret across environments (prod/staging/test) or providers.

## Common Mistakes

1. **JSON-parsed body mismatch.** The framework body parser runs first; you HMAC the
   re-encoded JSON and the signature never matches — so people "fix" it by *disabling
   verification*. The real fix is to capture the **raw body**.
2. **Timing-unsafe comparison** (`sig === expected`) leaking the signature byte-by-byte.
3. **Signature-only, no replay defense.** Captured valid request replayed N times →
   duplicate fulfillment / double refunds. Add timestamp + nonce.
4. **Timestamp not in the signed payload.** Attacker just edits the timestamp header to
   "now" and the old body still verifies.
5. **`sha256(secret + body)` instead of HMAC** — length-extension forgeable.
6. **No dedupe / non-idempotent processing**, so even honest at-least-once retries
   double-charge or double-ship.
7. **Tolerance window too large** (hours/days) — effectively unlimited replay; or store
   TTL **shorter** than the tolerance window, leaving a replayable gap.
8. **Secret in code / committed to git / printed in logs.** Load from env; rotate on leak.
9. **Failing open** when the secret is missing or the dedupe store is down — that turns a
   reliability blip into an authentication bypass.
10. **One global secret for all providers/environments** — a leak anywhere becomes a
    forge-everywhere.

## OWASP References

- OWASP — **REST Security Cheat Sheet** (HMAC, message signing, replay)
  https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html
- OWASP — **Cryptographic Storage Cheat Sheet** (HMAC / keyed MAC guidance, key handling)
  https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- OWASP — **Secrets Management Cheat Sheet** (storing/rotating the webhook secret)
  https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- OWASP **API Security Top 10 (2023)** — API2 Broken Authentication, API8 Security
  Misconfiguration
  https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP **ASVS** v4 — **V13** (API & Web Service: integrity, message signing),
  **V11** (Business Logic / anti-automation & replay), **V6/V2** (cryptography & secrets)
- Provider docs that define the canonical scheme:
  Stripe — *Check webhook signatures* (`Stripe-Signature: t=...,v1=...`, 5-min tolerance);
  GitHub — *Validating webhook deliveries* (`X-Hub-Signature-256`, `X-GitHub-Delivery`).

## Files

- [`webhook-signing-replay.ts`](./webhook-signing-replay.ts) — TypeScript (node-ts),
  usable in Express / Fastify / Next.js. Raw-body verifier, Stripe-style
  `t=...,v1=...` and GitHub-style `sha256=...` parsing, constant-time HMAC compare,
  timestamp tolerance, pluggable nonce/replay store (in-memory + Redis-shaped interface),
  multi-secret rotation, fail-closed boot check, Express/Next adapters.
- [`webhook-signing-replay.py`](./webhook-signing-replay.py) — Python / FastAPI. Raw-body
  dependency + route, constant-time HMAC (`hmac.compare_digest`), timestamp tolerance,
  pluggable replay store (in-memory + async Redis-shaped protocol), multi-secret
  rotation, fail-closed config loading.

> **Note on scope.** These snippets implement the *primitives* (raw-body capture,
> signature parse/verify, tolerance check, dedupe) as a clear, auditable reference. In
> production prefer the provider's official verifier where one exists — e.g.
> `stripe.webhooks.constructEvent()` (Node) / `stripe.Webhook.construct_event()` (Python),
> which already perform exactly these checks. Use this pattern for providers without an
> official verifier, or to understand precisely what those verifiers do. The controls and
> their configuration must match what is shown here.

---

*Hardening posture, not a guarantee. These controls raise the bar substantially and reflect
current OWASP best practice; security is layered and ongoing. Nothing here is "unhackable" —
keep the webhook secret in a manager, rotate it on suspicion of leak, keep dependencies
patched, and review your trust boundaries.*
