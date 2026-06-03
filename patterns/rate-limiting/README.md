# Rate Limiting & Throttling

> Part of **saltycodestudio-fort**. Like everything in this toolkit, this pattern
> *raises the bar* — it makes the cheap, automated, high-volume attacks fail and
> the rest more expensive. It does **not** make anything unhackable. Pair it with
> the program described in the repo `README.md` (threat modeling, review, pentest,
> monitoring, patching).

---

## The threat

An endpoint that answers as fast as the client can ask is an endpoint that an
attacker can abuse at machine speed. Without throttling, a single misbehaving (or
malicious) client can:

- **Brute-force credentials** — try millions of password / OTP / token guesses
  against a login, password-reset, MFA, or "verify code" endpoint.
- **Credential-stuff** — replay large lists of leaked `email:password` pairs
  harvested from other breaches to find accounts that reuse passwords.
- **Enumerate** — walk `/users/{id}`, coupon codes, invite tokens, or "does this
  email exist?" responses to map your data.
- **Exhaust resources (DoS / wallet-drain)** — hammer an expensive route (report
  generation, search, AI inference, an upstream paid API) until the service —
  or your cloud bill — falls over.
- **Abuse costly side-effects** — trigger thousands of emails, SMS (toll fraud /
  "SMS pumping"), or push notifications to spam third parties or burn your
  provider credits.
- **Scrape** — pull your entire catalogue/content at high speed.

These map directly to the OWASP catalogue:

- **OWASP API Security Top 10 — [API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)**
- **OWASP API Security Top 10 — [API6:2023 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)**
- **OWASP Top 10 — [A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)** (brute force / credential stuffing protection is an explicit requirement)
- **OWASP Top 10 — [A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)** (rate limiting is a named control)
- **OWASP ASVS v4.0.3 — V2.2.1, V11.2** (anti-automation / business-logic abuse controls)
- **OWASP Cheat Sheets — [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)**, [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#protect-against-automated-attacks), [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)

---

## Why it matters

Rate limiting is a **defense-in-depth** control, not a feature. It is the layer
that buys you time and signal:

- It turns "10 million password guesses in an hour" into "a few guesses, then a
  wall" — which is the entire difference between a brute force that succeeds and
  one that gets detected and blocked.
- It caps the blast radius of an abused or leaked credential, a buggy client, or
  a retry storm.
- It protects your **availability** (the "A" in CIA) and your **budget** — an
  unmetered expensive endpoint is a denial-of-wallet vulnerability.
- The limiter's counters are some of the highest-signal inputs your monitoring
  has: a spike in 429s on `/auth/login` is an attack in progress.

It is **necessary but not sufficient**. Rate limiting complements — never
replaces — strong authentication, MFA, account-lockout/step-up, CAPTCHA on the
worst flows, bot management/WAF, and credential-breach checks.

---

## The secure approach

**Token-bucket** is the algorithm we use here. Each identity gets a bucket that
holds up to `capacity` tokens and refills at `refillPerSecond`. Each request
costs ≥1 token; if the bucket is empty, the request is rejected. It allows a
controlled **burst** (up to capacity) while enforcing a steady **average** rate —
which fits real traffic far better than a naive fixed window, and avoids the
double-burst boundary problem of fixed windows.

Layer the controls (defense-in-depth):

1. **Edge first.** Put coarse network/volumetric limits at the CDN / WAF / load
   balancer / API gateway. They absorb floods before traffic reaches your app.
   The application limiter is the layer *behind* that, not a replacement for it.

2. **Per-IP limit (anonymous / pre-auth).** The only identity you have before
   login. Use it to throttle unauthenticated traffic and scraping.
   - **Derive the client IP from a trusted source only.** `X-Forwarded-For` is
     attacker-controlled unless your infrastructure sets it. Configure your
     framework's trusted-proxy setting and read the IP the proxy *appended* — do
     **not** blindly trust the left-most `XFF` value. (Mistrusting this is how
     IP-based limits get bypassed, and how IP-based blocks become a tool for an
     attacker to get *other* users blocked.)

3. **Per-account limit (post-auth).** Once you have an authenticated principal,
   key on the stable user/account/API-key ID, **not** the IP. Attackers rotate
   IPs cheaply (botnets, residential proxies); they cannot rotate your user ID.

4. **Stricter limits on sensitive flows.** Auth and money/side-effect endpoints
   (`login`, `register`, `password-reset`, `verify-otp`, `send-email/sms`,
   payment) get tight, deliberately low budgets — and you key them on
   **multiple dimensions at once** (per-IP **and** per-account/per-username), so
   neither "one IP, many usernames" (brute force) nor "many IPs, one username"
   (distributed credential stuffing) slips through. Enforce the stricter of the
   applicable limits.

5. **Distributed limiter (Redis).** In-memory counters only protect one process.
   With multiple instances/pods, an attacker spread across them gets
   `N × limit`. Use a **shared store (Redis)** with an **atomic** check-and-decrement
   (a Lua script or `INCR`+`EXPIRE` done atomically) so concurrent requests can't
   race past the limit. Always set a TTL so buckets self-expire and memory is
   bounded.

6. **Fail closed on sensitive flows.** If the limiter backend (Redis) is
   unreachable, **deny** auth/payment requests rather than wave everyone through.
   For low-risk read endpoints you may choose fail-open for availability — but
   that is a **deliberate, documented** decision per route, never the default.

7. **Respond correctly.** Return **HTTP 429 Too Many Requests** with a
   `Retry-After` header. Expose `RateLimit-*` headers so well-behaved clients
   back off (see IETF `draft-ietf-httpapi-ratelimit-headers`). Keep responses
   **uniform** — do not let the limiter leak whether an account exists.

8. **Observe.** Emit a metric/log on every limit decision and **alert** on
   sustained 429 spikes, especially on auth endpoints. A limiter you don't watch
   is a control you can't trust.

### Choosing keys (summary)

| Layer        | Key                                   | Example budget (tune to your traffic) |
|--------------|---------------------------------------|---------------------------------------|
| Edge / WAF   | per source IP, volumetric             | thousands/min                         |
| Global API   | per IP (anon) / per account (authed)  | ~100/min                              |
| Login        | per IP **and** per username           | ~5–10 / 15 min, then back off / lock  |
| Pwd reset / OTP | per IP **and** per account/email   | ~3–5 / hour                           |
| Expensive op | per account                           | low, e.g. ~5–20/min                   |

> Numbers above are **starting points**, not gospel. Derive yours from real p95
> traffic, then watch your 429 rate and tighten. Too loose protects nothing; too
> tight is a self-inflicted DoS on legitimate users.

---

## DO

- **DO** layer limits: edge/WAF **and** application; per-IP **and** per-account.
- **DO** use **atomic** operations in a **shared store (Redis)** so multi-instance
  deployments enforce one global limit, not one-per-pod.
- **DO** apply **much stricter** limits to auth and side-effect endpoints, keyed
  on **multiple dimensions** (IP + username/account) simultaneously.
- **DO** derive the client IP from a **configured trusted proxy** only.
- **DO** **fail closed** on auth/payment flows when the limiter store is down.
- **DO** return **429** + `Retry-After` and standard `RateLimit-*` headers.
- **DO** keep responses **uniform** so the limiter doesn't enable enumeration.
- **DO** combine rate limiting with **account lockout / step-up / MFA / CAPTCHA**
  and **breached-password checks** for credential attacks (per OWASP A07).
- **DO** set a **TTL** on every counter so memory stays bounded.
- **DO** **monitor and alert** on 429 spikes; treat auth-endpoint spikes as incidents.

## DON'T

- **DON'T** rely on a single in-memory counter behind a load balancer — it scales
  the attacker's budget by your instance count.
- **DON'T** trust raw `X-Forwarded-For` / `X-Real-IP` from the client. It's
  forgeable; trusting it both bypasses your limit and lets attackers get other
  users blocked.
- **DON'T** rate-limit auth endpoints **only by IP** — distributed credential
  stuffing rotates IPs. Add a per-username/per-account dimension.
- **DON'T** **fail open** on sensitive endpoints when Redis is unreachable.
- **DON'T** use a non-atomic read-modify-write (`GET` then `SET`) — concurrent
  requests race past the limit (TOCTOU).
- **DON'T** leak account existence, remaining quota of *other* keys, or different
  error shapes for "throttled" vs "bad creds."
- **DON'T** treat rate limiting as your only anti-brute-force control.
- **DON'T** forget WebSockets, GraphQL (cost/depth + per-resolver), gRPC, batch
  endpoints, and webhooks — they need limits too.
- **DON'T** hardcode limits/secrets; configure via environment / secrets manager.

---

## Common mistakes

1. **In-memory limiter behind N instances.** "Works in dev" → multiplies the real
   limit by the pod count in prod. Use Redis.
2. **Non-atomic counter.** `value = GET; if value < limit: SET value+1` has a
   race window; under load the attacker exceeds the limit. Use an atomic Lua
   script or `INCR` with `EXPIRE` set atomically.
3. **Trusting `X-Forwarded-For`.** An attacker spoofs the header and gets a fresh
   bucket per request, or sets it to a victim's IP to get *them* blocked.
4. **IP-only auth limiting.** Defeated by rotating proxies / botnets. Always add
   a username/account dimension on auth flows.
5. **Fail-open everywhere.** Redis blips → limiter silently disabled → attack
   window. Sensitive flows must fail **closed**.
6. **No TTL / unbounded keys.** Memory leak and a slow-burn DoS on the limiter.
7. **Leaky responses.** Different timing/shape for throttled-vs-not lets attackers
   enumerate. Keep it uniform; add jitter where it matters.
8. **Limiting the cheap route, not the expensive one.** The 1ms health check is
   fine; the 4s report/search/AI route is the one that takes you down.
9. **Static limits forever.** Set, measured once, never revisited. Watch 429s and
   adjust as traffic and threats change.
10. **Counting before validating cheaply, or validating expensively before
    counting.** Reject obviously malformed requests cheaply, but make sure the
    *limit decision* happens before the expensive work.

---

## How to verify it works

- **Load test the limit.** Fire `capacity + N` requests fast from one identity;
  confirm the surplus get **429 + `Retry-After`**, then recover after refill.
- **Multi-instance test.** With 2+ app instances behind the LB, confirm the
  *global* limit holds (Redis), not `2 × limit`.
- **Proxy-spoof test.** Send forged `X-Forwarded-For`; confirm the bucket key
  doesn't change (you're using the trusted-proxy IP).
- **Credential-stuffing simulation.** Many usernames from one IP → IP limit
  trips. One username from many IPs → username limit trips.
- **Fail-closed test.** Stop Redis; confirm `/auth/*` returns 429/503 (denied),
  not 200.
- **Concurrency test.** Fire the boundary request count concurrently; confirm you
  never exceed the limit (no race).
- **Observability test.** Confirm a 429 spike fires your alert.

---

## Files in this pattern

- [`rate-limiting.ts`](./rate-limiting.ts) — TypeScript (Node, ESM). A
  Redis-backed atomic token-bucket limiter plus Express middleware and a
  framework-agnostic core usable in Fastify / Next.js route handlers. Per-IP,
  per-account, and strict multi-dimension auth limiters, with trusted-proxy IP
  resolution and fail-closed behavior.
- [`rate-limiting.py`](./rate-limiting.py) — Python (FastAPI / Starlette). The
  same token-bucket via an atomic Redis Lua script, exposed as a dependency and
  middleware, with per-IP / per-account / strict-auth presets and fail-closed
  sensitive flows.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

> The snippets are **production-grade and meant to be read, understood, and
> adapted** — not blindly pasted. Tune the budgets, wire your real Redis via
> environment configuration, and keep the surrounding program (monitoring, MFA,
> WAF) in place.
