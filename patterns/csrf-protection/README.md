# CSRF Protection (Cookie-Based Auth)

> **saltycodestudio-fort** security pattern · slug `csrf-protection`
> Defense-in-depth · Secure-by-default · Fail-closed · Deny by default

## The Threat

**Cross-Site Request Forgery (CSRF)** tricks an authenticated user's browser into
sending a state-changing request to your application *without the user's intent*.

The root cause is **ambient authority**: when authentication lives in a cookie,
the browser **automatically attaches that cookie to every request** to your origin —
including requests *initiated by a different site*. An attacker who can make the
victim's browser fire a request (a hidden `<form auto-submitted>`, an `<img>` tag, a
`fetch()` from `evil.com`) gets the victim's cookies sent along for free. The server
sees a fully authenticated request and processes it.

Classic example: the victim is logged into `bank.example`. They visit `evil.com`,
which contains:

```html
<form action="https://bank.example/transfer" method="POST" id="x">
  <input type="hidden" name="to" value="attacker">
  <input type="hidden" name="amount" value="10000">
</form>
<script>document.getElementById('x').submit()</script>
```

The browser submits the form, attaches `bank.example`'s session cookie, and the
transfer executes. The victim never clicked anything meaningful.

## Why It Matters

- **Impact = whatever the user can do.** Money transfers, password/email changes,
  privilege grants, data deletion, posting content, changing security settings.
- **No XSS required.** CSRF does not need script execution on your origin; it abuses
  the browser's own cookie-attaching behavior. It is its own vulnerability class.
- **Silent.** The victim typically sees nothing. Logs show a "legitimate" authenticated
  request from the real user's session.
- **It targets the *trusted* session.** The whole point of the attack is that the
  request is indistinguishable from a real one *unless you add an explicit
  intent-proving signal* the attacker cannot forge cross-origin.

## The Secure Approach (Defense-in-Depth)

No single control is sufficient. Layer them so a gap in one is covered by another.

### Layer 1 — `SameSite` cookies (browser-enforced baseline)

Set session/auth cookies with `SameSite=Lax` (or `Strict` where UX permits). This
instructs the browser to **withhold the cookie on cross-site requests**, neutralizing
the classic top-level POST/form attack at the source.

- `Lax` — cookie sent on top-level GET navigations, withheld on cross-site POST and
  on cross-site subresource/`fetch` requests. Good default.
- `Strict` — withheld on *all* cross-site requests including top-level navigations
  (user clicking a link to your site arrives logged-out the first hop).
- Always pair with `Secure` (HTTPS-only) and `HttpOnly` (no JS access to the cookie).

> `SameSite` is a strong baseline but **not** a complete defense on its own: older/edge
> browsers, certain `GET`-state-change mistakes, and same-site-but-untrusted subdomains
> can weaken it. Treat it as one layer.

### Layer 2 — Anti-CSRF token (the primary explicit control)

Require an unguessable, per-session (or per-request) secret on every state-changing
request, supplied in a place an attacker's cross-site request **cannot** read or set.

Two standard token models (OWASP):

- **Synchronizer Token Pattern** — server generates a random token, stores it
  server-side bound to the session, embeds it in forms / hands it to the SPA, and
  compares the submitted token against the stored one. Stateful, strongest.
- **Double-Submit Cookie** — server issues the token in a cookie *and* the client must
  echo it back in a request header/body. The server checks the two match. Stateless,
  but **must be hardened**: sign the token (HMAC) or bind it to the session so a
  subdomain/MITM attacker cannot plant a known cookie value. Use `__Host-` prefixed
  cookies to lock the cookie to the exact host and path.

The token must be compared with a **constant-time** comparison to avoid timing leaks.

> ### Operational note — the CSRF cookie is NON-HttpOnly by design
> In the double-submit model the client JavaScript **must read** the CSRF token to
> echo it back in a request header, so that cookie is intentionally **not** `HttpOnly`.
> This means the pattern **depends on a strict CSP backstop**: any XSS that can run on
> your origin can read the token and defeat CSRF. In production, the strict CSP
> (per-request nonce + `strict-dynamic`) from the **secure-headers-csp** pattern should
> be treated as **mandatory**, not optional. And if an XSS is ever found, **rotate
> `CSRF_SECRET`** (invalidating all outstanding tokens) as part of remediation.

### Layer 3 — Origin / Referer verification (cheap, fail-closed)

For state-changing requests, verify the `Origin` header (fall back to `Referer`)
against an **allowlist** of trusted origins. The `Origin` header is set by the browser
and cannot be spoofed by page JavaScript on a cross-site request. If the header is
present and not on the allowlist → reject. Decide your policy for a *missing* Origin
(fail-closed for sensitive endpoints).

### Why header-based token auth is exempt

If your auth credential is **not** sent automatically by the browser — e.g. a bearer
token in an `Authorization` header, or a token your SPA reads from memory and attaches
explicitly via `fetch` — then **there is no ambient authority to abuse**. A cross-site
attacker cannot read your token (Same-Origin Policy) and cannot make the browser attach
it automatically. The request from `evil.com` simply arrives unauthenticated.

> CSRF is fundamentally a problem of **automatically attached, ambient credentials**
> (cookies, HTTP Basic auth, client TLS certs, Windows Integrated Auth). Pure
> `Authorization: Bearer ...` header auth, where the token never lives in a cookie, is
> not vulnerable to CSRF — **provided** you do not *also* accept the same identity via a
> cookie. The moment any state-changing route can be authenticated by an
> auto-attached cookie, that route needs CSRF defense.

## DO

- **DO** set auth/session cookies `HttpOnly; Secure; SameSite=Lax` (or `Strict`) by default.
- **DO** require an anti-CSRF token on **every** state-changing request (`POST`, `PUT`,
  `PATCH`, `DELETE`) when auth is cookie-based.
- **DO** use a cryptographically secure RNG for tokens (`crypto.randomBytes` / `secrets`).
- **DO** compare tokens with **constant-time** comparison (`timingSafeEqual` / `hmac.compare_digest`).
- **DO** verify `Origin`/`Referer` against an allowlist as an additional layer.
- **DO** use `__Host-` cookie prefixes for the CSRF cookie in the double-submit model.
- **DO** rotate the token on privilege change (login, role elevation).
- **DO** keep all mutations behind non-`GET` methods; treat `GET`/`HEAD`/`OPTIONS` as safe/read-only.
- **DO** fail **closed** — missing or malformed token ⇒ reject the request.

## DON'T

- **DON'T** perform state changes on `GET` requests. `SameSite=Lax` allows top-level
  cross-site `GET`, and `<img src>` fires GETs cross-site — a state-changing GET is CSRF-able.
- **DON'T** rely on `SameSite` alone, or on `Referer` alone — layer the controls.
- **DON'T** use a plain (unsigned, session-unbound) double-submit cookie. A subdomain or
  MITM attacker can set a cookie value they also know. Sign it (HMAC) or bind to session.
- **DON'T** compare tokens with `==` / `===` / `!=` — use constant-time comparison.
- **DON'T** put the CSRF token only in a place readable cross-origin or settable by the attacker.
- **DON'T** hardcode the signing secret. Load it from the environment / a secrets manager.
- **DON'T** disable CSRF protection "just for this endpoint" without replacing it with an
  equivalent control (e.g. that route is bearer-token-only and rejects cookie auth).
- **DON'T** reflect the token into responses for cross-origin readers, or expose it via JSONP/CORS.

## Common Mistakes

1. **Treating `SameSite=Lax` as a complete fix.** It is a baseline, not the whole defense.
2. **Unsigned double-submit cookie.** Without HMAC/session binding, a cookie-injecting
   attacker (subdomain takeover, MITM on a sibling host) defeats it.
3. **Timing-unsafe token comparison** leaking the token byte-by-byte.
4. **State-changing GET endpoints** (e.g. `GET /logout`, `GET /delete?id=5`).
5. **Overly broad CORS** (`Access-Control-Allow-Origin: *` with credentials, or reflecting
   arbitrary `Origin`) which can hand an attacker a read path to the token.
6. **Forgetting that cookie auth + CSRF exemption don't mix** — exempting a route from
   CSRF is only safe if that route does not honor cookie-based auth at all.
7. **Tokens that never rotate** across a session lifetime / after login.
8. **Trusting `Referer` blindly** — it may be stripped by privacy settings; design your
   fail policy (fail-closed on sensitive ops; never fail-open).

## OWASP References

- OWASP — **Cross-Site Request Forgery Prevention Cheat Sheet**
  https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP — **Cross-Site Request Forgery (CSRF)** (attack reference)
  https://owasp.org/www-community/attacks/csrf
- OWASP — **Session Management Cheat Sheet** (cookie attributes: `Secure`, `HttpOnly`, `SameSite`)
  https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP **ASVS** v4 — V4.2.2 (anti-CSRF), V3.5 / V13.2 (token-based & cookie handling)
- MDN — **`SameSite` cookies** & **`Set-Cookie`** attribute reference

## Files

- [`csrf-protection.ts`](./csrf-protection.ts) — TypeScript (node-ts), usable in Express /
  Fastify / Next.js route handlers. Signed double-submit + synchronizer support, secure
  cookie helpers, Origin allowlist check, constant-time compare.
- [`csrf-protection.py`](./csrf-protection.py) — Python / FastAPI dependency + middleware:
  signed double-submit token, secure cookie issuance, Origin/Referer verification,
  constant-time compare.

> **Note on scope.** These snippets implement the *primitives* (token mint/verify, secure
> cookie attributes, origin check) as a clear, auditable reference. In production you may
> also use a vetted library (e.g. `csrf-csrf` for Node, `fastapi-csrf-protect` for Python),
> but the controls and their configuration must match what is shown here.

---

*Hardening posture, not a guarantee. These controls raise the bar substantially and reflect
current OWASP best practice; security is layered and ongoing. Nothing here is "unhackable" —
keep dependencies patched, keep secrets in a manager, and review your trust boundaries.*
