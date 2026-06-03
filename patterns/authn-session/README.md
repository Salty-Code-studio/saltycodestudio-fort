# authn-session — Hardened Server-Side Sessions

> Category: Authentication & Session Management
> Slug: `authn-session`
> Stacks: Node/TypeScript (Express, Fastify, Next.js), Python (FastAPI)

A best-practice, defense-in-depth pattern for managing authenticated sessions on
the server: opaque cookie identifiers, a server-side session store, session
fixation prevention, absolute + idle timeouts, and identifier rotation on every
privilege change.

> This pattern is **hardened** and raises the bar significantly for attackers. It
> is **not** "unhackable." Security is layered: combine this with TLS everywhere,
> a strong Content-Security-Policy, MFA, rate limiting, anti-CSRF tokens, and
> monitoring. No single control is sufficient on its own.

---

## The threat

Web sessions are the soft underbelly of most applications. Once a user
authenticates, the server needs a way to remember "this request belongs to that
logged-in user" across subsequent stateless HTTP requests. That memory is a
**session**, and the token that points to it is the single most valuable thing
an attacker can steal — possessing it usually means *becoming* the victim, with
no password required.

The classic failure modes:

- **Session hijacking.** An attacker obtains a valid session token (via network
  sniffing on plaintext HTTP, an XSS payload reading `document.cookie`, a leaked
  log, a referer header, or a misconfigured cache) and replays it. If the token
  is long-lived, guessable, or readable by JavaScript, this is trivial.

- **Session fixation.** The attacker *plants* a session identifier they already
  know into the victim's browser (e.g. via a crafted link `?sessionid=ATTACKER`
  or a writable cookie), then waits for the victim to authenticate. If the server
  keeps the *same* identifier across the login boundary, the attacker's
  pre-known token is now an authenticated one. They ride the victim's session.

- **Privilege-change replay.** A token captured while the user held low
  privileges (or before step-up MFA) remains valid after the user elevates to
  admin. The attacker replays the old token against the now-privileged session.

- **Indefinite sessions.** A token with no expiry, or only client-side expiry,
  lives forever. A token stolen from a shared/abandoned machine, a backup, or a
  log six months ago still works today.

- **Client-trusted state.** Storing identity, roles, or expiry *inside* a
  cookie (even signed) invites tampering, replay of stale claims, and forces you
  to trust data that left your trust boundary.

## Why it matters

A stolen or fixed session bypasses your entire authentication system. The
attacker never sees the password, never triggers a failed-login alert, and
inherits exactly the victim's authority. For an admin or payments account, that
is a full account-takeover and often a pivot into the rest of the system. This
maps directly to **OWASP Top 10 2021 A07: Identification and Authentication
Failures** and **A01: Broken Access Control**.

## The secure approach (defense-in-depth)

This pattern composes several independent controls so that defeating one does
not defeat the system:

1. **Opaque, high-entropy identifiers — never trust client input.**
   The cookie carries *only* a 256-bit cryptographically random ID (OWASP
   recommends ≥ 64 bits; we exceed it). It contains **no** identity, roles, or
   expiry. All authority lives server-side and is re-evaluated on every request
   (deny by default). Guessing/brute-forcing the ID space is infeasible.

2. **Server-side session store.** The ID is a *pointer* into a server store
   (Redis / database). The client cannot read or forge session contents. We hash
   the ID (SHA-256) before using it as the store key, so a leaked store dump does
   not yield replayable tokens.

3. **Secure cookie flags (secure-by-default).**
   - `HttpOnly` — JavaScript cannot read the cookie, blocking XSS token theft.
   - `Secure` — the cookie is only sent over HTTPS, blocking network sniffing.
   - `SameSite=Lax` (or `Strict` for high-value apps) — a CSRF baseline that
     stops the browser attaching the cookie to most cross-site requests.
   - `__Host-` name prefix — binds the cookie to the exact host, forces
     `Secure` + `Path=/` + no `Domain`, and makes the browser reject
     non-conforming cookies (blocks subdomain/cookie-injection attacks).

4. **Session fixation prevention.** On **login**, the server **destroys any
   pre-existing identifier and issues a brand-new one**. A pre-auth ID can never
   become an authenticated ID, so a planted token is worthless the instant the
   victim logs in (OWASP ASVS V3.2.1 / Session Management Cheat Sheet).

5. **Absolute + idle timeouts (enforced server-side).**
   - *Idle timeout* (e.g. 30 min): the session dies after a quiet period.
   - *Absolute timeout* (e.g. 8 h): the session dies a fixed time after creation
     no matter how active it is, capping the value of any stolen token.
   Both are enforced on the server; the store also carries a TTL so abandoned
   sessions expire even if never revisited.

6. **Rotation on privilege change.** Any elevation — step-up MFA, role grant,
   entering an admin context, "remember me" → full session — rotates the
   identifier. A token captured at a lower privilege cannot be replayed at a
   higher one.

7. **Fail-closed everywhere.** Store unreachable, parse error, malformed cookie,
   ambiguous timing — every uncertain path resolves to "no session." The app then
   treats the request as unauthenticated and denies by default.

---

## DO

- **DO** generate session IDs from a CSPRNG with ≥ 128 bits of entropy (this
  pattern uses 256). Use `crypto.randomBytes` / `secrets.token_urlsafe`.
- **DO** keep all session state server-side; the cookie holds only the opaque ID.
- **DO** set `HttpOnly`, `Secure`, and `SameSite` on every session cookie, and
  prefer the `__Host-` name prefix.
- **DO** issue a **new** session ID on login (and on logout, clear it).
- **DO** rotate the ID on every privilege change.
- **DO** enforce both an idle and an absolute timeout, server-side.
- **DO** store a TTL with the session so the store self-expires abandoned ones.
- **DO** serve the entire authenticated surface over HTTPS only.
- **DO** invalidate sessions server-side on logout, password change, and
  detected compromise (don't rely on the client to "forget").
- **DO** pair `SameSite` with explicit anti-CSRF tokens for state-changing
  requests, and add MFA and rate limiting around the login endpoint.

## DON'T

- **DON'T** put identity, roles, permissions, or expiry *in the cookie* and trust
  them — that is client-controlled input crossing a trust boundary.
- **DON'T** reuse the pre-authentication session ID after login (fixation).
- **DON'T** accept a session identifier from the URL/query string or any
  client-settable channel.
- **DON'T** omit `HttpOnly` "so the SPA can read the token" — that re-opens XSS
  theft. Keep auth in the HttpOnly cookie.
- **DON'T** ship `Secure=false` to production or rely on `SameSite` alone for
  CSRF.
- **DON'T** use sequential, timestamp-based, or low-entropy IDs.
- **DON'T** let sessions live forever or rely on client-side expiry only.
- **DON'T** compare identifiers with `==`/`===` where timing matters — use a
  constant-time comparison.
- **DON'T** hardcode secrets, log raw session IDs, or build store queries by
  string concatenation (parameterized queries only).

## Common mistakes

- **Trusting a signed cookie's claims.** A signed JWT-in-cookie still can't be
  revoked before expiry and still carries client-visible (and stale) state.
  Server-side sessions give you instant, central revocation.
- **Rotating on login but not on privilege escalation.** The most damaging
  takeovers happen *after* an account elevates. Rotate on every privilege change.
- **Idle timeout without absolute timeout.** A perpetually "active" stolen token
  (e.g. a kept-alive tab on a compromised machine) never expires. Cap it.
- **Setting cookie flags on the login response but not the rotation/refresh
  responses.** Every `Set-Cookie` for the session must carry the full flag set.
- **Clearing the cookie on logout but not destroying server state.** The token
  still works until it times out. Destroy the server record *and* clear the
  cookie.
- **`SameSite=None` without `Secure`.** Browsers reject it; also re-opens CSRF.
- **Storing raw IDs as the DB/Redis key.** A backup or dump then leaks live,
  replayable tokens. Hash the ID before using it as the key.

---

## OWASP references

- OWASP Top 10 2021 — **A07: Identification and Authentication Failures**
- OWASP Top 10 2021 — **A01: Broken Access Control**
- OWASP **Session Management Cheat Sheet** (cookie attributes, session ID
  properties/length/entropy, fixation, idle & absolute timeouts, renewal)
- OWASP **Application Security Verification Standard (ASVS)** — V3 Session
  Management (e.g. V3.2 session generation/fixation, V3.3 termination/timeouts,
  V3.4 cookie-based session management attributes)
- OWASP **Cross-Site Request Forgery Prevention Cheat Sheet** (SameSite +
  token-based defense-in-depth)
- OWASP **Authentication Cheat Sheet** (login hardening, MFA)

## Files in this pattern

- `authn-session.ts` — Node/TypeScript implementation (Express / Fastify /
  Next.js). Pluggable `SessionStore`, `SessionManager` with `createAnonymous`,
  `login`, `rotate`, `logout`, `resolve`, plus framework glue.
- `authn-session.py` — FastAPI/Python implementation with the same model:
  `SessionConfig`, `SessionStore`, `InMemorySessionStore`, `SessionManager`,
  and a FastAPI dependency example.
- `meta.json` — machine-readable metadata for this pattern.

> The included `InMemorySessionStore` is for development and tests only. In
> production, back the store with Redis (using its TTL) or a database table with
> an indexed expiry column, and use parameterized queries only.
