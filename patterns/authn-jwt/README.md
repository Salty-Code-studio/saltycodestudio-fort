# Pattern: JWT Authentication — Done Right

> **Slug:** `authn-jwt` · **Category:** Authentication & Session Management
>
> **Security philosophy:** defense-in-depth · secure-by-default · least privilege · fail-closed · validate at every trust boundary · never trust client input · deny by default.
>
> **References:**
> [OWASP JWT for Java Cheat Sheet (principles are language-agnostic)](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html) ·
> [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) ·
> [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) ·
> [OWASP ASVS v4 — V3 Session Management & V2 Authentication](https://owasp.org/www-project-application-security-verification-standard/) ·
> [OWASP Top 10 A07:2021 — Identification & Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) ·
> [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519) ·
> [RFC 8725 (JWT Best Current Practices)](https://datatracker.ietf.org/doc/html/rfc8725) ·
> [RFC 9700 (OAuth 2.0 Security BCP)](https://datatracker.ietf.org/doc/html/rfc9700).
>
> **Note on language:** Nothing here is "unhackable." This is a *hardened, best-practice* design that raises the cost of attack and shrinks the blast radius when a token leaks. It is one layer; pair it with the surrounding program in the repo [README](../../README.md) disclaimer (threat modeling, review, pentest, scanning, monitoring).

---

## The threat

A JWT is a **bearer credential**: anyone who holds a valid one *is* the user, for as long as it is valid. That single fact drives every decision below. JWTs are signed, not encrypted — the payload is readable by anyone — and they are **stateless**, so a naïvely-issued token cannot be taken back before it expires.

The attacks this pattern defends against (mapped to STRIDE — see [PRINCIPLES.md](../../PRINCIPLES.md) §2):

| Attack | STRIDE | What the attacker does |
|---|---|---|
| **`alg: none` bypass** | Spoofing | Submits a token with header `{"alg":"none"}` and an empty signature; a library that honors the token's own `alg` accepts it unverified. |
| **Algorithm confusion (RS256 ↔ HS256)** | Spoofing | Takes your *public* RSA key (it's public) and signs an `HS256` token with it as the HMAC secret; a verifier that doesn't pin the algorithm treats the public key as a shared secret and validates the forgery. |
| **Token theft / XSS exfiltration** | Information disclosure | Steals a token from `localStorage` via injected script, or from logs/URLs, and replays it. |
| **Stolen long-lived token** | Spoofing | A token with a multi-day TTL is captured once and replayed for days. |
| **No logout / no revocation** | Elevation / Spoofing | After "logout," the token still works because nothing on the server stops it. |
| **Audience / issuer confusion** | Spoofing | A token minted for service A (or a different tenant) is replayed against service B, which never checked `aud`/`iss`. |
| **`kid` injection / key confusion** | Spoofing | Manipulates the `kid` header to point the verifier at an attacker-influenced key or file path. |
| **Weak / leaked HMAC secret** | Spoofing | Brute-forces or finds a hardcoded `HS256` secret and mints arbitrary tokens. |
| **Refresh-token replay** | Spoofing | Reuses a previously-rotated refresh token to mint fresh access tokens. |

## Why it matters

Authentication failures are **OWASP Top 10 A07:2021**. A forged or replayed token is full account takeover with no password needed and often no trace. Because JWTs are bearer tokens, the blast radius of *one* leaked token is *every action that user can take* until it expires. The entire job of this pattern is to (a) make forgery infeasible, (b) make a leaked token expire quickly, and (c) give you a way to revoke when something goes wrong — **fail-closed** at every step.

---

## The secure approach (defense-in-depth)

Five independent layers. Any one can fail; the next still holds.

### 1. Split tokens: short-lived access + rotating refresh

- **Access token** — a JWT, **short-lived (5–15 min)**, sent on every API call, carries identity + minimal claims. Short TTL means a stolen access token is useful only briefly. *Least privilege over time.*
- **Refresh token** — an **opaque, high-entropy random string** (CSPRNG, ≥256 bits), **not a JWT**, used only against the refresh endpoint to mint a new access token. Stored server-side as a **hash only** (treat it like a password). Long-ish lived (days) but **single-use and rotated**.

The split lets the common path (API calls) be stateless and fast, while the rare path (refresh) is stateful and revocable.

### 2. Rotate refresh tokens + detect reuse (RFC 9700)

- Every refresh **returns a new refresh token and invalidates the old one** (single-use rotation).
- Track a **token family** (a session lineage). If an **already-rotated** refresh token is ever presented again, that means a copy leaked — **revoke the entire family** and force re-auth. This turns silent theft into a detectable, contained event. ([RFC 9700 §4.14.2](https://datatracker.ietf.org/doc/html/rfc9700))
- Enforce an **absolute family lifetime** (e.g. 7–30 days) independent of rotation, so a session can't live forever.

### 3. Pin the signature algorithm — never trust the token's `alg`

- Verify with an **explicit allowlist** of exactly the algorithm(s) you issue. Reject everything else, including **`alg: none`** and any algorithm you don't use. ([RFC 8725 §3.1](https://datatracker.ietf.org/doc/html/rfc8725#section-3.1))
- This single control kills both the **`none`** bypass and the **RS256↔HS256 confusion** attack, because the verifier picks the algorithm — not the attacker-controlled header.
- Prefer **asymmetric signing (RS256 / ES256 / EdDSA)** for anything multi-service: the verifier needs only the *public* key, so a compromised verifier can't mint tokens. Use symmetric `HS256` only inside a single trust boundary with a strong, secret-managed key.

### 4. Check audience + issuer (and expiry) on every verify

- Require and validate **`iss`** (who minted it), **`aud`** (this exact service), **`exp`**/**`nbf`** with a tiny clock-skew leeway, and ideally **`sub`** + a `jti`. A token valid *somewhere* must not be valid *here* unless it names *here*. ([RFC 7519 §4.1](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1))

### 5. Revocation / denylist on logout (fail-closed)

JWTs aren't natively revocable, so add server-side state for the cases that matter:
- A **per-user token version (`tv`)** claim, compared against a stored counter. Bumping it on logout-all / password change / role change invalidates *all* outstanding access tokens at once.
- A short-TTL **`jti` denylist** (e.g. in Redis) for single-token logout and "kill this session now." Entries auto-expire at the token's own `exp`, so the denylist stays small.
- Refresh tokens are revoked directly (they're stateful): delete/flag the family.

### Secure storage (browser)

- **Never `localStorage`/`sessionStorage`** — readable by any injected script (XSS → token theft). ([OWASP HTML5 / Session Management Cheat Sheets](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html))
- Deliver tokens in **`HttpOnly`, `Secure`, `SameSite` cookies**, with the refresh cookie scoped (`Path`) to the refresh endpoint only. Pair cookie auth with **CSRF defense** (see [`patterns/csrf-protection`](../csrf-protection/)).
- Acceptable alternative: keep the access token **in memory only** (a JS variable, lost on reload) and the refresh token in an `HttpOnly` cookie. Never persist either to disk-backed web storage.

---

## DO / DON'T

**DO**
- DO use **short-lived access tokens** (5–15 min) and **opaque, rotated, single-use refresh tokens**.
- DO **pin the algorithm** to an explicit allowlist on every verify; reject `none` and unexpected algs.
- DO validate **`iss`, `aud`, `exp`, `nbf`** with minimal clock skew on every request.
- DO store refresh tokens **hashed** (SHA-256 is fine for a high-entropy random token) and compare in **constant time**.
- DO implement **reuse detection** and revoke the whole family on a replayed refresh token.
- DO support **logout** and **logout-everywhere** via a token-version bump and/or a short-TTL `jti` denylist.
- DO load signing keys/secrets from **environment / a secrets manager**, support **key rotation** via `kid`, and restrict `kid` to a known allowlist.
- DO set cookies **`HttpOnly; Secure; SameSite`** and scope the refresh cookie's `Path`.
- DO **fail closed**: any verification error, missing claim, or unreachable store → reject (HTTP 401), don't fall through.

**DON'T**
- DON'T trust the token's own `alg` header — that's the whole class of forgery bugs.
- DON'T put JWTs in `localStorage`/`sessionStorage`, URLs, or logs.
- DON'T hardcode secrets/keys, or use a weak/guessable HMAC secret. (Maps to repo [code standards](../../PRINCIPLES.md#10-code-standards-non-negotiable).)
- DON'T make access tokens long-lived "for convenience" — that's the leak's blast radius.
- DON'T put sensitive data (PII, secrets) in the payload — it's only base64, readable by anyone.
- DON'T skip `aud`/`iss` checks because "it's just our token" — that's how tokens get replayed across services/tenants.
- DON'T treat the refresh token as a JWT or store it in plaintext.
- DON'T assume logout works just because the client deleted the token — revoke server-side.

## Common mistakes

1. **Honoring the token's `alg`.** The original `alg:none` and RS256↔HS256 bugs both come from letting the attacker choose the algorithm. *Always pass an explicit `algorithms` allowlist.*
2. **Verifying signature but not claims.** A correctly-signed token for the *wrong audience/issuer/tenant* is still a forgery in context. Validate `aud` + `iss`.
3. **No expiry / huge expiry.** A 30-day access token is a 30-day skeleton key. Keep access tokens minutes-long.
4. **Refresh tokens as JWTs, stored in plaintext, never rotated.** Then a single DB read or one leak is permanent access. Make them opaque, hashed, single-use, family-tracked.
5. **"Logout" that only deletes the client copy.** The token still validates server-side until `exp`. Add revocation.
6. **Tokens in `localStorage`.** One XSS and every token is exfiltrated. Use `HttpOnly` cookies or in-memory.
7. **Hardcoded/weak HMAC secret.** Mint-your-own-tokens game over. Use a strong, secret-managed key; prefer asymmetric for multi-service.
8. **Trusting `kid` to load a key from anywhere.** Restrict `kid` to a server-side allowlist; never fetch a key from a token-controlled path/URL.

## How to verify it works (negative tests)

Write tests that **must fail to authenticate** (these are in the snippets' philosophy — add them to your suite):

- A token with `{"alg":"none"}` and empty signature → **rejected**.
- An `HS256` token signed with the RS256 **public** key as the secret → **rejected**.
- A token signed by a different key / tampered payload → **rejected**.
- An expired token (and one with future `nbf`) → **rejected**.
- A token with wrong `aud` or wrong `iss` → **rejected**.
- A valid token whose user `tv` was bumped (logout-all) → **rejected**.
- A `jti` on the denylist → **rejected**.
- A previously-rotated refresh token replayed → **rejected and the family revoked**.

---

## Files in this pattern

- [`authn-jwt.ts`](./authn-jwt.ts) — TypeScript (node-ts), framework-agnostic core usable in **Express / Fastify / Next.js** route handlers. Uses [`jose`](https://github.com/panva/jose) for RFC-compliant verification with a pinned algorithm allowlist.
- [`authn-jwt.py`](./authn-jwt.py) — Python for **FastAPI**, using [`PyJWT`](https://pyjwt.readthedocs.io/) with explicit `algorithms`, `audience`, and `issuer` enforcement, plus a FastAPI dependency that fails closed.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

Both implementations use a small pluggable **store interface** for the refresh-token family and the access-token denylist. The reference implementation is in-memory **for readability only** — swap it for Redis/Postgres in production (the code says exactly where). Read the code, understand it, then adapt it. Do not cargo-cult.

> Reminder: this pattern **raises the bar**, it does not make auth invulnerable. Keep the access-token TTL short, keep the denylist/family store healthy and monitored, log auth failures and refresh-reuse events, and revisit your key-rotation cadence on a schedule.
