# Blueprint: `auth-service`

> A hardened, production-grade authentication service blueprint for
> **saltycodestudio-fort**.
>
> **Security philosophy:** defense-in-depth · secure-by-default · least privilege ·
> fail-closed · validate at every trust boundary · never trust client input ·
> deny by default.
>
> **Note on language:** Nothing here is "unhackable," and nothing in this repo
> ever will be. This is a *hardened, best-practice* design. Its job is to make
> the cheap, automated attacks (credential stuffing, token replay, brute force,
> `alg:none` forgery) fail, and to make the expensive attacks noticeably harder
> and noisier. It is **one layer** of a larger program — pair it with the work
> described in the repo [README disclaimer](../../README.md) (independent review,
> pentest, SCA/SAST/DAST, monitoring, incident response, key rotation). Treat any
> claim of perfect security as a defect in the claim.

This is a **blueprint**, not a drop-in library. It is meant to be read,
understood, and adapted. The code excerpts are correct and self-consistent, but
the persistence layer is a small pluggable interface with an in-memory reference
implementation marked clearly for replacement (Postgres + Redis in production).
Read the code, understand *why* each control exists, then adapt it. Do not
cargo-cult.

---

## 1. What this service does

A single auth service that owns identity and issues credentials for the rest of
your platform. It covers the full surface of a modern login system:

| Capability | Flow | Primary pattern(s) |
|---|---|---|
| **Register** | email + password sign-up, breach-checked, email-verified | [`password-hashing`](../../patterns/password-hashing/), [`input-validation`](../../patterns/input-validation/), [`account-security`](../../patterns/account-security/) |
| **Login (password + MFA)** | password verify → TOTP/WebAuthn step-up | [`password-hashing`](../../patterns/password-hashing/), [`authn-passwordless-mfa`](../../patterns/authn-passwordless-mfa/), [`rate-limiting`](../../patterns/rate-limiting/) |
| **Access / refresh tokens** | short-lived JWT access + opaque rotating refresh, reuse detection | [`authn-jwt`](../../patterns/authn-jwt/) |
| **Server-side sessions** | optional cookie-session alternative to JWT | [`authn-session`](../../patterns/authn-session/), [`csrf-protection`](../../patterns/csrf-protection/) |
| **OAuth / OIDC login** | Authorization Code + PKCE, `state`/`nonce`, strict redirect allowlist | [`authn-oauth-pkce`](../../patterns/authn-oauth-pkce/), [`ssrf-prevention`](../../patterns/ssrf-prevention/) |
| **Magic link** | passwordless single-use email link | [`authn-passwordless-mfa`](../../patterns/authn-passwordless-mfa/) |
| **Password reset** | single-use, time-boxed, enumeration-safe token | [`account-security`](../../patterns/account-security/), [`password-hashing`](../../patterns/password-hashing/) |

Cross-cutting controls applied to **every** flow:
[`rate-limiting`](../../patterns/rate-limiting/),
[`secure-headers-csp`](../../patterns/secure-headers-csp/),
[`cors`](../../patterns/cors/),
[`secrets-management`](../../patterns/secrets-management/),
[`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/),
[`encryption-data-protection`](../../patterns/encryption-data-protection/).

---

## 2. Threat model

We model with **STRIDE** (per [PRINCIPLES.md §2](../../PRINCIPLES.md)) and map
to the [OWASP Top 10 (2021)](https://owasp.org/Top10/) and
[OWASP ASVS v4](https://owasp.org/www-project-application-security-verification-standard/).
An auth service is the highest-value target in the system: compromise here is
total. So we assume breach at every layer and ask "what still holds?"

### 2.1 Assets and trust boundaries

**Assets (in rough order of value):** the signing private key; the password-hash
column; refresh-token / session / reset / magic-link / OAuth-state records; the
TOTP/WebAuthn secrets; the audit log; PII (email).

**Trust boundaries** (each is a validation + authorization checkpoint — never
trust input crossing inward):

```
 [ Browser / mobile / 3rd-party client ]   <-- fully attacker-controlled
            |  HTTPS (TLS 1.2+), HSTS
            v
 [ Edge: CDN / WAF / L7 rate limit ]        <-- best-effort, NOT relied upon
            |
            v
 [ auth-service (this) ]                    <-- re-validates EVERYTHING
   - input validation at the boundary (allowlist schemas)
   - authN + step-up MFA
   - rate limit (per-IP + per-account) fail-closed
   - audit logging (no secrets)
            |
            v
 [ Datastore: Postgres (parameterized) ]    <-- least-privilege DB role
 [ Redis: sessions / denylist / limits ]    <-- fail-closed on outage
 [ Secrets manager: signing keys, pepper ]  <-- never on disk, never in env dumps
 [ IdP (Google/etc.) over outbound HTTPS ]  <-- pinned issuer, SSRF-guarded
```

### 2.2 STRIDE → threats → controls

| STRIDE | Threat | Control in this blueprint | Pattern / OWASP |
|---|---|---|---|
| **S**poofing | `alg:none` / RS256↔HS256 forgery | Pin verifier to one algorithm allowlist; reject token's own `alg` | [`authn-jwt`](../../patterns/authn-jwt/) · [RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725) · A07 |
| **S**poofing | Stolen access token replay | 10-min TTL; `aud`/`iss`/`exp` checked; `jti` denylist + per-user `tv` revocation | [`authn-jwt`](../../patterns/authn-jwt/) · A07 |
| **S**poofing | Refresh-token theft / replay | Opaque, hashed-at-rest, single-use, **family reuse detection** revokes the lineage | [`authn-jwt`](../../patterns/authn-jwt/) · [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700) |
| **S**poofing | Credential stuffing / brute force | Argon2id + HIBP breach check; per-IP **and** per-account rate limits; lockout/step-up | [`password-hashing`](../../patterns/password-hashing/), [`rate-limiting`](../../patterns/rate-limiting/), [`account-security`](../../patterns/account-security/) · A07 |
| **S**poofing | User enumeration on login/register/reset | Uniform responses + dummy verify (constant-time-ish); identical reset/magic-link reply regardless of account existence | [`password-hashing`](../../patterns/password-hashing/), [`account-security`](../../patterns/account-security/) · A07 / ASVS V2 |
| **S**poofing | OAuth code interception / CSRF on callback | PKCE `S256`; single-use `state`; OIDC `nonce`; strict redirect-URI allowlist | [`authn-oauth-pkce`](../../patterns/authn-oauth-pkce/) · [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) |
| **T**ampering | Cookie / claim tampering | Signed `__Host-` cookies; signature-verified JWT; server re-derives all authz | [`authn-jwt`](../../patterns/authn-jwt/), [`authn-session`](../../patterns/authn-session/) · A01 |
| **T**ampering | SQL injection | **Parameterized queries only**, no string-built SQL anywhere | [`injection-prevention`](../../patterns/injection-prevention/) · A03 |
| **R**epudiation | "I didn't do that" / no trace | Append-only audit log of every auth decision with request-id, never secrets | [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/) · A09 |
| **I**nfo disclosure | Hash column exfiltration | Argon2id (slow, memory-hard) + optional HMAC **pepper** in a separate secret store | [`password-hashing`](../../patterns/password-hashing/), [`secrets-management`](../../patterns/secrets-management/) · A02 |
| **I**nfo disclosure | Token theft via XSS | Tokens in `HttpOnly; Secure; SameSite` cookies or memory — **never** `localStorage` | [`authn-jwt`](../../patterns/authn-jwt/), [`xss-prevention`](../../patterns/xss-prevention/) |
| **I**nfo disclosure | Secrets in code/logs/repos | Loaded from env/secrets manager, fail-closed if missing; logger redacts | [`secrets-management`](../../patterns/secrets-management/) · A05 |
| **D**enial of service | Login/email/SMS pumping; hash-CPU exhaustion | Layered rate limits (per-IP, per-account, strict-auth); body-size caps; bounded Argon2 cost | [`rate-limiting`](../../patterns/rate-limiting/), [`input-validation`](../../patterns/input-validation/) · API4:2023 |
| **D**enial of service | OAuth/IdP SSRF via discovery/userinfo URLs | Allowlist IdP issuers; no token-controlled URL fetch; egress guard | [`ssrf-prevention`](../../patterns/ssrf-prevention/) · A10 |
| **E**levation | Privilege escalation via client-set role | Roles derived **server-side**; never read role from request body/JWT-supplied input at registration | [`authz-rbac-abac`](../../patterns/authz-rbac-abac/), [`api-bola-idor-mass-assignment`](../../patterns/api-bola-idor-mass-assignment/) · A01 |
| **E**levation | Post-logout / post-password-change token still valid | `tv` bump invalidates all access tokens; refresh families revoked | [`authn-jwt`](../../patterns/authn-jwt/), [`account-security`](../../patterns/account-security/) |

### 2.3 Explicit non-goals / assumptions

- **TLS everywhere is assumed.** This blueprint does not terminate TLS; deploy
  behind a properly-configured TLS terminator with HSTS. Cookies are `Secure`.
- **Edge controls (WAF/CDN) are defense-in-depth, not load-bearing.** Every
  control here must hold with the edge bypassed.
- **The secrets manager is trusted but minimized.** Keys are scoped, rotated on
  a schedule, and the service holds the *minimum* set it needs.
- We do **not** implement the email/SMS transport — `Mailer` is an interface.
  Treat the delivery channel as untrusted and slow.

---

## 3. How the flows compose (sequence sketches)

### 3.1 Register → verify
1. `POST /register` → allowlist-validate body ([`input-validation`](../../patterns/input-validation/)).
2. Normalize email; **HIBP k-anonymity** breach check + zxcvbn-style strength gate ([`password-hashing`](../../patterns/password-hashing/)).
3. Argon2id hash (+ pepper). Insert user with `email_verified=false`, role assigned **server-side**.
4. Mint a single-use, hashed, time-boxed **verification token**; email a link.
5. Respond **uniformly** ("if that email is new, we sent a link") — enumeration-safe.

### 3.2 Login (password + MFA)
1. `POST /login` → strict-auth rate limit (per-IP + per-account), fail-closed ([`rate-limiting`](../../patterns/rate-limiting/)).
2. Look up user. **Always** run a hash verify (dummy hash if user absent) to flatten timing ([`password-hashing`](../../patterns/password-hashing/)).
3. On password success: if MFA enrolled → issue a short-lived **MFA challenge token**, return `mfa_required`. Else proceed.
4. `POST /login/mfa` → verify TOTP (constant-time, replay-guarded) or WebAuthn assertion ([`authn-passwordless-mfa`](../../patterns/authn-passwordless-mfa/)).
5. On full success → start refresh family + issue access token ([`authn-jwt`](../../patterns/authn-jwt/)); audit-log the event.

### 3.3 Token lifecycle
`POST /refresh` (reads `__Host-refresh` cookie) → rotate: single-use the old
token, mint new pair, detect reuse → revoke family. `POST /logout` revokes the
family + denylists the access `jti`. Password change / "log out everywhere"
bumps `tv`. See [`authn-jwt`](../../patterns/authn-jwt/).

### 3.4 OAuth + PKCE
`GET /oauth/:provider/start` → generate `code_verifier` (CSPRNG), `S256`
challenge, single-use `state`, OIDC `nonce`; store server-side; redirect to a
**allowlisted** IdP. `GET /oauth/:provider/callback` → validate `state`
(constant-time, single-use), exchange code with `code_verifier`, verify ID-token
(`iss`/`aud`/`nonce`/signature), then link or provision a local account. See
[`authn-oauth-pkce`](../../patterns/authn-oauth-pkce/).

### 3.5 Magic link & password reset
Both mint a **high-entropy opaque token**, store only its **hash**, bind it to
one user + purpose, set a short TTL (≤15 min), and are **single-use** (consumed
atomically). Responses are uniform regardless of account existence. Reset
additionally bumps `tv` and revokes all sessions on success.

---

## 4. Mapping to repo principles

Every control above derives from [PRINCIPLES.md](../../PRINCIPLES.md):

- **Defense-in-depth** — a leaked access token is still bounded by TTL +
  denylist + `tv`; a leaked refresh token trips reuse detection; a leaked hash
  is still Argon2id + pepper.
- **Secure-by-default** — cookies are `HttpOnly; Secure; SameSite` and tokens
  are short-lived without any opt-in; insecure choices require deliberate code
  changes.
- **Least privilege** — access-token claims are minimal (no PII); the DB role
  has only the grants it needs; the refresh cookie's `Path` is scoped.
- **Fail-closed** — missing secret → refuse to boot; rate-limiter backend down
  → deny; any verify error → 401; never "fall through."
- **Validate at trust boundaries** — allowlist schemas at every handler entry.
- **Never trust client input** — roles, `email_verified`, IDs, and `alg` are
  all re-derived/enforced server-side.
- **Deny by default** — OAuth redirect URIs and IdP issuers are allowlists; CORS
  is an allowlist; unmatched routes 404.

---

## 5. Files in this blueprint

| File | What it is |
|---|---|
| [`architecture.md`](./architecture.md) | This document. |
| [`src/config.ts`](./src/config.ts) | Fail-closed env/secret loading; secure-by-default constants. |
| [`src/validation.ts`](./src/validation.ts) | Allowlist Zod schemas at the trust boundary (register/login/reset/etc.). |
| [`src/passwords.ts`](./src/passwords.ts) | Argon2id + pepper, dummy-verify anti-enumeration, HIBP breach check, rehash-on-login. |
| [`src/tokens.ts`](./src/tokens.ts) | JWT access tokens (pinned alg, `aud`/`iss`/`tv`/`jti`) + opaque single-use hashed tokens (refresh, reset, magic-link, verify) with reuse detection. |
| [`src/mfa.ts`](./src/mfa.ts) | TOTP verify (constant-time, replay-guarded, drift-bounded) + recovery codes. |
| [`src/oauth.ts`](./src/oauth.ts) | OAuth 2.0 / OIDC Authorization Code + PKCE, single-use `state`, `nonce`, redirect/issuer allowlist. |
| [`src/sessions.ts`](./src/sessions.ts) | Optional server-side session store alternative (rotating session IDs, idle+absolute timeout). |
| [`src/auth-service.ts`](./src/auth-service.ts) | The flows wired together: register, login+MFA, refresh, logout, magic-link, reset. |
| [`src/store.ts`](./src/store.ts) | Pluggable persistence interface + in-memory reference impl (replace in prod). |

> Reminder: this blueprint **raises the bar**, it does not make auth
> invulnerable. Keep access-token TTL short, keep the denylist/family/limit
> stores healthy and monitored, alert on auth-failure and refresh-reuse spikes,
> and revisit key-rotation cadence on a schedule.
