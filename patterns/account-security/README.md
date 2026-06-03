# Pattern: Account Security — Protect the Account, Not Just the Login

> **Slug:** `account-security` · **Category:** Account Protection
>
> **Security philosophy:** defense-in-depth · secure-by-default · least privilege · fail-closed · validate at every trust boundary · never trust client input · deny by default.
>
> **References:**
> [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) ·
> [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) ·
> [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) ·
> [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) ·
> [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) ·
> [OWASP ASVS v4 — V2 Authentication & V3 Session Management](https://owasp.org/www-project-application-security-verification-standard/) ·
> [OWASP Top 10 A07:2021 — Identification & Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) ·
> [OWASP Top 10 A04:2021 — Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/) ·
> [RFC 6238 (TOTP)](https://datatracker.ietf.org/doc/html/rfc6238) ·
> [RFC 4226 (HOTP — secret-size guidance)](https://datatracker.ietf.org/doc/html/rfc4226).
>
> **Note on language:** Nothing here is "unhackable." This is a *hardened, best-practice* design that raises the cost of attack and shrinks the blast radius when one control fails. It is one layer; pair it with the surrounding program in the repo [README](../../README.md) disclaimer (threat modeling, review, pentest, scanning, monitoring). It also assumes companion patterns are in place: strong [`password-hashing`](../password-hashing/), [`rate-limiting`](../rate-limiting/) at the edge, [`authn-session`](../authn-session/) / [`authn-jwt`](../authn-jwt/) for the token lifecycle, and [`csrf-protection`](../csrf-protection/) for cookie auth.

---

## The threat

Authentication is the front door, but the **account is the asset**. An attacker who can't guess your password will instead spray a billion leaked credentials at your login, replay a sniffed 6-digit code, ride a session you thought you'd ended, probe your "forgot password" form to discover who has an account, or quietly swap the login email out from under the owner. Each of these is a path to **account takeover (ATO)** that never touches the password-verification code directly.

The attacks this pattern defends against (mapped to STRIDE — see [PRINCIPLES.md](../../PRINCIPLES.md) §2):

| Attack | STRIDE | What the attacker does |
|---|---|---|
| **Targeted brute force** | Spoofing | Hammers one account's password through millions of guesses with no per-account limit. |
| **Credential stuffing** | Spoofing | Replays leaked email/password pairs across *many* accounts from *many* IPs, so a per-account-only limit never trips. |
| **TOTP code replay** | Spoofing | Captures a valid 6-digit code (phishing/MITM) and replays it within its ~30–90 s window because the server never marked it used. |
| **Weak MFA recovery** | Spoofing / EoP | Brute-forces low-entropy recovery codes, or reuses one that was never invalidated. |
| **Stale / stolen session** | Spoofing | Keeps using a session after the user "logged out" or changed their password, because nothing was revoked server-side. |
| **Suspicious / impossible-travel login** | Spoofing | Signs in from a brand-new device on the other side of the planet minutes after the real user — and is waved straight through. |
| **Account enumeration** | Information disclosure | Submits emails to the reset form and reads the response (or its timing) to learn which addresses have accounts, then targets them. |
| **Reset-token abuse** | Spoofing | Guesses, reuses, or replays a long-lived / plaintext-stored reset token to set a new password. |
| **Email-change takeover** | Spoofing / Tampering | Changes the login email to one they control (often via a hijacked session) so password reset now goes to *them* — and the real owner is locked out silently. |
| **Forged client IP** | Spoofing | Injects an `X-Forwarded-For` header to dodge per-IP throttling or poison risk scoring. |

## Why it matters

These are **OWASP Top 10 A07:2021 (Identification & Authentication Failures)** and **A04:2021 (Insecure Design)**. Credential stuffing alone drives a huge share of real-world ATO because password reuse is universal — the attacker already has valid passwords; your job is to make *using them at scale* fail. And ATO's blast radius is the whole account: stored payment methods, private data, the ability to lock the real owner out and pivot to connected services. The entire job of this pattern is to (a) make guessing and stuffing expensive and self-limiting, (b) make a single stolen factor or session insufficient and short-lived, (c) reveal nothing about *who has an account*, and (d) make the recovery and email-change flows themselves attack-resistant — **fail-closed** at every step.

---

## The secure approach (defense-in-depth)

Six independent layers. Any one can fail; the next still holds.

### 1. Login throttling + progressive lockout — per-account AND per-IP

- Count failures **per account** (stops targeted brute force) **and per IP** (stops one host spraying many accounts). Credential stuffing is distributed, so **neither dimension alone is enough** — enforce both. ([Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html))
- Use a **rolling window** with a TTL so counters self-expire, and **exponential backoff** so repeat offenders wait progressively longer (cap it so a determined attacker can't permanently lock a victim — DoS).
- **Fail closed:** if the throttle store is unreachable, deny the attempt rather than letting throttling silently disappear. The increment+expire is done in one atomic pipeline so a counter can never be orphaned *without* a TTL (a stuck counter is a self-inflicted lockout / DoS).
- This is throttling at the *account-logic* layer; it complements, not replaces, edge [`rate-limiting`](../rate-limiting/) and a WAF.

### 2. MFA that can't be replayed — TOTP + single-use recovery codes (RFC 6238)

- Verify TOTP with a **small ±1 step window** for clock skew, then **mark the matched time-step consumed** for ~2 periods. A sniffed code replayed inside its own validity window is **rejected** — the single most-missed MFA control. ([MFA Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html))
- Use a **160-bit secret** (RFC 4226 guidance) and the interoperable SHA-1 authenticator-app default; store the secret **encrypted** server-side.
- Generate **high-entropy recovery codes**, show them **once**, store only their **HMAC hashes**, verify in **constant time**, and **delete the hash on use** (single-use). Never store recovery codes in plaintext.

### 3. Device / session management — listable and revocable

- Sessions are **opaque, high-entropy IDs**; only their **hash** is stored (treat the cookie value like a password). The raw ID lives only in an `HttpOnly; Secure; SameSite` cookie.
- Bind each session to a **device record** (label + truncated IP for display — no full PII in the UI) so the user can **see and revoke** "your devices."
- Provide **single revoke** ("sign out this device") and **global revoke** ("sign out everywhere"). Call global revoke on **password reset, MFA change, or detected compromise** — the client cannot "keep" a session you deleted server-side. ([Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html))
- Enforce an **absolute session lifetime** so a session can't live forever.

### 4. Suspicious-login detection — risk-based step-up (not a binary)

- Score each login on **independent signals**: new device fingerprint, new country/ASN, **impossible travel** (distance ÷ time implies an implausible velocity), and Tor / known-bad IP.
- Signals are **heuristics, not proof**, so the output is a **graded action**: low → allow, medium → **step-up MFA**, high → **block + notify out of band**. This is adaptive / risk-based authentication. ([MFA Cheat Sheet — adaptive auth](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html))
- Step-up must be a **genuinely different factor** — escalating to "re-enter the same password" the attacker already has is theatre.

### 5. Password reset with NO user enumeration

The #1 mistake is leaking **which emails have accounts**. Defend on three axes ([Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)):
- **Identical response, identical timing**, account or not. Return the same neutral message ("If an account exists for that address, we've sent instructions") with the same status — and crucially, **don't let the latency differ**. Sending email is a slow, variable network call; do it **off the request path** (background) and burn the **same fixed-cost work in both branches** so the existent path isn't observably slower.
- **Single-use, short-lived, HASHED tokens.** Generate a CSPRNG token, store only its **HMAC hash**, give it a tight TTL (~30 min), and **consume it atomically** (fetch-and-delete) so it can't be replayed.
- **Revoke all sessions on actual reset** — a reset implies the old credential may be compromised.

### 6. Email-change confirmation — double opt-in + undo window

Changing the login email is a prime ATO vector: do it silently and password reset now flows to the attacker. Require all of:
- **Verify the NEW address** (confirm link) so a typo or attacker address can't stick, and the change **does not commit** until it's verified.
- **Uniqueness, fail-closed:** refuse to start the flow for an address already on another account, and **re-check uniqueness at commit** (a TOCTOU window exists between request and confirm — enforce it with a DB `UNIQUE` constraint as the source of truth). Any lookup error counts as "taken," never "free."
- **Notify the OLD address** with an **undo link** valid for days, so a hijacked change is visible and reversible by the real owner — and **revoke sessions on undo**.

### Trust boundary: client IP

- Never trust a raw `X-Forwarded-For` — it's attacker-forgeable. Resolve the real client IP from a **configured trusted-proxy hop count** (the (N+1)-th from the right). Default to the socket peer when there's no proxy. A forged IP would otherwise let an attacker dodge per-IP throttling or poison risk scores.

### Secure delivery (browser)

- Session cookies are **`HttpOnly; Secure; SameSite`**, scoped with `Path`, and use the **`__Host-`** prefix (forces `Secure`, host-only, `Path=/`). Pair cookie auth with **CSRF defense** (see [`csrf-protection`](../csrf-protection/)).

---

## DO / DON'T

**DO**
- DO throttle **both per-account and per-IP**, with a rolling window and **capped exponential backoff**.
- DO **fail closed**: a store/RNG/IO error on a sensitive path → deny (and never leave a counter without a TTL).
- DO **mark each TOTP step consumed** so a valid code can't be replayed in its window.
- DO store TOTP secrets **encrypted**, and recovery codes **hashed, single-use, constant-time-compared**.
- DO store **session IDs and all tokens hashed**; keep the raw value only in the cookie / the user's email.
- DO support **revoke-one** and **revoke-all**, and call revoke-all on **reset / MFA change / compromise**.
- DO grade suspicious logins to **allow / step-up / block**, and make step-up a **real second factor**.
- DO make password reset **enumeration-free**: identical response *and* timing, mail sent off the request path.
- DO use **single-use, short-lived, hashed** reset/confirm/undo tokens, **consumed atomically**.
- DO require **double opt-in** for email change, **notify the old address** with an undo window, and enforce **uniqueness fail-closed** (DB `UNIQUE` constraint).
- DO derive the client IP from a **configured trusted-proxy count**, never a raw header.
- DO load the token **pepper / keys from env or a secrets manager**, and refuse to run without them.

**DON'T**
- DON'T throttle per-account only — that's blind to distributed credential stuffing.
- DON'T accept a TOTP code more than once, or use too wide a verification window.
- DON'T store TOTP secrets, recovery codes, sessions, or reset tokens in **plaintext**.
- DON'T trust the client to "log out" — revoke **server-side**.
- DON'T return different responses, status codes, **or timings** for "account exists" vs "doesn't" on reset.
- DON'T make reset/confirm tokens long-lived, reusable, or guessable.
- DON'T commit an email change without verifying the **new** address and notifying the **old** one.
- DON'T trust `X-Forwarded-For` for throttling or risk scoring.
- DON'T hardcode the pepper/secrets, or use a weak one. (Maps to repo [code standards](../../PRINCIPLES.md#10-code-standards-non-negotiable).)
- DON'T treat any of this as "unhackable" — it raises cost; it doesn't remove risk.

## Common mistakes

1. **Per-account throttling only.** Credential stuffing comes from many IPs across many accounts; a per-account limit never trips. *Throttle both dimensions.*
2. **MFA with no replay guard.** Accepting the same TOTP twice means a sniffed code is reusable for ~30–90 s. *Mark the matched time-step consumed.*
3. **Recovery codes in plaintext / never invalidated.** One DB read = permanent MFA bypass. *Hash them, single-use, constant-time compare.*
4. **"Logout" that only deletes the client cookie.** The session still resolves server-side. *Store hashed sessions and revoke them server-side.*
5. **Reset form that leaks existence.** Different message, status, *or* response time for known vs unknown emails is an enumeration oracle. *Match the response and the timing; send mail off the request path.*
6. **Long-lived, plaintext, reusable reset tokens.** Any of these turns a leak or a guess into account takeover. *Short-lived, hashed, single-use, atomically consumed.*
7. **Silent email change.** Swapping the login email with no new-address verification and no old-address notice is the cleanest ATO there is. *Double opt-in + undo window + fail-closed uniqueness.*
8. **Trusting `X-Forwarded-For`.** A forged header dodges per-IP throttling and poisons risk scoring. *Use a configured trusted-proxy hop count.*
9. **Fail-open under load.** "Throttle store is down, let logins through" hands the attacker exactly the window they want. *Fail closed.*

## How to verify it works (negative tests)

Write tests that **must fail / must be blocked** (add them to your suite):

- N+1 wrong passwords for one account within the window → **locked**, with growing backoff on repeat lockouts.
- Many failures from one IP across different accounts → that **IP is throttled** even though no single account hit its limit.
- The throttle store is unreachable → login attempt is **denied** (fail closed), and counters never persist without a TTL.
- A valid TOTP code submitted **twice** → second attempt **rejected** (replay guard).
- A recovery code used **twice** → second use **rejected**; a wrong code → rejected in constant time.
- "Sign out everywhere," then the old session cookie → **does not resolve**.
- A login from a new device + new country minutes after the last login → **step-up required or blocked**, not waved through.
- Reset requested for a **non-existent** email vs an **existing** one → **identical response, status, and timing** (measure it).
- A reset token that is **reused, expired, or tampered** → **rejected**; on successful reset, **all sessions are revoked**.
- Email change to an address **already on another account** → **refused** at request *and* at commit (TOCTOU).
- Email change confirmed → the **old** address receives a working **undo** link; using it reverts the change **and revokes sessions**.
- A forged `X-Forwarded-For` → **does not** change the IP used for throttling/risk (with the configured proxy count).

---

## Files in this pattern

- [`account-security.ts`](./account-security.ts) — TypeScript (node-ts), framework-agnostic core usable in **Express / Fastify / Next.js** route handlers. Uses [`ioredis`](https://github.com/redis/ioredis) for the throttle/session store and [`otpauth`](https://github.com/hectorm/otpauth) for RFC 6238 TOTP. Includes an illustrative Express login handler wiring throttle → password → risk → MFA → device-bound session.
- [`account-security.py`](./account-security.py) — Python for **FastAPI**, mirroring the TypeScript feature-for-feature, using [`redis.asyncio`](https://redis.readthedocs.io/) and [`pyotp`](https://pyauth.github.io/pyotp/). Includes an illustrative FastAPI login router guarded behind an optional import.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

Both implementations use small pluggable **store interfaces / protocols** for throttling, MFA replay markers, sessions, and reset/email-change tokens. There is no in-memory reference store here — wire these to **Redis/Postgres** (the code marks exactly where), then read the code, understand it, and adapt it. Do not cargo-cult.

> Reminder: this pattern **raises the bar**, it does not make accounts invulnerable. Keep tokens short-lived and hashed, keep the throttle/session store healthy and monitored, **alert on lockout and step-up spikes** (they signal an attack in progress), confirm your reset flow's timing really is flat, and revisit your risk-scoring thresholds on a schedule.
