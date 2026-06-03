# Passwordless Auth (Magic Link & Email OTP) + TOTP MFA

> Part of **saltycodestudio-fort**. Hardened, defense-in-depth, secure-by-default.
> Nothing here is "unhackable" — this pattern *raises the cost of attack* and
> *shrinks the blast radius*. Pair it with the program described in the repo
> [README](../../README.md) (threat modeling, review, pentest, scanning,
> monitoring).

This pattern covers two adjacent flows that are almost always built together:

1. **Passwordless login** — a user proves control of an email address by clicking
   a **magic link** or entering a short **email OTP**. The link/OTP carries a
   **single-use, expiring, signed token**.
2. **TOTP-based MFA** — a second factor (RFC 6238 time-based one-time password,
   the algorithm behind Google Authenticator / Authy / 1Password) is **enrolled**
   and **verified** on top of the first factor.

---

## The threat

Authentication is the front door. It is the single most-attacked surface of any
application, which is why it has its own slot in the OWASP Top 10
([A07:2021 — Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/))
and an entire ASVS chapter
([ASVS V2 — Authentication](https://github.com/OWASP/ASVS)).

A naive passwordless or MFA implementation fails in well-understood, repeatable
ways:

| # | Failure | What the attacker does |
|---|---------|------------------------|
| 1 | **Token never expires / is reusable** | Replays a leaked magic link from a mailbox, proxy log, or browser history weeks later. |
| 2 | **Token is guessable / unsigned** | Forges or brute-forces a token because it is a sequential ID, a short random number with no rate limit, or a value the server trusts without verifying a signature. |
| 3 | **Token not bound to its purpose/identity** | Replays a "login" token against a "change-email" endpoint, or redeems a token issued for `alice@` to authenticate as `bob@`. |
| 4 | **Timing-variable comparison** | Recovers an OTP or token byte-by-byte using response-time differences from `==` string comparison. |
| 5 | **User enumeration** | Learns which emails are registered because the response, status code, or timing differs for "known" vs "unknown" addresses, then targets those accounts. |
| 6 | **No throttling** | Brute-forces a 6-digit OTP (10⁶ space) or floods the victim's inbox/SMS with requests (a "MFA fatigue" / mail-bomb DoS). |
| 7 | **MFA enrollment is unprotected** | Enrolls *their own* authenticator on a victim's half-authenticated session, or a token leak lets them register a second factor and lock the victim out. |
| 8 | **TOTP code replay** | Reuses an observed 6-digit code within its 30-second window (or the allowed drift window) more than once. |
| 9 | **Secrets at rest in plaintext** | Reads raw OTPs, magic-link tokens, or TOTP shared secrets straight out of the database after any read-access compromise. |
| 10 | **Recovery is the weak link** | Bypasses MFA entirely through an unprotected "lost my device" path or unhashed, unlimited backup codes. |

Get any one of these wrong and the rest of your security program is bypassed at
the door.

## Why it matters

Passwordless is often *adopted* as a security win (no reused passwords, no
password database to leak, phishing-resistant when paired with a real second
factor). That is true **only if the token mechanics are correct**. A magic link
is a bearer credential: whoever holds it logs in. An email OTP is a short shared
secret. A TOTP seed is a long-lived shared secret. Each is exactly as strong as
its weakest property — expiry, single-use, binding, signing, storage, and
throttling. This pattern makes all of those properties non-optional.

---

## The secure approach

The design below is **defense-in-depth**: no single property is trusted to carry
the whole flow.

### Magic link & email OTP

1. **High-entropy secret, server-generated.** The raw secret is ≥ 256 bits from a
   CSPRNG (`crypto.randomBytes` / `secrets.token_bytes`), never a sequential ID,
   timestamp, or `Math.random`/`random`. Email OTPs are the exception by UX
   necessity (6–8 digits) and *therefore* lean entirely on short expiry +
   aggressive rate limiting + single-use to stay safe.
2. **Store only a hash of the token.** Persist a SHA-256 hash of the raw secret,
   never the raw secret. A database read does not yield usable credentials.
   (Argon2/bcrypt are for *user passwords*; a 256-bit random token has full
   entropy already, so a single fast SHA-256 is appropriate and constant-work to
   verify. For low-entropy email OTPs, hashing still prevents trivial DB reads.)
3. **Sign the transport token (magic link).** The value placed in the URL is a
   compact signed token (HMAC-SHA-256 over a payload of `{selector, purpose,
   expiry}` using a server-side key from the environment) so a tampered or forged
   link is rejected *before* any database lookup — fail-closed at the boundary.
   The signature is **not** a substitute for the DB single-use check; it is a
   cheap first gate. (We use HMAC, not JWT-with-`alg`, to avoid the `alg=none`
   and algorithm-confusion class of bugs.)
4. **Short expiry.** Magic links and OTPs expire in minutes (default 10), checked
   server-side against a stored `expires_at`, never against a client-supplied
   timestamp.
5. **Single-use, atomically.** Redemption is a single atomic, conditional
   `UPDATE ... WHERE consumed_at IS NULL` (or delete-on-read). The row is marked
   consumed in the same statement that reads it, so two concurrent redemptions
   cannot both succeed (no replay, no race).
6. **Bind to purpose and identity.** The stored record and the signed payload
   both carry a `purpose` ("login", "mfa_step_up", …) and the target identity.
   A token minted for one purpose/identity is rejected everywhere else.
7. **Constant-time comparison.** All secret/hash comparisons use
   `crypto.timingSafeEqual` / `hmac.compare_digest`. Never `==`.
8. **No user enumeration.** The "request a link/OTP" endpoint returns the **same
   generic response and same timing** whether or not the address is registered.
   We always do the work (or a dummy equivalent). (ASVS V2; OWASP Authentication
   Cheat Sheet — "Authentication and Error Messages".)
9. **Rate limit every direction.** Per-identity and per-IP throttles on *request*
   (stop inbox-bombing) and on *verify* (stop brute force). Lock the specific
   OTP/token after a small number of failed attempts.
10. **HTTPS-only delivery & cookies.** Links are `https://` only. The session
    issued on success is a hardened cookie (`HttpOnly`, `Secure`, `SameSite`).

### TOTP MFA (RFC 6238)

1. **Strong, server-generated shared secret** (≥ 160 bits, base32) created during
   enrollment and shown to the user exactly once (QR + manual key).
2. **Confirm before trusting.** Enrollment is **not active** until the user
   proves possession by submitting a valid code. We only flip `mfa_enabled =
   true` after that verification — this defeats "enroll a device the user never
   actually set up."
3. **Enrollment requires an authenticated, fresh session.** You cannot enroll or
   change MFA on someone else's half-authenticated session; we require a recently
   re-verified first factor (step-up) at the trust boundary.
4. **Encrypt the TOTP secret at rest** (authenticated encryption / a KMS or
   libsodium secret-box with a key from the environment). Unlike a verifier, the
   server needs the *original* secret to compute codes, so it must be reversible
   — therefore encrypted, never plaintext, never a one-way hash.
5. **Narrow drift window.** Accept the current 30-second step ±1 step only
   (default `window = 1`) to tolerate clock skew without widening the brute-force
   surface.
6. **Replay protection.** Record the last successfully used time-step per user
   and **reject any code from a step ≤ the last accepted step**, so an observed
   code cannot be reused inside its validity window.
7. **Rate limit verification** and lock after repeated failures — a 6-digit code
   is only 10⁶, so unthrottled it is brute-forceable.
8. **Hashed, single-use recovery codes.** Backup codes are high-entropy, stored
   hashed, single-use, and limited in count — recovery must not be a weaker path
   around MFA.

> These map to OWASP ASVS **V2.1 (Passwords/general), V2.2 (General Authenticator),
> V2.5 (Credential Recovery), V2.7 (Out-of-band — magic link/OTP delivery), V2.8
> (Single/Multi-factor — TOTP)** and OWASP Top 10 **A07:2021**.

---

## DO / DON'T

**DO**

- DO generate token secrets with a CSPRNG and ≥ 256 bits of entropy (digits OTP excepted).
- DO store only a **hash** of magic-link/OTP tokens; **encrypt** TOTP secrets at rest.
- DO sign magic-link tokens (HMAC-SHA-256, key from env) and verify the signature first.
- DO enforce short expiry server-side and mark tokens single-use **atomically**.
- DO bind every token to a `purpose` and identity and re-check both on redemption.
- DO compare secrets with `timingSafeEqual` / `compare_digest`, always.
- DO return identical responses/timing for known vs unknown emails (anti-enumeration).
- DO rate-limit *request* and *verify*, per-IP and per-identity, and lock after N failures.
- DO require a fresh, authenticated, step-up session to enroll or change MFA.
- DO require a valid TOTP code before activating enrollment.
- DO track and reject the last-used TOTP time-step (replay protection).
- DO issue a hardened session cookie (`HttpOnly`, `Secure`, `SameSite`) on success.
- DO log auth events (request, success, failure, lockout, MFA enroll) **without** secrets/PII.

**DON'T**

- DON'T use `Math.random` / `random` / sequential IDs / timestamps for tokens.
- DON'T store raw OTPs, raw magic-link tokens, or plaintext TOTP secrets.
- DON'T compare secrets with `==` / `===` / `.equals()` on strings.
- DON'T reveal whether an email exists (different message, status, redirect, or timing).
- DON'T trust a client-supplied expiry, user ID, tenant ID, or `purpose`.
- DON'T put long-lived or reusable tokens in URLs; no never-expiring links.
- DON'T accept a wide TOTP drift window "to be nice" — keep it tight (±1 step).
- DON'T let MFA be enrolled or removed without re-proving the first factor.
- DON'T build recovery as an unthrottled, unhashed, unlimited backdoor around MFA.
- DON'T hand-roll JWT verification with a client-controllable `alg`; use HMAC over a fixed scheme.
- DON'T concatenate/interpolate values into SQL — parameterized queries only.

---

## Common mistakes (seen in the wild)

- **"It expires in 24 hours."** A magic link is a bearer credential sitting in an
  inbox and mail-proxy logs. Minutes, not hours. And expiry must be checked on the
  *server* against a stored timestamp, not encoded in the link and trusted.
- **Marking single-use with read-then-update.** A `SELECT` then a separate
  `UPDATE` has a race window two requests can both pass. Make it one atomic
  conditional `UPDATE ... WHERE consumed_at IS NULL`.
- **Hashing the wrong thing the wrong way.** People bcrypt the high-entropy URL
  token (slow, pointless) and store the *TOTP secret* in plaintext (catastrophic).
  Hash the random transport tokens (SHA-256 is fine — full entropy); **encrypt**
  the TOTP secret (you need it back to compute codes).
- **Enumeration through the side door.** The login page is generic, but the
  *resend* endpoint, an analytics event, or a 200-vs-302 difference still leaks
  which emails exist. Audit every branch and the timing.
- **Activating MFA on the QR scan.** Flipping `mfa_enabled = true` when the secret
  is *generated* (not when a code is *verified*) lets a hijacked enrollment session
  silently bind an attacker's device. Confirm first, activate second.
- **No TOTP replay defense.** Within a 30s step the same code is valid many times;
  without tracking the last-used step, an observed code is replayable.
- **Recovery codes as plaintext, unlimited, unthrottled.** That is just a password
  with extra steps — and a weaker one. Hash them, cap them, single-use them.

---

## How to verify it works

- **Replay:** redeem a magic link / OTP twice → second attempt is rejected.
- **Expiry:** wait past the TTL → rejected; tamper with the link signature → rejected.
- **Binding:** use a "login" token against an MFA endpoint → rejected.
- **Enumeration:** request a link for a known and an unknown email → identical
  response body, status, and (within noise) timing.
- **Brute force:** script N+1 wrong OTP/TOTP attempts → locked out before exhaustion.
- **MFA confirm:** generate a secret but never verify a code → `mfa_enabled` stays false.
- **TOTP replay:** submit the same valid code twice in one window → second rejected.
- **Storage:** dump the DB → no raw tokens, no plaintext TOTP secret, no raw recovery codes.

---

## OWASP references

- [OWASP Top 10 — A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Application Security Verification Standard (ASVS) — V2 Authentication](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) (same anti-enumeration / out-of-band token rules)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [RFC 6238 — TOTP: Time-Based One-Time Password Algorithm](https://datatracker.ietf.org/doc/html/rfc6238)
- [RFC 4226 — HOTP: HMAC-Based One-Time Password Algorithm](https://datatracker.ietf.org/doc/html/rfc4226)

---

*This pattern is a hardened baseline, not a guarantee. Add monitoring/alerting on
auth anomalies, rotate your signing/encryption keys, scan dependencies, and get an
independent review before you rely on it in production.*
