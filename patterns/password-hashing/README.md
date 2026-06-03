# Pattern: Password Hashing & Storage

> **Category:** Authentication · **Slug:** `password-hashing`
> **OWASP:** [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/),
> [A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
> **Cheat sheets:** [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html),
> [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

A note before anything else: this pattern does **not** make stored passwords
"unhackable," and nothing can. It applies industry best-practice controls that
**raise the cost of attack** so that a database breach does not immediately hand
an attacker your users' plaintext passwords. Think *hardened*, not *invulnerable*
(see the repo [`PRINCIPLES.md`](../../PRINCIPLES.md) §1).

---

## The threat

Passwords are the most attacked secret you store. The realistic, common attack
is **offline cracking after a breach**:

1. An attacker obtains your `users` table — via SQL injection, a leaked backup,
   a compromised replica, an insider, or a misconfigured bucket. Assume this
   *will* happen to someone, somewhere (assume-breach, `PRINCIPLES.md` §8).
2. If passwords are stored in plaintext, it is game over instantly. If they are
   stored with a **fast** hash (MD5, SHA-1, SHA-256, even unsalted) or without a
   per-user salt, modern GPUs/ASICs try **billions of guesses per second**
   against the whole table at once. Most passwords fall in hours.
3. Cracked passwords are then **reused** against your other endpoints and other
   sites (**credential stuffing**), because users reuse passwords.

A second, quieter threat lives at the **login endpoint itself**:

- **User enumeration via timing.** If "no such user" returns much faster than
  "user exists, wrong password," an attacker learns which accounts are real and
  focuses stuffing/phishing on them.
- **Weak/breached passwords.** Even perfect hashing does not help if the user
  picks `Password1!` — it is in every cracking dictionary already.

STRIDE mapping (`PRINCIPLES.md` §2): primarily **Information disclosure**
(reading credentials you should not be able to read) and **Spoofing**
(impersonating a user with cracked/stuffed credentials).

## Why it matters

A password breach is rarely contained to your app. Because of reuse, a single
leaked, crackable hash can compromise a user's email, bank, and your competitors'
products — and the blast radius lands on *you* reputationally and legally
(disclosure obligations, regulatory fines). The difference between "we used a
memory-hard hash with a salt and a pepper" and "we used unsalted SHA-256" is the
difference between *attackers got hashes they mostly cannot crack* and *attackers
got everyone's password*. Same breach, wildly different outcome.

---

## The secure approach

Defense-in-depth, layered so that no single failure is catastrophic:

1. **Use a purpose-built, memory-hard password hash.**
   **Argon2id** is the OWASP first choice. Acceptable alternatives:
   **scrypt**, then **bcrypt**. Never a general-purpose fast hash (MD5, SHA-*,
   PBKDF2 is acceptable only when FIPS compliance forces it, with a high
   iteration count). Memory-hardness is what defeats cheap GPU/ASIC parallelism.

2. **Use OWASP-recommended parameters, tuned to your hardware.**
   Baseline minimum for Argon2id: **m = 19 MiB, t = 2, p = 1**. The reference
   code defaults higher (**m = 46 MiB, t = 3, p = 1**) because memory cost is the
   dominant defense. Tune so one hash takes ~100–500 ms under expected load, then
   pin it. Store parameters *inside* the hash (the PHC string does this) so you
   can raise them later.

3. **Salt per credential — automatically.** Argon2/bcrypt generate a random
   per-hash salt from a CSPRNG and embed it in the output string. You do not
   manage salts yourself; you just store the one self-describing hash string.

4. **Add an optional server-side pepper (defense-in-depth).** HMAC the password
   with an application-wide secret key **kept outside the database** (secrets
   manager / env / HSM) *before* the slow hash. If only the DB leaks — the common
   case — the attacker is missing the pepper and cannot crack offline. The pepper
   is a *bonus* layer, never a replacement for the salt or for Argon2.

5. **Compare in constant time, and don't leak existence via timing.** Use the
   library's `verify` (constant-time). For unknown users, still run a verify
   against a **dummy hash** so "no such user" costs about the same as "wrong
   password," and return the **same generic error** in both cases.

6. **Rehash on login when params improve.** When a user logs in successfully and
   their stored hash used weaker parameters, transparently re-hash with current
   params and update the row. Your fleet self-upgrades over time.

7. **Reject breached passwords without sending them anywhere.** At
   registration / password change, check the password against **Have I Been
   Pwned** using its **k-anonymity range API**: send only the **first 5 hex
   chars** of the SHA-1; match the rest locally. The password and its full hash
   never leave your server. (SHA-1 here is only a *lookup key* into HIBP's index —
   it is **not** how you store the password.)

8. **Validate at the trust boundary and bound input size.** Enforce a minimum
   length (NIST SP 800-63B: ≥ 8, prefer passphrases) and a sane maximum byte
   length so a multi-megabyte "password" cannot turn a deliberately slow hash
   into a DoS vector.

9. **This is not your brute-force defense.** Slow hashing buys time *after* a
   breach; it does not stop online guessing. You **must** also rate-limit and
   lock out auth endpoints (see the `rate-limiting` pattern) and offer MFA.

### Files in this pattern

| File | Stack | What it does |
|---|---|---|
| [`password-hashing.ts`](./password-hashing.ts) | `node-ts` (Express / Fastify / Next.js) | Argon2id, optional HMAC pepper, constant-time + dummy verify, rehash-on-login, HIBP k-anonymity check, example Express wiring. |
| [`password-hashing.py`](./password-hashing.py) | `python` / `fastapi` | Same controls via `argon2-cffi` + `httpx`, with an example FastAPI router. |

Both read the pepper from `PASSWORD_PEPPER` (base64, ≥ 32 bytes) — **no secrets
are hardcoded**. If unset, hashing still works without the pepper layer (an
explicit, documented downgrade). A malformed/weak pepper **fails closed** at
startup rather than shipping silently weak.

---

## DO / DON'T

### DO
- **DO** use **Argon2id** (or scrypt/bcrypt) with OWASP params tuned to your box.
- **DO** let the library generate a **random per-credential salt** and store the
  full self-describing PHC string.
- **DO** add a **pepper** from a secrets manager when you can — and keep it out of
  the database and out of source control.
- **DO** use the library's **constant-time `verify`**, and run a **dummy verify**
  for unknown users so login timing doesn't reveal who exists.
- **DO** return **one generic error** ("Invalid credentials") for both wrong
  password and unknown user.
- **DO** **rehash on successful login** when parameters have been raised.
- **DO** **reject known-breached passwords** via HIBP k-anonymity at sign-up and
  password change.
- **DO** **rate-limit and lock out** auth endpoints and offer **MFA** — hashing is
  not a brute-force control.
- **DO** **bound input length** before hashing (DoS hygiene), and validate at the
  trust boundary.
- **DO** transport everything over **TLS** and keep password fields out of logs.

### DON'T
- **DON'T** store passwords in **plaintext**, reversible encryption, or any **fast
  hash** (MD5, SHA-1, SHA-256/512, single-round anything). These are *not*
  password hashes.
- **DON'T** roll your own crypto, your own KDF, or your own constant-time compare.
  Use the vetted library APIs.
- **DON'T** use a **global/static salt**, reuse salts, or store the salt in a way
  that defeats its purpose. (Argon2/bcrypt handle this for you — don't fight it.)
- **DON'T** put the **pepper in the database** or in the repo; if it leaks *with*
  the DB it provides no benefit.
- **DON'T** compare hashes with `==` / `===` / `strcmp` — that can leak timing.
- **DON'T** reveal which part of the login failed, or whether an account exists
  (no "no such email" messages, no faster 404 for unknown users).
- **DON'T** impose silly composition rules ("1 upper, 1 symbol, max 16 chars").
  NIST SP 800-63B advises **against** them; favor **length + a breach check**.
- **DON'T** send the password — or its full hash — to any third party. Use
  k-anonymity.
- **DON'T** treat strong hashing as sufficient on its own. It is one layer.
- **DON'T** claim any of this makes you "unhackable."

---

## Common mistakes

- **Using SHA-256 "because it's secure."** SHA-256 is a *fast* cryptographic
  hash — exactly the wrong property for passwords. Attackers want fast. Use a
  *slow*, memory-hard hash.
- **bcrypt's 72-byte truncation.** bcrypt silently ignores input past **72
  bytes**, so two long passwords sharing a 72-byte prefix collide. If you use
  bcrypt, pre-hash with `base64(sha256(password))` first. Argon2 has no such
  limit (the reference code notes this inline).
- **Storing salt/params in separate columns and getting them out of sync.** The
  PHC string already encodes algorithm, version, params, and salt. Store the one
  string; don't reinvent the bookkeeping.
- **Lowering memory cost to speed up logins.** That directly weakens the control.
  Tune `t`/`p` and concurrency instead, or scale hardware — don't gut `m`.
- **Hashing without a length cap.** A deliberately slow hash over a 10 MB body is
  a DoS gift. Bound input at the boundary.
- **Timing/enumeration leaks.** Short-circuiting (`if (!user) return 401`) before
  any hashing makes unknown users measurably faster. Always do comparable work.
- **Fail-open breach checks.** Blindly allowing everything when HIBP is reachable
  but *blocking nothing* when it errors is fine for availability — but make it a
  **deliberate, logged** decision and still **hard-block confirmed** breached
  passwords. (The code returns `unavailable` and lets you choose; it never silently
  lets a *confirmed-breached* password through.)
- **Treating the pepper as a salt replacement, or rotating it carelessly.** A
  pepper supplements the salt; rotating it invalidates existing hashes unless you
  version peppers and rehash on next login.
- **Logging the password or the hash.** Both belong nowhere near your logs or
  telemetry (`PRINCIPLES.md` §7).

---

## How to verify it works

- **Hash format.** A stored value looks like
  `$argon2id$v=19$m=47104,t=3,p=1$<salt>$<hash>` — algorithm `argon2id`, your
  params, a random salt, and the digest. Two hashes of the *same* password differ
  (unique salts).
- **No plaintext/fast hashes anywhere.** Grep the schema, migrations, and code for
  `md5`, `sha1`, `sha256`, plaintext password columns, and reversible encryption
  of passwords. There should be none for credential storage.
- **Constant-ish login timing.** Measure login latency for (a) a real user with a
  wrong password and (b) a nonexistent user. They should be in the same ballpark.
  A large, consistent gap means an enumeration oracle.
- **Generic errors.** Confirm both failure cases return the identical message and
  status (e.g. `401 Invalid credentials`).
- **Rehash-on-login.** Lower the stored params for a test user, log in, and
  confirm the row is rewritten with current params.
- **Breach check, privately.** Confirm a known-pwned test password (e.g.
  `password`) is rejected at registration, and verify on the wire (or in the
  client code) that only a **5-char SHA-1 prefix** is sent to HIBP — never the
  password or full hash.
- **Pepper hygiene.** Confirm `PASSWORD_PEPPER` is sourced from env/secrets
  manager, is **not** in the repo or DB, and that a malformed/short value makes
  the service **fail to start** (fail-closed) rather than run insecurely.
- **DoS bound.** Confirm an over-long password is rejected at the boundary before
  any hashing work happens.

> Reminder (`PRINCIPLES.md` §1, repo [`README.md`](../../README.md)): passing all
> of the above makes credential storage *meaningfully harder to attack*, not
> impossible. Pair it with rate limiting, MFA, dependency scanning, monitoring,
> and an incident-response plan.

---

## References

- OWASP — [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- OWASP — [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- OWASP — [Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- OWASP Top 10 — [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/),
  [A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- OWASP ASVS — [V2 Authentication Verification Requirements](https://owasp.org/www-project-application-security-verification-standard/)
- NIST — [SP 800-63B Digital Identity Guidelines (Authentication)](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Have I Been Pwned — Pwned Passwords (k-anonymity range API)](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- Argon2 — [RFC 9106](https://datatracker.ietf.org/doc/html/rfc9106)
