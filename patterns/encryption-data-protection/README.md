# Pattern: Encryption & Data Protection

> **Category:** Cryptography & Data Protection · **Slug:** `encryption-data-protection`
> **OWASP:** [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
> **Cheat sheets:** [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html),
> [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html),
> [HSTS](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html),
> [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)

A note before anything else: this pattern does **not** make your data
"unhackable," and nothing can. It applies industry best-practice controls that
**raise the cost of attack** and **shrink the blast radius** of a breach so that
stolen data is ciphertext an attacker cannot cheaply read, and data on the wire
cannot be read or tampered with. Think *hardened*, not *invulnerable*
(see the repo [`PRINCIPLES.md`](../../PRINCIPLES.md) §1).

---

## The threat

Sensitive data lives in two states, and both are attacked:

1. **In transit.** Anything sent in cleartext can be read or modified by anyone
   on the path — a malicious Wi‑Fi AP, a compromised router, an ISP, a
   man-in-the-middle. STRIDE: **Information disclosure** + **Tampering**.
2. **At rest.** Assume the database *will* be exfiltrated (assume-breach,
   `PRINCIPLES.md` §8) — via SQL injection, a leaked backup, a stolen replica, a
   misconfigured bucket, or an insider. If PII, tokens, and secrets are stored
   in plaintext, the breach is total the instant the data leaves. STRIDE:
   **Information disclosure**.

Cryptographic failures (OWASP **A02:2021**) are rarely "the math was broken."
They are almost always one of:

- **No encryption where it was needed** (plaintext PII, HTTP instead of HTTPS).
- **Encryption with the wrong tool** — using a fast hash where you needed
  reversible encryption, or *encrypting* a password you should have *hashed*.
- **Weak/legacy crypto** — TLS 1.0/1.1, ECB mode, unauthenticated CBC, MD5/SHA‑1.
- **Key management failures** — the key stored next to the ciphertext (in the
  same DB, the same repo, the same image), no rotation, no separation of duties.
  A perfect cipher with the key in the next column protects nothing.

## Why it matters

A breach of *encrypted* data with the keys held separately is an embarrassing
incident. A breach of *plaintext* PII is a reportable catastrophe: regulatory
fines (GDPR, CCPA, HIPAA, PCI-DSS), mandatory disclosure, and direct harm to
people whose identity, health, or financial data is now public. Same intrusion,
wildly different outcome. Encryption-at-rest plus a key the attacker did not also
steal is the difference between "they got ciphertext" and "they got everyone."

---

## The secure approach

Defense-in-depth, layered so no single failure is catastrophic:

1. **TLS everywhere (in transit).** TLS **1.2 minimum, prefer 1.3**, modern AEAD
   cipher suites, server cipher preference, legacy protocols and compression
   disabled. Redirect HTTP → HTTPS and send **HSTS**. Keep **internal**
   service-to-service hops on TLS too — "the LAN is hostile" (`PRINCIPLES.md`
   §8). On **outbound** calls, **never** disable certificate verification; add a
   private CA instead of turning verification off.

2. **Authenticated encryption at rest.** Use a vetted AEAD cipher —
   **AES‑256‑GCM** (or ChaCha20‑Poly1305). AEAD gives you confidentiality
   **and** integrity: a tampered ciphertext fails to decrypt (fail-closed)
   rather than silently returning corrupted plaintext. Never ECB, never
   unauthenticated CBC, never a home-grown scheme. Use a **fresh random nonce
   per encryption** so identical plaintexts produce different ciphertext.

3. **Envelope encryption + a KMS for keys.** Encrypt each record with a
   per-record **Data Encryption Key (DEK)**, then **wrap** the DEK with a **Key
   Encryption Key (KEK)** that lives in a **KMS/HSM** (AWS KMS, GCP KMS, Azure
   Key Vault, Vault Transit) — *not* in the database, *not* in the repo. The
   stolen database then contains only ciphertext + wrapped DEKs the attacker
   cannot unwrap. This also makes rotation cheap (re-wrap small DEKs, not
   terabytes of data) and shrinks blast radius (one leaked DEK = one record).

4. **Field-level encryption for sensitive PII.** Encrypt the *most* sensitive
   fields (national ID, payment data, health notes) individually so they are
   protected even from anyone with broad read access to the rest of the row, and
   so you can apply tighter access control and audit to those fields.

5. **Blind indexes for lookups.** You often still need to *find* a record by an
   encrypted value (e.g. "user with this email"). Store a keyed, deterministic
   **HMAC** of the normalized value alongside the randomized ciphertext, and
   query on the HMAC. The lookup key lives **outside** the DB. Be honest about
   the trade-off: a deterministic index leaks **equality/frequency**, so use it
   only where exact-match lookup is required.

6. **Key management & rotation.** Every key has a **version/`keyId`**, and every
   ciphertext records the id of the key that wrote it. Multiple versions coexist
   during rotation; old data still decrypts; new data is written under the new
   key; a background sweep (or lazy on-read/on-write) re-wraps DEKs onto the
   current KEK. Rotate on a schedule and **immediately on suspected exposure**.
   Separate duties: the people who can read ciphertext should not also control
   the keys.

7. **Use the right tool: hash vs encrypt vs tokenize.** The single most common
   mistake in this area. Decide deliberately:
   - **Hash** when you must *verify* but never *read back* (passwords →
     **Argon2id**, see the [`password-hashing`](../password-hashing/) pattern;
     SHA‑256 only for integrity/lookup keys, **never** for passwords).
   - **Encrypt** when you must read the value back later (PII, tokens, docs).
   - **Tokenize** when you want most of your systems to **never touch** the real
     value — swap it for a random surrogate and keep the real value in a small,
     locked-down vault (or outsource to a provider, e.g. card tokenization to
     shrink PCI scope).

8. **Least privilege + minimize exposure.** The app uses a least-privilege DB
   account. Decrypt **only** what you need, **when** you need it; return the
   minimum (e.g. last‑4 of an SSN, not the whole thing). Keep plaintext PII and
   keys **out of logs** (`PRINCIPLES.md` §7).

9. **No hardcoded keys; fail-closed.** Keys come from a KMS/secrets manager.
   Provide `.env.example` with placeholders only. A missing/malformed key makes
   the service **refuse to start** rather than run with weak or no encryption.

### Files in this pattern

| File | Stack | What it does |
|---|---|---|
| [`encryption-data-protection.ts`](./encryption-data-protection.ts) | `node-ts` (Express / Fastify / Next.js) | Hardened TLS context + HSTS, AES‑256‑GCM envelope encryption, KEK provider (local + KMS-shaped interface), field-level PII + blind index, token vault, integrity hashing + constant-time compare, KEK rotation/re-wrap. |
| [`encryption-data-protection.py`](./encryption-data-protection.py) | `python` / `fastapi` | Same controls via the `cryptography` AEAD primitives + stdlib `ssl`, with an example FastAPI router and HSTS middleware. |

Both read keys from the environment (`DATA_KEK_BASE64` for the dev/local KEK
fallback, `BLIND_INDEX_KEY_BASE64` for the blind-index HMAC key) — **no secrets
are hardcoded**. In production, swap the `LocalKekProvider` for a real KMS
client so the KEK never lives as raw bytes in app memory. A malformed/short key
**fails closed** at startup rather than shipping silently weak.

---

## DO / DON'T

### DO
- **DO** enforce **TLS 1.2+ (prefer 1.3)** everywhere, including internal hops,
  with modern AEAD ciphers and **HSTS**.
- **DO** use an **AEAD** cipher (**AES‑256‑GCM** / ChaCha20‑Poly1305) with a
  **fresh random nonce per encryption**.
- **DO** use **envelope encryption**: per-record DEKs wrapped by a KEK held in a
  **KMS/HSM**, separate from the data.
- **DO** **version your keys** and record the `keyId` in every ciphertext so you
  can rotate without breaking old data.
- **DO** **field-level encrypt** the most sensitive PII and use a **keyed blind
  index** for exact-match lookups.
- **DO** **tokenize** to remove sensitive values from most of your systems and
  shrink compliance scope.
- **DO** bind ciphertext to its context with **AAD** (e.g. `users:42:ssn`) so a
  row cannot be silently swapped between records.
- **DO** **rotate keys** on a schedule and immediately on suspected exposure.
- **DO** **fail closed** when a key is missing/malformed or decryption fails;
  decrypt the minimum and keep plaintext out of logs.
- **DO** use **constant-time comparison** (`timingSafeEqual` /
  `hmac.compare_digest`) for secrets and MACs.

### DON'T
- **DON'T** send sensitive data over **HTTP**, allow **TLS 1.0/1.1**, or
  **disable certificate verification** on outbound calls.
- **DON'T** roll your own crypto, your own cipher mode, or your own KDF. Use the
  vetted library APIs.
- **DON'T** use **ECB** mode or **unauthenticated** CBC; don't reuse a nonce/IV
  with the same key (catastrophic for GCM).
- **DON'T** store the **key next to the ciphertext** — not in the same DB, repo,
  config, or container image.
- **DON'T** **encrypt a password** (you should never be able to read it back) —
  **hash** it with Argon2id instead. And don't *hash* data you need to read back.
- **DON'T** use a **fast hash** (MD5/SHA‑1/SHA‑256) for passwords, and don't use
  a deterministic blind index where its **equality/frequency leak** matters.
- **DON'T** hardcode keys or commit them; **DON'T** log plaintext PII or keys.
- **DON'T** "fail open" — never wave data through unencrypted or skip decryption
  verification because a dependency erred.
- **DON'T** claim any of this makes you "unhackable."

---

## Common mistakes

- **HTTPS at the edge, HTTP behind it.** Terminating TLS at the load balancer
  and then sending plaintext to internal services. Encrypt internal hops too.
- **Disabling cert verification "to make it work."** `rejectUnauthorized: false`
  / `verify=False` / `CERT_NONE` turns TLS into theater (silent MITM). Add the
  CA instead. The code constants/comments make this hard to do by accident.
- **Encrypting passwords instead of hashing them.** If you can decrypt it, so can
  an attacker who gets the key. Passwords are **hashed** (Argon2id), never
  encrypted. (And SHA‑256 is not a password hash either — it's a fast hash for
  integrity/lookups.)
- **The key in the same database / repo as the data.** The most common A02 root
  cause. A flawless cipher protects nothing if the key leaks with the ciphertext.
  Use a KMS and envelope encryption.
- **ECB mode or unauthenticated CBC.** ECB leaks patterns ("the penguin"
  problem); unauthenticated modes let attackers tamper or run padding-oracle
  attacks. Use AEAD (GCM/Poly1305).
- **Nonce reuse with GCM.** Reusing a nonce under the same key destroys GCM's
  security. Always generate a fresh random nonce; the code does this per call.
- **No key rotation / no key versioning.** When you finally need to rotate (or a
  key leaks), you discover you can't, because nothing records which key wrote
  what. Version keys from day one.
- **Deterministic encryption everywhere for "searchability."** Deterministic
  ciphertext leaks equality across the whole column. Encrypt **randomized**, and
  add a **keyed blind index** only where you truly need exact-match lookup.
- **Logging the plaintext.** Decrypting then logging the value (or the key)
  defeats the whole exercise (`PRINCIPLES.md` §7). Decrypt late, log nothing
  sensitive, return the minimum.

---

## How to verify it works

- **TLS posture.** Confirm the listener (or edge) rejects TLS 1.0/1.1 and
  negotiates 1.2/1.3 with AEAD suites (`testssl.sh`, `sslyze`, or
  `openssl s_client -connect host:443 -tls1_1` should fail). Confirm **HSTS** is
  present on responses and HTTP redirects to HTTPS.
- **Outbound verification on.** Grep the code for `rejectUnauthorized: false`,
  `verify=False`, `CERT_NONE`, `NODE_TLS_REJECT_UNAUTHORIZED=0` — there should be
  none.
- **At-rest is ciphertext.** Dump a row of an encrypted column: it is base64
  ciphertext + a wrapped DEK + `keyId`, never readable PII. Two encryptions of
  the same value differ (random nonce) — confirm `ciphertext` differs.
- **Tamper fails closed.** Flip a byte of a stored ciphertext (or the AAD) and
  confirm decryption **throws** (`InvalidTag` / GCM auth failure), not garbage.
  (The shipped smoke test exercises this.)
- **Keys are separate.** Confirm the KEK lives in a KMS/secrets manager, not in
  the DB or repo, and that a **missing/short key makes the service fail to
  start** (fail-closed).
- **Rotation works.** Rotate the current `keyId`, re-wrap a record, and confirm
  the old ciphertext is unchanged, `keyId` is updated, and it still decrypts.
- **Blind index lookup.** Confirm you can find a record by the HMAC of a value
  without decrypting the column, and that identical normalized inputs produce
  the same index.
- **Right-tool check.** Grep for passwords being *encrypted* (wrong — should be
  Argon2id) and for SHA‑* used as a "password hash" (wrong).

> Reminder (`PRINCIPLES.md` §1, repo [`README.md`](../../README.md)): passing all
> of the above makes your data *meaningfully harder to attack*, not impossible.
> Pair it with least-privilege access, key rotation, secret scanning, logging,
> monitoring, and a tested incident-response and key-compromise plan.

---

## References

- OWASP — [Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- OWASP — [Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- OWASP — [HTTP Strict Transport Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
- OWASP — [Key Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)
- OWASP — [Pinning / Certificate and Public Key Pinning](https://owasp.org/www-community/controls/Certificate_and_Public_Key_Pinning)
- OWASP Top 10 — [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- OWASP ASVS — [V6 Stored Cryptography & V9 Communications](https://owasp.org/www-project-application-security-verification-standard/)
- NIST — [SP 800‑57 Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- NIST — [SP 800‑38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final),
  [SP 800‑52r2 (TLS configuration)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)
- IETF — [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)
