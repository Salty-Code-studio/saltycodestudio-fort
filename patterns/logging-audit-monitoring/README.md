# Pattern: Logging, Audit & Monitoring — Without Leaking Secrets

> **Slug:** `logging-audit-monitoring` · **Category:** Logging, Monitoring & Detection
>
> **Security philosophy:** defense-in-depth · secure-by-default · least privilege · fail-closed · validate at every trust boundary · never trust client input · deny by default.
>
> **References:**
> [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) ·
> [OWASP Logging Vocabulary Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) ·
> [OWASP Application Logging Vocabulary](https://owasp.org/www-project-application-logging-vocabulary/) ·
> [OWASP Top 10 A09:2021 — Security Logging & Monitoring Failures](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/) ·
> [OWASP ASVS v4 — V7 Error Handling & Logging](https://owasp.org/www-project-application-security-verification-standard/) ·
> [OWASP Top 10 A03:2021 — Injection (CRLF / log injection)](https://owasp.org/Top10/A03_2021-Injection/) ·
> [CWE-117 Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html) ·
> [CWE-532 Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html) ·
> [NIST SP 800-92 Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final).
>
> **Note on language:** Nothing here is "unhackable." This is a *hardened, best-practice* design that makes attacks detectable, shrinks the data you put at risk, and turns silent tampering into a signal. It is one layer; pair it with the surrounding program in the repo [README](../../README.md) disclaimer (threat modeling, review, pentest, scanning, monitoring). A hash chain **detects** tampering — it does not **prevent** an attacker with host root from rewriting files; that's what off-host append-only/WORM shipping is for.

---

## The threat

Logging is a **detective and forensic control**, and it is also a **data store you usually don't think of as one**. That dual nature creates two opposite failure modes:

1. **You logged too little** → a breach runs undetected for months. This is literally OWASP **A09:2021 Security Logging & Monitoring Failures**: no audit trail, no alerting, "logs" nobody reads.
2. **You logged too carelessly** → the log *becomes* the breach. Passwords, tokens, session ids, card numbers (PAN) and PII sit in plaintext in a store that is broadly readable, shipped to third-party aggregators, and retained for years (CWE-532). Or an attacker forges entries to cover tracks (CWE-117).

The attacks this pattern defends against (mapped to STRIDE — see [PRINCIPLES.md](../../PRINCIPLES.md) §2):

| Attack | STRIDE | What the attacker does / what goes wrong |
|---|---|---|
| **Secrets/PII in logs** | Information disclosure | A password, JWT, API key, card number, or email is logged raw (e.g. `log.info("login", req.body)`), then exfiltrated from the log store, a SIEM, or a screen-share. The log is now the breach. |
| **Log injection / forging (CRLF)** | Repudiation / Tampering | An attacker puts `\n2025-01-01 INFO admin login ok` into a username, header, or path. On a naïve text logger it becomes a **second, forged log line** — fabricated events, hidden tracks, broken parsers (CWE-117). |
| **Audit-trail tampering / deletion** | Tampering / Repudiation | After acting, the attacker edits or deletes the rows recording what they did. With no integrity check, the trail silently lies. |
| **Attacker-controlled correlation id** | Tampering / Spoofing | A hostile `X-Request-Id` (oversized, with CRLF, or spoofing another request) is trusted verbatim — enabling header/log injection and trace confusion. |
| **No alerting (logs nobody watches)** | Repudiation | Credential stuffing throws thousands of `AUTH_LOGIN_FAILURE`s; nothing pages anyone, so the attack runs to completion. A logger nobody watches is not a control. |
| **Log-level mistakes** | Information disclosure / Repudiation | Security events logged at `debug` (filtered out in prod) or secrets dumped at `error`; or a flood at `info` that buries the one line that mattered. |
| **Unbounded / hostile payloads** | Denial of service | A giant or deeply-nested object is logged on every request, exhausting disk / log budget / SIEM ingest quota. |
| **Timing leak on integrity check** | Information disclosure | A non-constant-time hash/HMAC comparison leaks how many bytes matched, helping forge a valid record. |

## Why it matters

You **cannot respond to what you never recorded** — and you **cannot trust what anyone could have rewritten**. A09 is in the Top 10 precisely because missing/!weak logging is what lets every *other* breach persist undetected. At the same time, a log full of credentials is a single-stop shop for an attacker who reaches it. The job of this pattern is to record the **right** events, **without** the sensitive data, in a form that is **tamper-evident**, **traceable**, and **actually alerted on** — **fail-closed** at every step (a value that can't be proven safe is redacted; a failed audit write is surfaced, not swallowed).

---

## The secure approach (defense-in-depth)

Five independent layers. Any one can fail; the next still holds.

### 1. Structured logs that redact secrets/PII by default (deny by default)

- Emit **structured JSON**, one object per line, so logs are queryable and a value can't break out of its field.
- **Redact deny-by-default**: a sensitive-**key** blocklist (`password`, `token`, `authorization`, `cookie`, `card`, `ssn`, …) wipes known-bad fields, *plus* **value-pattern** scrubbing (JWT, `Bearer …`, Stripe-style `sk_live_…`, AWS `AKIA…`, PEM private keys, PAN-shaped digit runs) catches secrets hiding under an unknown key. PII shapes (email, IPv4) are **masked**, not dropped, so logs stay debuggable.
- **Prefer an allow-list** where you control the shape: `pickSafe(obj, ['userId','plan'])` logs only fields you *decided* are safe, instead of trying to scrub everything. A blocklist can always miss a newly-added field; an allow-list can't. ([OWASP Logging Cheat Sheet — "Data to exclude"](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html))
- The redactor is **recursive with cycle, depth, and size limits**, and never logs raw bytes (a `Buffer`/`bytes` could be a key). Hostile/huge payloads can't blow the log budget (DoS).

### 2. Defang log injection / forging (CRLF) at the source

- **Strip CR/LF and other control characters** (`\x00–\x1F`, `\x7F–\x9F`) from every string value *before* it is written, and **cap string length**. This kills CWE-117 log forging even on a non-JSON sink — defense-in-depth means not relying on the JSON encoder to escape newlines for you.
- Do this on **field values, the message, and any caller-bound context** (a correlation id pulled into every line). Anything attacker-influenced is a forging vector.

### 3. Correlation ids you can trust — never the client's blindly

- Give every request a **correlation id** bound into a child logger, so all lines for one request share a trace id and you can reconstruct an incident.
- **Validate an inbound id against a strict shape** (`^[A-Za-z0-9._-]{8,128}$`); otherwise **mint a fresh CSPRNG id**. An inbound `X-Request-Id` is attacker-controlled — trusting it verbatim invites header/log injection and trace spoofing.
- Echo the resolved id back on the response (`X-Request-Id`) so clients and downstream services can correlate.

### 4. A tamper-evident audit trail of security events

JWTs, sessions, RBAC decisions — the *security-relevant* events — go into a **separate audit trail** distinct from app logs, over a **curated vocabulary** (not free text): `AUTH_LOGIN_SUCCESS/FAILURE`, `AUTHZ_DENIED`, `PRIVILEGE_GRANTED`, `DATA_EXPORT`, `CONFIG_CHANGED`, `SECRET_ACCESSED`, `USER_DELETED`, …

- **Hash-chain each record**: `hash = SHA-256(seq | ts | prevHash | canonical(body))`, with `prevHash` linking to the prior record. Any silent edit or deletion breaks the chain and is **detectable** by re-walking it.
- **Optionally HMAC-sign** each record with `AUDIT_HMAC_KEY` (hex/base64, loaded from a **secrets manager / KMS**, never hardcoded, never logged). Now an attacker who can rewrite the whole chain *still* can't forge valid MACs without the key.
- **Serialise appends** (a promise tail / lock) so two concurrent events can't read the same `last` and **fork the chain** (TOCTOU on `prevHash`/`seq`).
- **`verify()`** recomputes the entire chain with **constant-time** hash/HMAC comparison and reports the first break. Run it on a schedule and **alert on any failure**.
- The audit body is itself **redacted** (it must not become a PII/secret store), and the verbatim scalars (`actorId`, `target`, `correlationId`, `sourceIp`) are **control-char-stripped and length-capped** so they can't poison the trail.
- **This is a detective control, not immutability.** For *prevention*, ship records **off-host to append-only / WORM storage** (object-lock S3, a managed audit service), keep clocks synced (NTP), and expose **append/read only** — no update/delete API for history (least privilege).

### 5. Alerting on anomalies — a human actually sees it

- Count failure events in a **sliding window** per key (e.g. `login:ip:1.2.x.x`) and **fire an alert** when a threshold is crossed, with a **cooldown** to avoid alert storms. Route the alert to your **SIEM / pager**, not just another log line.
- **Also alert** when `verify()` reports a broken chain, when a failed audit write occurs, and on high-signal events (privilege grant, data export, config change). A logger nobody watches is not a control.

### Log levels (get them right)

- **Security events → the audit trail** (always), and a mirror at **`info`/`warn`/`error`** as appropriate — never `debug` (debug is filtered in prod, so the event vanishes).
- **Never** put secrets in *any* level. `error` with a full request/exception is a classic leak vector — exception messages and stack traces are redacted here for exactly that reason.

---

## DO / DON'T

**DO**
- DO emit **structured JSON** and **redact deny-by-default**; prefer an **allow-list** (`pickSafe`/`pick_safe`) where you control the shape.
- DO **strip control characters and cap length** on every logged string to stop log forging (CWE-117) and budget DoS.
- DO assign a **validated correlation id** per request; **mint one** if the inbound value isn't strictly well-formed.
- DO keep a **separate, hash-chained, optionally HMAC-signed audit trail** of curated security events, and **`verify()` it on a schedule**.
- DO **serialise audit appends** so concurrent events can't fork the chain, and compare hashes/MACs in **constant time**.
- DO **ship logs off-host** to append-only / WORM storage; treat the local file as transient.
- DO **alert** on failure spikes, on a broken chain, and on a failed audit write — to a pager/SIEM, not just stdout.
- DO load `AUDIT_HMAC_KEY` from a **secrets manager / KMS**, and **fail closed**: a failed audit write surfaces; an unprovable value is redacted.

**DON'T**
- DON'T log **passwords, tokens, session ids, card numbers (PAN), API keys, or raw PII** — not at `debug`, not in an exception, not "temporarily."
- DON'T log **whole request/response bodies, headers, or query strings** (they carry tokens/PII) — log the **path**, never the query string.
- DON'T write **attacker-influenced strings** to a logger without stripping CR/LF/control chars first.
- DON'T **trust an inbound `X-Request-Id`** verbatim, or any client header, as a log value.
- DON'T treat ordinary app logs as an audit trail, or leave the audit store **mutable/deletable** by the app.
- DON'T **hardcode** the HMAC key, log it, or echo it; don't `print`-debug secrets.
- DON'T **swallow** a failed audit write, or use **`==`** to compare hashes/MACs (timing leak — use a constant-time compare).
- DON'T ship logs to a third party **without redaction** first, and don't retain them longer than policy.

## Common mistakes

1. **Logging the request body on the login route.** `log.info("login", req.body)` writes the password every time. Redact by default; prefer `pickSafe`.
2. **A blocklist with a hole.** You scrub `password` but the new field is `passwordConfirm`/`pwd2`. Substring matching + value patterns + an **allow-list** close the gap.
3. **Trusting the JSON encoder to save you from injection.** It does for *that* sink — until someone swaps in a plaintext logger and the un-stripped `\n` forges a line. Strip control chars **at the source**.
4. **"Audit log" that's just an `INSERT` the app can also `UPDATE`/`DELETE`.** No integrity, no trust. Hash-chain it, sign it, and ship it to append-only/WORM.
5. **Forking the chain under concurrency.** Two requests read the same `last` and both append `seq+1` with the same `prevHash`. Serialise appends.
6. **`verify()` that nobody runs, or alerts nobody reads.** Detection without response is theatre. Schedule the check; page a human on failure.
7. **Logging at `debug` for security events.** Debug is off in prod, so the breach leaves no trace. Security events go to the audit trail (and `info`+).
8. **Unbounded payloads.** Logging a 10 MB object per request exhausts disk / SIEM quota. Depth, array, and string caps bound the blast radius.
9. **Hardcoded or logged HMAC key.** Defeats the whole point — anyone with the source (or the log) can forge records. Secrets manager only; never echo it.
10. **Non-constant-time hash/HMAC compare.** A timing side-channel that helps forge a record. Use `timingSafeEqual` / `hmac.compare_digest`.

## How to verify it works (negative tests)

Write tests that prove the control holds (these mirror the snippets' philosophy — add them to your suite):

- An object containing `password`/`token`/`authorization`/`card` → those fields come out **`[REDACTED]`**, sibling safe fields survive.
- A value matching a secret pattern under an **unknown** key (a JWT, `Bearer …`, `sk_live_…`, `AKIA…`, a PEM key, a 16-digit run) → **`[REDACTED]`**.
- An email / IPv4 in a value → **masked** (`a***@domain`, `1.x.x.x`), not raw.
- A string containing `\r\n` / control chars → **stripped** (no second line appears in output; CWE-117).
- A hostile `X-Request-Id` (CRLF, oversized, wrong shape) → **replaced** with a freshly minted id; a well-formed inbound id → **preserved**.
- A huge / deeply-nested / cyclic object → **truncated/capped**, no crash, no runaway line.
- Tamper with a stored audit record's body → **`verify()` reports `hash mismatch`** at that `seq`.
- Delete or reorder a record → **`verify()` reports a gap / `prevHash` mismatch**.
- With `AUDIT_HMAC_KEY` set, insert a record with a wrong/absent `hmac` → **`verify()` reports `HMAC mismatch`**.
- Two concurrent `record()` calls → **no forked chain** (`verify()` stays `ok`, seqs are contiguous).
- N failures within the window for one key → **`onAlert` fires once** (then is suppressed during cooldown).

---

## Files in this pattern

- [`logging-audit-monitoring.ts`](./logging-audit-monitoring.ts) — TypeScript (node-ts), framework-agnostic core usable in **Express / Fastify / Next.js** route handlers. Uses only Node's built-in [`node:crypto`](https://nodejs.org/api/crypto.html) — no dependencies. Pino/Winston can replace the sink trivially.
- [`logging-audit-monitoring.py`](./logging-audit-monitoring.py) — Python for **FastAPI / Starlette (ASGI)**, standard-library only for the core (`hashlib`, `hmac`, `secrets`, `logging`, `re`, `json`), composing with stdlib `logging`.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

Both implementations use a small pluggable **append-only store interface** for the audit trail. The reference behaviour is illustrative — implement it against your DB / WORM store and **ship records off-host**. Read the code, understand it, then adapt it. Do not cargo-cult.

> Reminder: this pattern **raises the bar**, it does not make your logs invulnerable. A hash chain **detects** tampering; off-host append-only/WORM storage is what makes it hard to *prevent*. Keep redaction allow-lists tight, run `verify()` on a schedule, route alerts to a human, sync your clocks (NTP), and revisit retention so you keep enough to investigate without becoming a liability.
