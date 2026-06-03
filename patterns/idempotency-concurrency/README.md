# Idempotency Keys & Concurrency Control

> Part of **saltycodestudio-fort**. Like everything in this toolkit, this pattern
> *raises the bar* — it makes duplicate requests and concurrent-write races fail
> safely instead of corrupting money and state. It does **not** make anything
> unhackable. Pair it with the program described in the repo `README.md` (threat
> modeling, review, pentest, monitoring, patching).

---

## The threat

Two failure modes that look harmless in a demo and become incidents in
production. Both are **business-logic / design** flaws, not memory-safety bugs,
so they slip past most scanners and land in your ledger.

### 1. Duplicate execution on retry

The network is unreliable, and almost every layer **retries automatically**:

- A user double-clicks "Pay", or hits Back and resubmits the form.
- A mobile client times out *after* the server processed the request, and retries.
- A load balancer / API gateway / reverse proxy re-sends a request it thinks failed.
- A message queue redelivers a job ("at-least-once" delivery is the default).
- A webhook provider re-sends an event it didn't get a 2xx for in time.

If the handler is **not idempotent**, each retry runs the side effect again:
the card is charged twice, the order ships twice, the wallet is credited twice,
the email is sent twice. The client saw one "Pay"; the system did two.

### 2. Lost updates & double-spend under concurrency

Two requests for the same resource run at the same time and interleave:

```
T1: read balance = 100        T2: read balance = 100
T1: 100 >= 80? yes            T2: 100 >= 80? yes
T1: write balance = 20        T2: write balance = 20   <-- both spent 80; total spent 160
```

This is a **TOCTOU** (time-of-check to time-of-use) race. The check ("enough
funds?") and the use ("debit") are not atomic, so two requests both pass the
check before either writes. Result: a negative balance, an oversold inventory
item, a coupon redeemed twice, a one-time token used twice. Attackers find these
deliberately by firing many parallel requests at the exact same instant.

These map directly to the OWASP / CWE catalogue:

- **OWASP Top 10 — [A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)** — race conditions and missing idempotency are named insecure-design flaws.
- **OWASP Top 10 — [A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)** — an idempotency key that isn't scoped to the caller lets one tenant replay or read another's operation.
- **OWASP API Security Top 10 — [API6:2023 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)** — automated retry/replay abuse of money-moving flows.
- **OWASP WSTG — Business Logic Testing**, esp. [Test Defenses Against Application Misuse](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/08-Test_Defenses_Against_Application_Misuse) and the broader [Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/) chapter (race-condition / concurrency abuse testing).
- **CWE-362** Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition); **CWE-367** TOCTOU; **CWE-837** Multiple Uses of the Same One-Time Resource.

---

## Why it matters

- **Money is involved.** Double-charges trigger chargebacks, refunds, support
  load, and lost trust. Double-credits and double-spends are direct theft.
- **It is invisible until it isn't.** Everything passes in low-traffic testing;
  the bug only appears under real concurrency and real retries — i.e. in prod.
- **Attackers automate it.** "Fire 200 parallel debit requests" is a one-liner.
  If your only guard is an application-level `if (balance >= amount)`, you lose.
- **Correctness is a security property.** Integrity (the "I" in CIA) and
  availability both depend on operations being **at-most-once** and writes being
  **serializable**. Idempotency and concurrency control are how you get there.

These controls are **necessary but not sufficient**. They complement — never
replace — authentication, per-mutation authorization, server-side amount
validation, and a double-entry ledger for anything that touches money.

---

## The secure approach

Defense-in-depth: three independent layers, each catching what the layer above
might miss. Use all three for money-moving flows.

### Layer 1 — Idempotency keys (stop duplicate *requests*)

The client sends a unique `Idempotency-Key` header (a UUID/ULID it generates
*once per logical operation* and reuses on every retry of that operation). The
server:

1. **Atomically claims** the key with `INSERT ... ON CONFLICT DO NOTHING`. The
   database `UNIQUE (principal_id, idem_key)` constraint makes exactly **one**
   concurrent request the winner — the race is decided **in the database**, not
   in racy application code.
2. **First request:** runs the side effect **in the same transaction** that owns
   the idempotency row, then records the HTTP status + response body. Side effect
   and "completed" marker commit together (or roll back together).
3. **Duplicate request:**
   - **Completed + identical request fingerprint** → replay the *stored* response
     (the client gets exactly what the first call returned; nothing re-runs).
   - **Completed + different fingerprint** → `422`. The key was reused with a
     different body — reject it; never serve the old result, never run a new one.
   - **Still in flight (valid lease)** → `409`, tell the client to retry shortly.
   - **In flight but lease expired** → the original worker crashed; reclaim the
     row (under a `FOR UPDATE` lock so only one reclaimer proceeds) and re-run.

Key properties that make this *secure*, not just *correct*:

- **Scoped to the principal.** The key is `UNIQUE (principal_id, idem_key)`, and
  `principal_id` comes from the **authenticated session, never the request body**.
  One tenant cannot replay or read another's operation (A01).
- **Request fingerprint binding.** We hash `method + path + canonical body`. A
  replayed key carrying a *different* payload is rejected — you can't smuggle a
  new operation under an old key, and a stolen key can't be repurposed.
- **Fail closed.** Ambiguous or in-flight states return `409`/`422`. We would
  rather make the client retry than risk running a side effect twice.

### Layer 2 — Optimistic concurrency control (stop concurrent *writes*)

For rows that two requests may legitimately update, add a monotonic `version`
column. Read at version *V*, compute the new state, then write
`WHERE id = ? AND version = V` and `SET version = version + 1`. If another writer
committed first, `version` has moved, your `UPDATE` matches **0 rows**, and you
**retry on freshly-read state** (bounded retries, then fail closed with `409`).
This is **compare-and-swap** at the row level: it prevents lost updates without
holding a long lock, so throughput stays high and you avoid lock-ordering
deadlocks. (Pessimistic `SELECT ... FOR UPDATE` is the alternative when conflicts
are frequent — same goal, different trade-off.)

### Layer 3 — Atomic guarded write + DB invariant (the backstop)

For the classic "debit a balance", do the check and the write in **one**
statement: `UPDATE accounts SET balance = balance - $amt WHERE id = $id AND
balance >= $amt`. There is no read-then-write window, so concurrent debits can't
both pass. Back it with a database `CHECK (balance >= 0)` so that even a logic bug
**cannot** persist a negative balance — the invariant is enforced where it can't
be bypassed. For money, also keep an append-only **double-entry ledger**: the
balance is a projection, the ledger is the source of truth and audit trail.

> Both `idempotency-concurrency.ts` (Node/TS — Express/Fastify/Next) and
> `idempotency-concurrency.py` (FastAPI) implement all three layers with
> parameterized SQL, principal scoping, fingerprint binding, lease recovery, and
> fail-closed outcomes.

---

## DO

- **DO require an `Idempotency-Key` on every mutating, money-moving, or
  side-effecting endpoint** (POST/PATCH/DELETE that charge, ship, send, credit).
  Deny by default if it is missing or malformed.
- **DO let the database decide the race** via a `UNIQUE` constraint and
  `INSERT ... ON CONFLICT DO NOTHING`. Never "check if the key exists, then
  insert" in application code — that reintroduces the TOCTOU you're fixing.
- **DO run the side effect and the idempotency bookkeeping in the same
  transaction**, so they commit or roll back atomically.
- **DO scope the key to the authenticated principal**, and take the principal
  from the session/token — never from a client-supplied field.
- **DO bind the key to a fingerprint of the request** (method + path + canonical
  body) and reject reuse with a different payload (`422`).
- **DO use optimistic locking (`version`) for concurrent updates**, retry a
  bounded number of times on conflict, then fail closed with `409`.
- **DO enforce the invariant in the database** (`CHECK (balance >= 0)`, unique
  constraints) so a logic bug can't corrupt state.
- **DO propagate the idempotency key downstream** — pass the same key to your
  PSP (Stripe, Adyen, etc.) so the *external* charge is also at-most-once.
- **DO expire idempotency records** after your retry window (24–72h) and monitor
  spikes in `409`/`422` — they signal retry storms or replay abuse.

## DON'T

- **DON'T make money-moving endpoints `GET`** or otherwise rely on HTTP method
  semantics alone for idempotency. Enforce it explicitly with a key.
- **DON'T trust a client-supplied "transaction id" or principal in the body** to
  identify the operation — it's forgeable. Scope to the authenticated principal.
- **DON'T guard a debit with only an application-level `if (balance >= amount)`**
  followed by a separate write. That is the textbook double-spend race.
- **DON'T return the stored response when the request body differs** from the
  original — that silently lies to the client. Reject with `422`.
- **DON'T silently swallow an optimistic-lock conflict** by overwriting. Retry on
  fresh state or fail closed; never clobber the other writer's update.
- **DON'T hold a row/table lock across a slow external call** (PSP, email). That
  invites deadlocks and timeouts; use idempotency + short transactions instead.
- **DON'T build SQL with string concatenation.** Parameterize everything;
  validate any unavoidable identifier (table name) against a strict allow-list.
- **DON'T treat idempotency keys as secrets** *or* as unbounded — they're attack
  surface: validate length/charset and expire them.

---

## Common mistakes

- **Check-then-insert in the app.** `SELECT` for the key, then `INSERT` if
  missing. Two concurrent requests both see "missing" and both insert/run. The
  fix is the atomic `INSERT ... ON CONFLICT`, letting the unique constraint win.
- **Idempotency record committed separately from the side effect.** If you commit
  the side effect and *then* try to write the idempotency row (or vice versa), a
  crash in between leaves them inconsistent — a duplicate or an orphan. Keep them
  in **one transaction**.
- **No fingerprint binding.** Replaying the same key with a new body either runs a
  fresh side effect (no protection) or returns a stale response for the wrong
  request (data confusion). Bind to the request hash and reject mismatches.
- **Unscoped keys.** A global key namespace lets one user collide with — or probe
  — another user's keys. Scope to the principal.
- **Stuck in-flight rows.** If a worker crashes mid-operation and you never expire
  the in-flight lease, that key is wedged forever and the client can never
  succeed. Use a `locked_until` lease and reclaim expired ones.
- **Optimistic lock that never retries.** Surfacing the first conflict as a hard
  error makes normal concurrency look like failure. Retry a few times on fresh
  state before giving up.
- **`float` for money.** Floating point loses cents. Store money as integer
  **minor units** (cents) and let the DB `CHECK` enforce non-negativity.
- **Forgetting the downstream.** You made *your* endpoint idempotent but call the
  PSP without an idempotency key — so a retry double-charges at the processor.
  Pass the key through.

---

## Verification

- **Concurrency test.** Fire N parallel identical requests (same key) and N
  parallel debits at the same balance; assert the side effect ran **once** and
  the balance never goes negative. Tools: `ab`, `hey`, `vegeta`, or a tight
  async loop. This is the core WSTG-BUSL-09 race-condition test.
- **Retry test.** Send the same `(principal, key, body)` twice sequentially;
  assert the second returns the **stored** response with `Idempotency-Replayed:
  true` and no new side effect.
- **Reuse/abuse test.** Same key, different body → `422`. Another principal's key
  → treated as a *new* key (no cross-tenant access).
- **Crash-recovery test.** Kill a worker mid-operation; assert the in-flight lease
  expires and a later retry succeeds (no permanent wedge, no double-run).
- **Invariant test.** Confirm the DB `CHECK`/unique constraints reject bad state
  even when application code is deliberately bypassed.
- **Monitoring.** Alert on `409`/`422` spikes and on any `CHECK` violation in the
  logs — these are your highest-signal indicators of retry storms or attack.

---

## OWASP & references

- OWASP Top 10 — [A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- OWASP Top 10 — [A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- OWASP API Security Top 10 — [API6:2023 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)
- OWASP Web Security Testing Guide — [Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/) (race conditions / application misuse)
- OWASP Cheat Sheets — [Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html), [Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html)
- CWE — [CWE-362 Race Condition](https://cwe.mitre.org/data/definitions/362.html), [CWE-367 TOCTOU](https://cwe.mitre.org/data/definitions/367.html), [CWE-837 Multiple Uses of Same One-Time Resource](https://cwe.mitre.org/data/definitions/837.html)
- Stripe Engineering — [Designing robust and predictable APIs with idempotency](https://stripe.com/blog/idempotency) (the reference real-world implementation)

> **Reality check:** these controls harden integrity against the cheap, automated,
> high-value attacks — duplicate retries and parallel double-spend. They do not
> make a system unhackable. Layer them with authentication, per-mutation
> authorization, server-side validation, a double-entry ledger, and monitoring.
