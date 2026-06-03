# API Object-Level Authorization: BOLA/IDOR, Mass Assignment, Excessive Data Exposure

**Slug:** `api-bola-idor-mass-assignment`
**Category:** API Security / Access Control
**OWASP:** API1:2023 (BOLA) · API3:2023 (BOPLA / mass assignment + excessive property exposure) · A01:2021 Broken Access Control

---

## The Threat

The single most common — and most damaging — class of API vulnerability is **getting object-level authorization wrong**. The endpoint authenticates the caller correctly, then forgets to check whether *this* authenticated caller is allowed to touch *this specific object*. Four closely related failures dominate the OWASP API Security Top 10:

- **BOLA / IDOR (Broken Object Level Authorization / Insecure Direct Object Reference).** `GET /api/orders/9182` loads order `9182` by its primary key and returns it. The caller is logged in, so the auth check "passes" — but the order belongs to a *different* user. The entire exploit is incrementing or guessing an ID. This is **API1:2023**, the #1 API risk. Authentication answers *who are you*; it does **not** answer *may you have this object*. Those are different questions, and BOLA is what happens when code conflates them.

- **Mass assignment (BOPLA — Broken Object Property Level Authorization).** A profile update endpoint does `Object.assign(user, req.body)` or `User(**body)`. The client sends `{"displayName":"x","role":"admin","accountBalance":999999,"emailVerified":true}` and the server faithfully writes every field. The client just promoted itself, verified its own email, and set its own balance. This is **API3:2023**: the API binds client input to internal object properties without an allowlist.

- **Excessive data exposure.** The endpoint returns the whole DB row — `passwordHash`, `mfaSecret`, `stripeCustomerId`, `internalNotes`, another user's PII — because it serializes the ORM model directly (`res.json(user)`). The client UI only renders three fields, but the wire payload contains everything. Attackers read the raw JSON, not the rendered UI. This is the *response* side of **API3:2023**.

- **Unbounded queries / missing pagination caps.** `GET /api/items?limit=100000000` (or no limit at all) lets a caller pull the entire table in one request — a data-exfiltration and denial-of-service primitive. Closely related to **API4:2023 (Unrestricted Resource Consumption)**.

## Why It Matters

These bugs are *direct breaches with no exotic tooling required*:

- **Trivial to exploit.** Edit an ID in the URL; add a field to a JSON body; bump a `limit` query param. No malware, no phishing, no zero-day.
- **Massive blast radius.** A single missing ownership check can expose **every** record of a type. A single mass-assignment sink can grant **admin** to anyone.
- **Invisible in review and in tests.** The vulnerability is an *absence* — a check that was never written. The happy-path test (user reads their own order) passes perfectly. The missing test (user reads someone else's order) is the one nobody wrote.
- **Authentication is not a defense.** Most BOLA victims have perfectly good auth. The token is valid; it just belongs to the wrong person for this object.

## The Secure Approach

Defense in depth across four layers, all **secure-by-default** and **fail-closed**:

1. **Verify ownership, not just authentication — at the object.** Never "load by ID, then trust." Load the object scoped to the caller's tenant/owner *in the same query* (`WHERE id = $1 AND tenant_id = $2`), or load then assert ownership before doing anything else. A missing/foreign object resolves to **404** (don't leak existence) and the handler stops. The ownership check runs against the *persisted record's real owner*, never against an ID supplied by the client.

2. **Block mass assignment with an explicit allowlist (never a denylist).** Client input is parsed through a schema that names *exactly* the fields the client may write (`displayName`, `bio`). Privileged/server-owned fields (`role`, `id`, `ownerId`, `tenantId`, `balance`, `emailVerified`, `createdAt`) are **structurally unrepresentable** in the input type — unknown keys are stripped or rejected. The write uses only the validated, allowlisted object; the server sets owner/tenant/timestamps itself.

3. **Avoid excessive data exposure with response DTOs (allowlist on the way out).** Never serialize the raw DB/ORM object. Map it through an explicit output projection that names the fields safe to return. Sensitive fields can't leak by accident because they were never added to the DTO. This is an *allowlist on output* mirroring the allowlist on input.

4. **Cap pagination and enforce stable, bounded reads.** Every collection endpoint clamps `limit` to a hard maximum (e.g. ≤ 100, default 20), rejects nonsensical values fail-closed, and uses keyset/cursor or bounded offset pagination. No request can ever pull an unbounded result set.

**Defense in depth:** the ownership scope lives in the *query* (so a missed handler check still can't cross tenants), the input allowlist lives in the *schema*, the output allowlist lives in the *DTO*, and the cap lives in the *pagination parser*. No single layer is a single point of failure.

### Request flow

```
request (authenticated subject — trusted, server-derived; NEVER client-claimed)
  → parse + validate input through an ALLOWLIST schema   (drops role, id, ownerId, ...)
  → load object SCOPED to subject (WHERE id=$1 AND tenant_id=$2)
        not found / not owned  → 404 (fail-closed, no existence leak)
  → assert ownership on the loaded record (defense in depth)
  → mutate using ONLY the allowlisted fields; server sets owner/tenant/timestamps
  → serialize through an OUTPUT DTO (allowlist) — never the raw row
  → for collections: clamp limit ≤ MAX, scope query by tenant, cursor-paginate
```

## DO

- **DO** verify *ownership/tenant* on every per-object route, in addition to authentication. Authentication ≠ authorization.
- **DO** scope the load query by owner/tenant in the SQL itself (`WHERE id = $1 AND tenant_id = $2`) using **parameterized queries only**.
- **DO** assert ownership against the *loaded record's real owner*, not against any ID from the client.
- **DO** return **404** for objects the caller may not access, so you don't leak which IDs exist (use 403 only where existence isn't sensitive — be consistent).
- **DO** parse all write input through an **allowlist schema** (Zod / Pydantic) that names only client-writable fields; strip/reject unknown keys (`strict()` / `extra="forbid"`).
- **DO** have the *server* set `ownerId`, `tenantId`, `role`, timestamps, and any privileged field — never the client.
- **DO** serialize responses through an explicit **output DTO** that allowlists safe fields; never `res.json(row)` / `return orm_obj`.
- **DO** clamp `limit` to a hard maximum and reject out-of-range values fail-closed; default to a small page size.
- **DO** prefer keyset/cursor pagination; if using offset, bound it too.
- **DO** use opaque or non-sequential identifiers (UUIDv4 / ULID) as a *secondary* control — they raise the cost of enumeration but are **not** a substitute for ownership checks.
- **DO** log denied/foreign-object access attempts for anomaly detection.

## DON'T

- **DON'T** "load by ID, then trust." A valid session for the wrong object is the entire BOLA exploit.
- **DON'T** trust any `ownerId`, `userId`, `tenantId`, `role`, `isAdmin`, or `id` value that arrived from the client (body, query, cookie, or unverified header).
- **DON'T** spread the request body into a write: `{ ...req.body }`, `Object.assign(obj, body)`, `User(**body)`, `Model.update(**body)`. That is mass assignment (BOPLA).
- **DON'T** use a *denylist* of forbidden fields — you'll forget one. Use an allowlist.
- **DON'T** serialize raw DB/ORM objects to the client — they carry `passwordHash`, secrets, internal flags, and other users' data.
- **DON'T** rely on the frontend to "only show" safe fields. Attackers read the JSON, not your UI.
- **DON'T** trust client-supplied `limit`/`offset`/`pageSize` without clamping — `?limit=999999999` is exfiltration + DoS.
- **DON'T** assume UUIDs/random IDs are authorization. Unguessable ≠ unauthorized; leaked/shared IDs still need an ownership check.
- **DON'T** build SQL by string concatenation/f-strings — always parameterize.
- **DON'T** let a missing/foreign object fall through to a 200 or an empty-but-leaky response — fail closed.

## Common Mistakes

| Mistake | Why it's dangerous | Fix |
|---|---|---|
| `db.orders.find(id)` then return it | BOLA/IDOR — any ID is readable | Scope query by tenant/owner; 404 if not owned |
| Checking ownership against `req.body.ownerId` | Client lies; trivially bypassed | Compare against the persisted record's owner |
| `Object.assign(user, req.body)` / `User(**body)` | Mass assignment → `role: "admin"` | Allowlist input schema; server sets privileged fields |
| Denylist of "bad" fields | You'll miss one; new fields default-open | Allowlist; unknown keys stripped/rejected |
| `res.json(userRow)` | Leaks `passwordHash`, secrets, PII | Map through an output DTO |
| Trusting the UI to hide fields | Attacker reads raw JSON | Shape the payload server-side |
| No / unbounded `limit` | Full-table exfiltration + DoS | Clamp `limit ≤ MAX`, small default |
| "UUIDs make it safe" | Unguessable ≠ authorized | Keep the ownership check regardless |
| Exception in the guard → caught → proceed | Fail-open bypass | Catch → deny / 404, fail closed |

## OWASP References

- [OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization (BOLA)](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP API Security Top 10 — API3:2023 Broken Object Property Level Authorization (BOPLA: mass assignment + excessive data exposure)](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [OWASP API Security Top 10 — API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [OWASP Top 10 — A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Cheat Sheet — Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

---

> **Note on framing:** This pattern *hardens* API object-level authorization and follows best practice; it raises the bar substantially against the most common API breach class. No control is "unhackable." Pair it with authentication, central RBAC/ABAC policy (see `authz-rbac-abac`), input validation, rate limiting, logging, and regular review.

## Files

- `api-bola-idor-mass-assignment.ts` — TypeScript (node-ts): ownership-scoped fetch, Zod allowlist input schemas, output DTO projection, pagination clamp, plus ready-to-mount Express and Fastify handlers and a Next.js route example.
- `api-bola-idor-mass-assignment.py` — Python (FastAPI): ownership-scoped repository, Pydantic v2 allowlist input models (`extra="forbid"`), response DTO models, pagination dependency with hard caps, and dependency-injected ownership guard.
