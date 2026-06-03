# Multi-Tenant Data Isolation

> Part of **saltycodestudio-fort**. Like everything in this toolkit, this pattern
> *raises the bar* — it makes the whole class of "I saw another tenant's data"
> bugs hard to introduce and easy to catch. It does **not** make anything
> unhackable. Pair it with the program described in the repo `README.md`
> (threat modeling, code review, pentest, monitoring, patching).

---

## The threat

In a multi-tenant system, one deployment serves many customers (tenants), and
their data lives in the same database, the same caches, and the same code paths.
The single most damaging failure mode is **cross-tenant data leakage**: tenant A
reading, modifying, or deleting tenant B's data. It is often a one-line bug —
a query that forgot its `WHERE tenant_id = ?` clause — and it is reported to
regulators as a data breach.

Concretely, attackers (or honest-but-curious customers) exploit:

- **Cross-tenant IDOR / BOLA.** A handler loads a record by `id` from the URL
  but never checks the record belongs to the caller's tenant.
  `GET /invoices/9182` returns *someone else's* invoice because the query was
  `WHERE id = ?` instead of `WHERE id = ? AND tenant_id = ?`.
- **A missing scope on one of a thousand queries.** Isolation enforced "by
  convention" in every handler fails the moment one developer forgets. The
  attack surface is *every query in the codebase*.
- **Tenant spoofing.** The tenant identifier is read from a client-controlled
  header / body / query param, so a caller simply sets
  `X-Tenant-Id: <victim>` and is served the victim's data.
- **Aggregate / list endpoints.** `SELECT … LIMIT 50` with no tenant filter
  returns a mixed bag; reports, exports, and search are classic leak points.
- **Shared-resource bleed.** Cache keys, object-storage paths, search indexes,
  background jobs, and webhooks that aren't tenant-namespaced serve or overwrite
  the wrong tenant's data.
- **Noisy-neighbour / blast-radius.** One tenant exhausts a shared rate budget
  (DoS for everyone), or one leaked/stolen encryption key exposes *all* tenants
  because the system uses a single global key.
- **Privilege confusion.** A tenant admin acts across tenant boundaries because
  "admin" was modelled globally instead of *scoped to a tenant*.

These map directly to the OWASP catalogue:

- **OWASP Top 10 — [A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)** (tenant isolation is access control)
- **OWASP API Security Top 10 — [API1:2023 Broken Object Level Authorization (BOLA)](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)** (the #1 API risk; cross-tenant IDOR is its multi-tenant form)
- **OWASP API Security Top 10 — [API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)**
- **OWASP API Security Top 10 — [API3:2023 Broken Object Property Level Authorization (BOPLA / mass assignment)](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)** (clients should not be able to set/overwrite `tenant_id`)
- **OWASP API Security Top 10 — [API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)** (per-tenant rate limits / quotas)
- **OWASP Top 10 — [A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)** (isolation is an architectural property, not an afterthought)
- **OWASP Top 10 — [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)** (per-tenant encryption keys / key separation)
- **OWASP ASVS v4.0.3 — V4.2 (operation-level access control), V8.1 (general data protection)**
- **OWASP Cheat Sheets — [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)**

---

## Why it matters

Tenant isolation is the *contract* of a SaaS product. A single cross-tenant leak
is, simultaneously, a confidentiality breach (you exposed customer data), an
integrity breach (one tenant could write another's data), and a trust event you
may be legally obliged to disclose (GDPR Art. 33/34, SOC 2, contractual DPAs).

What makes it especially dangerous:

- **It hides in correct-looking code.** The leaky query compiles, passes happy-
  path tests (you only ever have one tenant in dev), and ships. The bug surfaces
  only when a second tenant's IDs collide with the first.
- **The blast radius is the whole customer base.** A flaw in *shared*
  infrastructure (a global key, an unscoped cache, an admin tool) can expose
  *every* tenant at once.
- **"By convention" doesn't scale.** Relying on every developer to remember the
  tenant filter on every query, forever, is a guarantee of eventual failure.

The fix is **architectural**: make tenant scope a property of the *system*, not
a thing each handler opts into. The right default is that an un-scoped query is
*impossible to write*, and a forgotten scope *fails closed* (returns nothing /
errors) rather than leaking.

---

## The secure approach (defense-in-depth, deny-by-default)

No single control is sufficient. Layer them so that a mistake in one is caught by
another.

1. **Resolve the tenant from trusted server-side state — never from client
   input.** The tenant identity comes from the authenticated principal (the
   verified session / verified-signature JWT claim / a server-side lookup of the
   API key → tenant). Treat `X-Tenant-Id` headers, body fields, and query params
   as *attacker-controlled* and ignore them for authorization. If you support
   subdomain/path tenant routing (`acme.app.com`), still **verify** that the
   authenticated principal is a member of that tenant — routing is a hint, not an
   authorization.

2. **Carry the tenant in a request-scoped context, not a global.** Bind the
   resolved `tenantId` to the request (AsyncLocalStorage in Node, ContextVar /
   request state in FastAPI). Every data access reads the tenant from this
   context — there is no API to query "all tenants" from a request path.

3. **Make every query tenant-scoped by construction.** Don't hand-write
   `WHERE tenant_id = ?` in a thousand places. Route all access through a
   **tenant-scoped repository / query builder** that *injects* the predicate, and
   **refuses to run** if no tenant is in context (fail-closed). This is the
   primary defense: a forgotten scope becomes impossible rather than silent.

4. **Add database Row-Level Security (RLS) as a backstop.** Defense-in-depth: set
   a per-transaction session variable (`SET app.tenant_id = …`) and let
   PostgreSQL RLS policies enforce `tenant_id = current_setting('app.tenant_id')`
   on every row, for SELECT/INSERT/UPDATE/DELETE. Now even a hand-written query
   that *forgets* the filter, or a future ORM you didn't anticipate, cannot cross
   the boundary. Use a **non-superuser, non-`BYPASSRLS`** application role —
   superusers and table owners bypass RLS. Force it with `FORCE ROW LEVEL
   SECURITY`. (For stronger isolation, schema-per-tenant or database-per-tenant
   trade operational cost for a harder wall — choose per your risk model.)

5. **Object-level check on every fetch-by-id (kill IDOR/BOLA).** Even with
   scoped queries, treat *every* externally supplied identifier as untrusted:
   load with the tenant predicate and, if the row's `tenant_id` doesn't match the
   context, **deny**. Prefer returning **404** (not 403) for cross-tenant ids so
   you don't confirm the resource exists in another tenant.

6. **Never let clients write the tenant key (stop mass-assignment / BOPLA).** On
   create/update, `tenant_id` is set *by the server* from context. Strip it from
   inbound payloads; use allow-lists, not "spread the body into the row."

7. **Namespace every shared resource by tenant.** Cache keys, object-storage
   prefixes, search indexes, queue/job payloads, lock keys, and outbound webhook
   routing must include the tenant id so they can't collide or bleed.

8. **Scope rate limits and quotas per tenant.** A global limit lets one tenant
   starve the rest (noisy neighbour / DoS). Key limits and resource budgets on
   `tenantId` (and combine with per-IP / per-user from the `rate-limiting`
   pattern). This bounds the blast radius of one abusive tenant. (OWASP API4.)

9. **Separate encryption keys per tenant (key isolation).** Use envelope
   encryption: a KMS-held root key encrypts a **per-tenant data key (DEK)**; data
   is encrypted with the tenant's DEK using an AEAD cipher (AES-256-GCM /
   XChaCha20-Poly1305). Bind the tenant id into the AEAD **associated data** so a
   ciphertext encrypted for tenant A *cannot* be decrypted in tenant B's context
   (it fails the auth tag). This caps the blast radius of a key compromise to one
   tenant and enables per-tenant crypto-shredding (delete the key → the data is
   unrecoverable). (OWASP A02.)

10. **Scope everything else, too.** Background jobs and scheduled tasks carry and
    re-establish tenant context; logs/metrics/audit records are tagged with the
    tenant id; admin/cross-tenant tooling runs through a *separate, explicit,
    heavily-audited* path — never the normal request flow with the check removed.

11. **Fail closed and validate at the trust boundary.** No tenant in context →
    error, not "fetch everything." Unknown/invalid tenant → deny. A tenant
    mismatch anywhere in the stack → deny + alert (it's an attack signal).

12. **Prove it with tests.** Cross-tenant access is the one thing you must test
    explicitly and continuously (see "How to verify").

### Isolation models (pick per risk/cost)

| Model | Isolation strength | Cost / ops | Typical use |
|-------|--------------------|------------|-------------|
| Shared DB, shared schema, `tenant_id` column + RLS | Good (with RLS backstop) | Lowest | Most B2B SaaS |
| Shared DB, schema-per-tenant | Stronger (separate namespaces) | Medium | Moderate tenant count, stricter contracts |
| Database-per-tenant | Strongest (physical separation) | Highest | High-compliance / few large tenants |

> The code in this pattern implements the **shared-schema + `tenant_id` + RLS**
> model (the most common) with a scoped repository, plus per-tenant cache keys,
> rate limits, and envelope encryption. The principles port directly to the
> stronger models.

---

## DO

- **DO** derive `tenantId` from the **authenticated principal / verified token /
  server-side API-key lookup** — trusted server state only.
- **DO** carry the tenant in a **request-scoped context** and read it there.
- **DO** route all data access through a **tenant-scoped repository** that
  **injects** the predicate and **fails closed** when no tenant is set.
- **DO** enable **PostgreSQL RLS** with `FORCE ROW LEVEL SECURITY` and a
  **non-superuser, non-BYPASSRLS** app role as a backstop.
- **DO** re-check object ownership on every **fetch-by-id**; return **404** for
  cross-tenant ids.
- **DO** set `tenant_id` **server-side** on writes; **strip** it from client input.
- **DO** use **parameterized queries** exclusively.
- **DO** **namespace** cache keys, storage paths, search indexes, jobs, and
  webhooks by tenant.
- **DO** **rate-limit and quota per tenant** (plus per-IP/per-user).
- **DO** use **per-tenant encryption keys** (envelope encryption, AEAD) with the
  tenant id bound into the **associated data**.
- **DO** tag logs/metrics/audit with the tenant id and **alert on tenant
  mismatches**.
- **DO** keep cross-tenant/admin access on a **separate, explicitly-audited** path.
- **DO** **test** cross-tenant access continuously.

## DON'T

- **DON'T** trust a tenant id from a header / body / query param for authorization.
- **DON'T** hand-write `WHERE tenant_id = ?` everywhere and hope nobody forgets.
- **DON'T** rely on RLS *alone* while connecting as a superuser / table owner /
  `BYPASSRLS` role — those bypass RLS entirely.
- **DON'T** load by id without a tenant check, then "trust the URL."
- **DON'T** `INSERT`/`UPDATE` by spreading the request body into the row
  (mass-assignment lets the client set `tenant_id`).
- **DON'T** build SQL by string concatenation — parameterize.
- **DON'T** share unscoped cache keys / storage paths / search indexes across
  tenants.
- **DON'T** use one global rate limit or one global encryption key for all tenants.
- **DON'T** confirm a cross-tenant resource exists (prefer 404 over 403 there).
- **DON'T** fail open: "no tenant context" must mean *deny*, never *all rows*.
- **DON'T** reuse a nonce/IV across encryptions; never hardcode keys/secrets.

---

## Common mistakes

1. **The forgotten filter.** One handler queries `WHERE id = ?` without the
   tenant predicate. Catch it structurally (scoped repo) *and* with RLS.
2. **Trusting `X-Tenant-Id`.** Tenant taken from a client header → trivial
   spoofing. Tenant must come from the authenticated principal.
3. **Subdomain = authorization.** Mapping `acme.app.com` → tenant `acme` but not
   verifying the *user* belongs to `acme`. Routing is a hint, not auth.
4. **RLS as a superuser.** Enabling RLS but connecting with a role that bypasses
   it (superuser, owner without `FORCE`, `BYPASSRLS`). RLS is then decorative.
5. **Mass assignment of `tenant_id`.** `Object.assign(row, req.body)` /
   `Model(**body)` lets a client move a record into another tenant. Set it
   server-side; strip it from input.
6. **Unscoped shared resources.** A cache key like `user:42` (no tenant) serves
   tenant B the value tenant A cached. Same for `s3://bucket/uploads/42.png`.
7. **403 instead of 404 on cross-tenant ids.** A 403 confirms "this id exists
   somewhere," aiding enumeration. Prefer 404 for cross-tenant ids.
8. **Global rate limit / global key.** One tenant DoS-es everyone; one leaked key
   exposes everyone. Scope both per tenant.
9. **No tenant in background jobs.** A worker runs with no tenant context and
   either crashes or (worse) the repo fails open. Carry the tenant into the job
   payload and re-establish context.
10. **Only happy-path tests.** Tests run with a single tenant, so cross-tenant
    bugs are invisible. You must assert that tenant A *cannot* read tenant B.
11. **Leaky `JOIN`s and views.** A joined/aggregated query or DB view that's
    scoped on the primary table but not the joined one. Scope every table.
12. **Crypto without bound context.** AEAD without the tenant id in the associated
    data lets a ciphertext be decrypted under the wrong tenant if keys are ever
    mixed up. Bind the tenant id.

---

## How to verify it works

- **Cross-tenant read test (the essential one).** As an authenticated user of
  tenant A, request a known resource id belonging to tenant B
  (`GET /invoices/{B_id}`). Assert **404** (not the data, not a 403).
- **Cross-tenant write/delete test.** Attempt to `PATCH`/`DELETE` a tenant-B id
  while authenticated as A. Assert it does nothing and returns 404.
- **Tenant-spoof test.** Send `X-Tenant-Id: <other>` (and a body `tenant_id`)
  and confirm it is ignored — you still only see your own tenant's data.
- **Mass-assignment test.** Include `tenant_id` in a create/update body; confirm
  the stored row keeps the *server-derived* tenant.
- **No-context fail-closed test.** Invoke the repository with no tenant in
  context; confirm it **errors** (does not return all rows).
- **RLS backstop test.** With RLS enabled, run a raw query missing the filter as
  the app role; confirm RLS still returns only the current tenant's rows. Confirm
  the app role is **not** a superuser and **cannot** `SET ROLE` to one.
- **Shared-resource test.** Verify cache keys / storage paths / search indexes /
  job payloads all include the tenant id.
- **Per-tenant rate-limit test.** Saturate tenant A's budget; confirm tenant B is
  unaffected.
- **Crypto isolation test.** Encrypt under tenant A; attempt to decrypt in tenant
  B's context; confirm the AEAD tag check **fails** (no plaintext).
- **List/report test.** Hit every list/search/export endpoint with two tenants'
  data present; confirm zero cross-tenant rows ever appear.

---

## Files in this pattern

- [`multi-tenant-isolation.ts`](./multi-tenant-isolation.ts) — TypeScript (Node,
  ESM). Request-scoped tenant context via `AsyncLocalStorage`, a tenant-scoped
  query helper that injects `tenant_id` and fails closed, server-side tenant
  resolution from a verified principal, an IDOR-safe fetch-by-id (404 on
  mismatch), mass-assignment-safe writes, per-tenant cache keys, a per-tenant
  rate limiter, envelope encryption with the tenant id bound into AEAD AAD, the
  PostgreSQL RLS SQL to apply, plus Express middleware and a framework-agnostic
  core for Fastify / Next.js.
- [`multi-tenant-isolation.py`](./multi-tenant-isolation.py) — Python (FastAPI).
  The same model: a `ContextVar` tenant context, a tenant-scoped repository that
  injects the predicate and fails closed, RLS session-variable wiring, IDOR-safe
  fetch (404), mass-assignment-safe writes, per-tenant cache keys, a per-tenant
  rate-limit dependency, and envelope AEAD encryption with the tenant id as
  associated data, exposed as FastAPI dependencies/middleware.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

> The snippets are **production-grade and meant to be read, understood, and
> adapted** — not blindly pasted. Wire your real DB/KMS/Redis via environment
> configuration, keep RLS enabled as a backstop, and keep the surrounding program
> (cross-tenant tests, monitoring, key management) in place. Hardened, not
> unhackable.
