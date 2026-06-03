# Blueprint — Multi-Tenant SaaS Backend

> Part of **saltycodestudio-fort** (`examples/saas-multitenant`). A reference
> design for the backend of a B2B SaaS where one deployment serves many customer
> organizations (tenants) from shared infrastructure.
>
> **Honest framing (read the repo `README.md` first).** This blueprint is
> *hardened*, not *unhackable*. No system is unhackable, and anyone who tells you
> otherwise is selling something. What this does is **raise the bar**: it applies
> well-understood, defense-in-depth controls so the cheap, common, automated
> attacks fail and the expensive ones get noticeably harder. It is **necessary
> but not sufficient** — you still owe it threat modeling, independent review,
> pentesting, dependency/secret scanning in CI, monitoring/alerting, and a written
> incident-response plan (see the repo `README.md` disclaimer and
> `checklists/saas-launch-security.md`).

---

## 1. What we are building

A multi-tenant SaaS backend with:

- **Tenants (organizations)** — the unit of isolation and billing. Each customer
  company is one tenant.
- **Users** — humans who belong to one or more tenants, each with **tenant-scoped
  roles** (a user can be an Owner of tenant A and a read-only Member of tenant B).
- **Tenant-scoped resources** — projects, documents, invoices, etc. Every business
  row carries a `tenant_id` and is only ever reachable within its tenant.
- **RBAC** — coarse, role-based capabilities (`owner`, `admin`, `member`,
  `billing`, `support`, plus `superadmin` for the vendor's own staff).
- **Billing** — Stripe subscriptions per tenant; entitlements (seats, plan, feature
  flags) are driven by **signature-verified webhooks**, never by the browser.
- **Audit** — an append-only, tenant-tagged audit trail of security-relevant and
  money-moving actions.

The default isolation model is **shared database, shared schema, `tenant_id`
column, with PostgreSQL Row-Level Security (RLS) as a backstop** — the most common
B2B SaaS model, lowest operational cost, good isolation when layered. The design
ports directly to schema-per-tenant or database-per-tenant if your risk/compliance
profile demands physical separation (see the model comparison in the
[`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/) pattern).

### Security philosophy (the lens for every decision below)

These are the repo's principles (`PRINCIPLES.md`); when in doubt, re-derive from them:

1. **Defense-in-depth** — never rely on one control. The scoped repository *and*
   RLS *and* object-level checks all enforce isolation; a gap in one is caught by
   the next.
2. **Secure-by-default** — the default code path is the safe one. Cross-tenant or
   unscoped access is not the easy path; it is structurally hard to even write.
3. **Least privilege** — the app's DB role is non-superuser/non-`BYPASSRLS`; Stripe
   uses a restricted key; roles grant the minimum capability; per-tenant DEKs.
4. **Fail closed** — no tenant in context, a check that errors, an unverifiable
   token or signature → **deny**. A 500 is safer than an unintended 200.
5. **Validate at trust boundaries** — parse and allow-list every inbound payload at
   the edge (client → server, Stripe → server, queue → worker) before use.
6. **Never trust client input** — `tenant_id`, roles, prices, `X-Tenant-Id`,
   entitlements, JWT claims-as-data are all hostile until verified server-side.
7. **Deny by default** — authorization starts at DENY; only an explicit matching
   rule grants access.

These map to the [OWASP Top 10 (2021)](https://owasp.org/Top10/), the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/),
and [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/).

---

## 2. Tenant model

### 2.1 Entities and relationships

```
 organizations (tenants)            users (global identity)
 ┌───────────────────────┐          ┌───────────────────────┐
 │ id (uuid, PK)         │          │ id (uuid, PK)         │
 │ slug (unique)         │          │ email (citext, unique)│
 │ name                  │          │ password_hash         │  ← argon2id (see
 │ status                │          │ mfa_secret_enc        │     password-hashing)
 │ plan, seats           │          │ status                │
 │ stripe_customer_id    │          └───────────┬───────────┘
 │ created_at            │                      │
 └───────────┬───────────┘                      │
             │           memberships (join + tenant-scoped roles)
             │          ┌──────────────────────────────────────┐
             └──────────┤ tenant_id (FK organizations)          ├────────┐
                        │ user_id   (FK users)                  │        │
                        │ roles     text[]  (scoped to tenant)  │        │
                        │ status    (active|invited|suspended)  │        │
                        │ PRIMARY KEY (tenant_id, user_id)      │        │
                        └──────────────────────────────────────┘        │
                                                                          │
 tenant-scoped business data (projects, documents, invoices, ...)        │
 ┌───────────────────────────────────────────────────────────┐          │
 │ id (uuid, PK)                                               │          │
 │ tenant_id (FK organizations, NOT NULL)  ◄───────────────────┼──────────┘
 │ owner_user_id (FK users, nullable)                          │  every business
 │ ...domain columns...                                        │  row is scoped
 │ created_at, updated_at                                      │  by tenant_id
 └───────────────────────────────────────────────────────────┘
```

Key decisions:

- **Identity is global; authorization is tenant-scoped.** A user has one account
  but distinct roles per tenant via `memberships`. "Admin" is never global — it
  means *admin of this tenant*. (This kills the "privilege confusion" failure mode
  where a tenant admin acts across tenant boundaries.)
- **Every business table has a non-null `tenant_id`.** It is the partition key for
  isolation, the RLS predicate column, and the cache/storage namespace.
- **The vendor's own staff (`superadmin`)** never use the normal request path with
  the tenant check removed. Cross-tenant/admin access runs through a **separate,
  explicitly-audited** service path (see §10).

### 2.2 How `tenant_id` is determined (and never spoofed)

The tenant is resolved from **trusted server-side state only** — never from a
client-controlled header, body field, or query param:

1. The user authenticates (session cookie or verified JWT — see
   [`authn-session`](../../patterns/authn-session/) /
   [`authn-jwt`](../../patterns/authn-jwt/)). This yields a **verified principal**
   with the set of tenants they are a member of (`tenantMemberships`).
2. A routing **hint** (subdomain `acme.app.com` or a `/:tenant` path segment) may
   indicate the desired tenant — but it is only a hint. The server **verifies** the
   principal is actually a member of that tenant; if not → deny (404).
3. The resolved `{ tenantId, userId, roles }` is bound to a **request-scoped
   context** (Node `AsyncLocalStorage` / Python `ContextVar`). Every downstream data
   access reads the tenant from this context — there is no API to query "all
   tenants" from a request path.

> `X-Tenant-Id` and a body `tenant_id` are treated as attacker-controlled and are
> **ignored for authorization**. Subdomain routing is a hint, not an authorization
> (OWASP common mistake: "subdomain = authorization").

---

## 3. Isolation strategy (defense-in-depth)

No single control is sufficient. We layer five so a mistake in one is caught by another.

| Layer | Control | What it stops | Fails… |
|------:|---------|---------------|--------|
| 1 | **Trusted tenant resolution + request-scoped context** | Tenant spoofing; "no tenant" running unscoped | closed (no context → throw) |
| 2 | **Tenant-scoped repository** (injects `tenant_id` into *every* query, by construction) | The forgotten `WHERE tenant_id = ?`; unscoped lists/reports | closed (no tenant in context → throw, never "all rows") |
| 3 | **Object-level check on fetch-by-id** | Cross-tenant IDOR/BOLA (`GET /invoices/{B_id}`) | closed (cross-tenant id → 404, not 403) |
| 4 | **PostgreSQL Row-Level Security** (backstop) | A hand-written/ORM query that bypasses the repo | closed (`current_setting` NULL → no rows match) |
| 5 | **Namespaced shared resources + per-tenant keys** | Cache/storage/search bleed; one key compromise exposing all tenants | closed (namespace derived from context) |

This is the [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/)
pattern applied end-to-end. The hardened reference implementation is in
[`tenant-scoped-data-access.ts`](./tenant-scoped-data-access.ts).

### 3.1 Layer 2 — scoped-by-construction queries (primary control)

All data access goes through a `TenantScopedRepo` that:

- reads `tenantId` from the request context and **fails closed** if there is none;
- **injects** `tenant_id = $1` into every `SELECT`/`UPDATE`/`DELETE` and sets it on
  every `INSERT`;
- uses **parameterized queries only** (bind params, never string-concatenated SQL —
  OWASP A03 Injection), and allow-lists table/column identifiers (which cannot be
  bind parameters) against a strict pattern;
- **strips client-supplied `tenant_id`/`id`** from write payloads so a client can
  never move a row into (or create one in) another tenant (BOPLA / mass assignment).

A forgotten tenant scope becomes *impossible to write*, not *silently leaky*.

### 3.2 Layer 4 — RLS backstop (least privilege)

Even if a future code path bypasses the repo (a raw query, a new ORM, an analytics
job), the database refuses to cross the boundary. Per tenant-scoped table:

```sql
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE  ROW LEVEL SECURITY;          -- even the table owner obeys
CREATE POLICY tenant_isolation ON projects
  USING      (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON projects TO app_role;
```

Critically, the **application connects as `app_role`, a non-superuser,
non-`BYPASSRLS` role** — superusers, table owners (without `FORCE`), and `BYPASSRLS`
roles skip RLS entirely, which would make it decorative. Each transaction sets
`app.tenant_id` via a **parameterized** `set_config(..., is_local => true)`; an unset
variable yields `NULL`, which matches no rows → **fail closed**.

### 3.3 Layer 5 — namespacing and per-tenant keys

- **Cache keys** are `t:{tenantId}:...`; **object-storage paths** are
  `tenants/{tenantId}/...`; **search indexes**, **queue/job payloads**, and **lock
  keys** all carry the tenant id. No bare `user:42` keys.
- **Encryption is per-tenant** via envelope encryption: a KMS root key wraps a
  per-tenant **Data Encryption Key (DEK)**; field data is encrypted with AES-256-GCM,
  and the **tenant id is bound into the AEAD associated data (AAD)** so a ciphertext
  for tenant A fails its auth tag if anyone tries to decrypt it in tenant B's
  context. This caps a key-compromise blast radius to one tenant and enables
  per-tenant **crypto-shredding** (delete the DEK → data unrecoverable). See
  [`encryption-data-protection`](../../patterns/encryption-data-protection/).

---

## 4. RBAC (deny-by-default authorization)

Authorization is two-staged and centralized (single source of truth), per the
[`authz-rbac-abac`](../../patterns/authz-rbac-abac/) pattern. The reference
middleware is in [`role-middleware.ts`](./role-middleware.ts).

- **Stage 1 — RBAC (coarse capability).** Roles map to permissions
  (`"<resource>:<action>"`, e.g. `project:read`, `billing:manage`,
  `member:invite`). If no role on the principal's *tenant membership* grants the
  permission → **DENY**.
- **Stage 2 — ABAC (per-object).** For object-scoped actions, the **loaded** object
  must also pass an ownership/tenant constraint (e.g. you may only update a document
  you own unless you are a tenant admin). This is the IDOR/BOLA defense at the
  authorization layer, complementing the scoped query at the data layer.

Roles are **always derived from the verified principal's tenant membership** — never
from a request body, header, or client-asserted JWT claim used as data. Privilege-
granting itself is a guarded permission (`role:assign`): a user can never grant
themselves a capability they do not already have a path to (anti-escalation).

Default role → permission matrix (least privilege; tune to your product):

| Permission | `owner` | `admin` | `member` | `billing` | `support`¹ |
|------------|:------:|:------:|:------:|:------:|:------:|
| `project:read`          | ✓ | ✓ | ✓ | – | ✓ |
| `project:create/update` | ✓ | ✓ | ✓ | – | – |
| `project:delete`        | ✓ | ✓ | – | – | – |
| `member:invite/remove`  | ✓ | ✓ | – | – | – |
| `role:assign`           | ✓ | ✓ | – | – | – |
| `billing:read`          | ✓ | ✓ | – | ✓ | – |
| `billing:manage`        | ✓ | – | – | ✓ | – |
| `tenant:delete`         | ✓ | – | – | – | – |

¹ `support` is the **vendor's** support staff, granted *read-only* and only via the
separate, audited cross-tenant path (§10) — not a normal tenant member.

Decisions **fail closed**: an unknown action, an object-required action with no
object loaded, an invalid subject, or any thrown exception all resolve to **DENY**,
and every decision (allow and deny) is emitted to the audit sink.

---

## 5. Billing (Stripe, webhook-driven entitlements)

Billing turns money into **entitlements** (plan, seats, feature flags) that gate the
product. The threat is granting entitlements that were not paid for. The rule:
**entitlements change only on a signature-verified webhook**, never on the browser
success redirect (which is fully client-controlled). This composes
[`payments-pci-ecom`](../../patterns/payments-pci-ecom/) +
[`webhook-signing-replay`](../../patterns/webhook-signing-replay/) +
[`idempotency-concurrency`](../../patterns/idempotency-concurrency/). The reference
handler is in [`stripe-billing-webhook.ts`](./stripe-billing-webhook.ts).

Flow:

1. **Checkout (server-initiated).** The server creates a Stripe Checkout Session /
   subscription bound to the tenant's `stripe_customer_id`, with the **price ids it
   controls** (the client never names a price or amount — server-side price truth).
   `client_reference_id`/`metadata` carries our `tenant_id` so the webhook can map
   back. Secrets (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`) come from the
   environment; the browser only ever sees the publishable key. Prefer a Stripe
   **restricted key** for least privilege.
2. **Webhook (the only place entitlements change).** On the
   `customer.subscription.created/updated/deleted` and
   `invoice.paid`/`invoice.payment_failed` events:
   - **Verify the signature against the RAW request body** with
     `stripe.webhooks.constructEvent` (HMAC over exact bytes + a timestamp tolerance
     → forgery and replay defense). A missing/invalid signature → **400, no action**
     (fail closed). The route must use a **raw body parser** — any JSON middleware
     that runs first breaks the HMAC.
   - **Idempotency:** record `event.id` once; a duplicate (processors deliver
     at-least-once, and replay is the attack) is acknowledged with 200 and does no
     work. Backed by a `UNIQUE` constraint, not just an in-memory set.
   - **Map by trusted id, re-fetch the truth.** Resolve the tenant from the Stripe
     customer/subscription mapping you stored — not from any client-influenced field.
     For sensitive transitions, **re-fetch the object from Stripe** rather than
     trusting the (already-verified, but defense-in-depth) event payload.
   - **Apply entitlements transactionally** and tenant-scoped (seats, plan, status).
     Downgrades/cancellations **fail closed** to the free/locked tier.
3. **Reconciliation.** A periodic job reconciles local entitlements against Stripe to
   self-heal missed/out-of-order webhooks. Webhooks are not guaranteed in order, so
   apply them by comparing the subscription's current state, idempotently.

PCI scope stays at **SAQ-A**: card data is collected in Stripe's hosted UI; this
backend only handles tokens/ids and never sees a PAN (OWASP A02; PCI DSS Req 3/6.4.3).

---

## 6. Audit

An **append-only, tamper-evident, tenant-tagged** audit trail of security-relevant
and money-moving actions, per [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/).
What we record (allow *and* deny):

- AuthN: login success/failure, MFA, password/credential changes, session
  revocation.
- AuthZ: every `can()` decision for sensitive actions, especially **denies** and
  **tenant mismatches** (a tenant mismatch is an attack signal → alert).
- Tenant lifecycle: create/suspend/delete, membership invite/remove,
  **`role:assign`** (privilege changes are high-value).
- Billing: checkout, subscription transitions, entitlement changes, refunds.
- Admin/cross-tenant: every superadmin action through the separate path (§10).

Each entry carries: `timestamp`, `tenant_id`, `actor_user_id`, `action`, `target`,
`outcome (allowed|denied)`, `reason`, `request_id`, source IP/UA. Rules:

- **Append-only & integrity-protected** — write to an immutable/WORM store or a
  hash-chained table; ship to a separate SIEM so a compromised app node cannot
  rewrite history.
- **No secrets/PII/CHD in logs** — never log passwords, tokens, card data, full PII.
  Redact at the boundary.
- **Tenant-scoped reads** — a tenant admin may read *their own* tenant's audit log
  (scoped query); only superadmin (audited) sees across tenants.
- **Correlate** — a `request_id` threads app logs, audit, and traces for
  incident response.

---

## 7. Threat model

Scope: the backend API, its database, the Stripe integration, and tenant isolation.
Out of scope (handled by other patterns/program items): the browser/SPA, the IdP
internals, the host/network, supply chain (covered by
`checklists/supply-chain-and-deps.md`). Trust boundaries: **client → API**,
**API → database**, **Stripe → API (webhook)**, **queue → worker**, and
**tenant → tenant** (the most important one in multi-tenancy).

Approach: STRIDE per trust boundary, plus the multi-tenant-specific abuse cases. For
each: the threat, the control, and where it lives.

| # | Threat (STRIDE) | Scenario | Primary control(s) | Pattern / file | OWASP |
|---|-----------------|----------|--------------------|----------------|-------|
| T1 | **Information disclosure / Elevation** | Cross-tenant read: `GET /invoices/{B_id}` returns tenant B's data | Scoped repo + object-level check (404) + RLS backstop | [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/), `tenant-scoped-data-access.ts` | A01, API1 |
| T2 | **Spoofing** | Attacker sets `X-Tenant-Id: <victim>` / body `tenant_id` | Tenant resolved from verified principal only; client tenant ignored | `tenant-scoped-data-access.ts` (resolveTenantContext) | A01, API1 |
| T3 | **Tampering / Elevation** | Mass-assign `tenant_id`/`role`/`isAdmin` via request body (BOPLA) | Server sets `tenant_id`; writable-field allow-list; `role:assign` guarded | `tenant-scoped-data-access.ts`, `role-middleware.ts` | API3, A01 |
| T4 | **Elevation** | Member calls an admin-only function (broken function-level authz) | Deny-by-default RBAC gate on every route | [`authz-rbac-abac`](../../patterns/authz-rbac-abac/), `role-middleware.ts` | API5, A01 |
| T5 | **Spoofing / Tampering / Repudiation** | Forged or replayed Stripe webhook → free plan upgrade | HMAC-verify raw body; timestamp tolerance; event-id idempotency | [`webhook-signing-replay`](../../patterns/webhook-signing-replay/), `stripe-billing-webhook.ts` | API2, API8, A08 |
| T6 | **Tampering** | Client names its own price/total/discount at checkout | Server-side price truth; client sends item ids only | [`payments-pci-ecom`](../../patterns/payments-pci-ecom/) | A04 |
| T7 | **Repudiation** | "I never changed that / granted that" | Append-only, tamper-evident, tenant-tagged audit log | [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/) | A09 |
| T8 | **Denial of service** | One tenant exhausts a shared budget (noisy neighbour) | Per-tenant rate limits/quotas + per-IP/user limits | [`rate-limiting`](../../patterns/rate-limiting/), [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/) | API4 |
| T9 | **Information disclosure** | One leaked key exposes *all* tenants' data | Per-tenant DEK (envelope encryption), tenant bound into AAD | [`encryption-data-protection`](../../patterns/encryption-data-protection/) | A02 |
| T10 | **Information disclosure (lateral)** | Cache/storage/search/job bleed between tenants | Tenant-namespaced keys/paths/indexes/payloads | [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/) | A01, A04 |
| T11 | **Tampering / Injection** | SQLi via a list filter or sort param | Parameterized queries only; identifier allow-list; input validation | [`injection-prevention`](../../patterns/injection-prevention/), [`input-validation`](../../patterns/input-validation/) | A03 |
| T12 | **Spoofing** | Stolen session/token reused; weak password cracked | Hardened sessions/JWT; argon2id; MFA; rotation | [`authn-session`](../../patterns/authn-session/), [`authn-jwt`](../../patterns/authn-jwt/), [`password-hashing`](../../patterns/password-hashing/), [`authn-passwordless-mfa`](../../patterns/authn-passwordless-mfa/) | A07, API2 |
| T13 | **Elevation (lateral)** | Tenant admin acts across tenants ("global admin" confusion) | Roles are tenant-scoped; cross-tenant only via separate audited path | §2.1, §10 | A01 |
| T14 | **Tampering** | Background job runs with no tenant context → fails open | Job payload carries `tenant_id`; worker re-establishes context; repo fails closed | [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/) | A01, A04 |
| T15 | **Spoofing (CSRF) / config** | Cross-site state change; permissive CORS; missing headers | CSRF tokens for cookie auth; deny-by-default CORS; security headers/CSP | [`csrf-protection`](../../patterns/csrf-protection/), [`cors`](../../patterns/cors/), [`secure-headers-csp`](../../patterns/secure-headers-csp/) | A05 |

Residual risk (be honest): a compromised app process with a live DB connection and a
set tenant context can act within *that* tenant; a compromised KMS or stolen root key
is catastrophic; an insider with superadmin can reach across tenants (which is why §10
exists and is audited). These are mitigated, not eliminated — hence monitoring,
least-privilege keys, KMS, separation of duties, and incident response.

---

## 8. How this uses the repo's patterns (link map)

This blueprint is a composition, not new invention. It wires together:

- [`multi-tenant-isolation`](../../patterns/multi-tenant-isolation/) — the spine:
  request-scoped tenant context, scoped repository, RLS, object-level checks,
  per-tenant cache/keys/limits. → `tenant-scoped-data-access.ts`
- [`authz-rbac-abac`](../../patterns/authz-rbac-abac/) — deny-by-default RBAC + ABAC,
  writable-field allow-list. → `role-middleware.ts`
- [`payments-pci-ecom`](../../patterns/payments-pci-ecom/) — server-side price truth,
  SAQ-A scope, restricted keys. → `stripe-billing-webhook.ts`
- [`webhook-signing-replay`](../../patterns/webhook-signing-replay/) — verify raw
  body, timestamp tolerance, event-id dedupe. → `stripe-billing-webhook.ts`
- [`idempotency-concurrency`](../../patterns/idempotency-concurrency/) — idempotent
  webhook + idempotent charge, `UNIQUE` constraints.
- [`logging-audit-monitoring`](../../patterns/logging-audit-monitoring/) — append-only
  tenant-tagged audit; alert on tenant mismatch.
- [`encryption-data-protection`](../../patterns/encryption-data-protection/) /
  [`secrets-management`](../../patterns/secrets-management/) — per-tenant envelope
  encryption; env/KMS-sourced secrets, never hardcoded.
- [`authn-session`](../../patterns/authn-session/) /
  [`authn-jwt`](../../patterns/authn-jwt/) /
  [`authn-passwordless-mfa`](../../patterns/authn-passwordless-mfa/) /
  [`password-hashing`](../../patterns/password-hashing/) — the auth that produces the
  verified principal the whole design depends on.
- [`input-validation`](../../patterns/input-validation/) /
  [`injection-prevention`](../../patterns/injection-prevention/) — validate/allow-list
  at the edge; parameterized queries only.
- [`api-bola-idor-mass-assignment`](../../patterns/api-bola-idor-mass-assignment/) —
  the API-layer view of T1/T3.
- [`rate-limiting`](../../patterns/rate-limiting/) — per-tenant + per-IP/user limits.
- [`cors`](../../patterns/cors/) / [`csrf-protection`](../../patterns/csrf-protection/)
  / [`secure-headers-csp`](../../patterns/secure-headers-csp/) — edge hardening.
- [`account-security`](../../patterns/account-security/) — invite, suspension,
  lockout, recovery flows for tenant members.

Build on a hardened starter: [`starters/express-ts`](../../starters/express-ts/) or
[`starters/fastify-ts`](../../starters/fastify-ts/) /
[`starters/fastapi`](../../starters/fastapi/) /
[`starters/nextjs-route-handlers`](../../starters/nextjs-route-handlers/), and gate the
release with [`checklists/saas-launch-security.md`](../../checklists/saas-launch-security.md),
[`checklists/api-security-checklist.md`](../../checklists/api-security-checklist.md), and
[`checklists/owasp-top-10.md`](../../checklists/owasp-top-10.md).

---

## 9. Request lifecycle (where each control fires)

```
                                   ┌─────────────── per-IP / per-tenant rate limit (T8)
                                   │   ┌─────────── security headers + deny-by-default CORS (T15)
 client ──HTTPS──▶ edge / API gateway   │   ┌─────── CSRF check for cookie auth (T15)
                          │             │   │
                          ▼             ▼   ▼
                  1. AUTHN: verify session/JWT  ──▶ VerifiedPrincipal (tenantMemberships)   (T12)
                          │
                          ▼
                  2. RESOLVE TENANT from principal (+ routing hint, verified)  ──▶ deny on mismatch (T2,T13)
                          │
                          ▼
                  3. runInTenantContext({tenantId,userId,roles})  ── AsyncLocalStorage / ContextVar
                          │
                          ▼
                  4. VALIDATE body/query (zod/pydantic, allow-list)             (T11)
                          │
                          ▼
                  5. AUTHZ: requirePermission(...) deny-by-default (RBAC)        (T4)
                          │
                          ▼
                  6. LOAD object (scoped repo, parameterized) ──▶ 404 if cross-tenant (T1)
                          │
                          ▼
                  7. AUTHZ (ABAC): can(subject, action, loadedObject)            (T1,T3)
                          │
                          ▼
                  8. WRITE via scoped repo inside withTenantTransaction
                          │   (server-set tenant_id; RLS backstop; allow-listed fields)  (T1,T3)
                          ▼
                  9. AUDIT the outcome (allow/deny), tenant-tagged               (T7)

   Stripe ──webhook──▶ /webhooks/stripe (RAW body) ─▶ verify sig + timestamp ─▶ idempotent by event.id
                                                       └─▶ map tenant by stored id ─▶ apply entitlements (T5,T6)
```

The reference code files implement steps 2–3, 6–8 (`tenant-scoped-data-access.ts`),
step 5/7 (`role-middleware.ts`), and the Stripe path (`stripe-billing-webhook.ts`).

---

## 10. Cross-tenant / superadmin access (the dangerous path, made safe)

Vendor staff sometimes legitimately need cross-tenant access (support, debugging,
data migration). This is **never** the normal request path with the check removed.
Instead:

- A **separate service/endpoint** explicitly designed for it, behind its own authn
  (staff IdP + MFA), with `superadmin`/`support` roles that do **not** exist in the
  tenant role model.
- Every action is **scoped to a single named tenant per request**, **time-boxed**,
  and **audited** with the staff actor, the target tenant, and a justification/ticket
  reference. Prefer **break-glass** (just-in-time, approved, expiring) access over
  standing privilege.
- Read-only by default; writes require elevated, separately-audited approval.
- The RLS `app.tenant_id` is still set to the *specific* tenant being acted on — the
  staff path does not run as a `BYPASSRLS` role.

This contains the insider/abuse blast radius (T13) and produces the evidence trail
(T7) that a support action did or did not happen.

---

## 11. Verification (prove the controls work)

These are release gates, run continuously in CI — not one-time checks. The essential
multi-tenant tests (see the `multi-tenant-isolation` pattern's "How to verify"):

- **Cross-tenant read/write (the essential one).** As a user of tenant A, request a
  known tenant-B id (`GET/PATCH/DELETE /resource/{B_id}`). Assert **404** and no
  mutation — not the data, not a 403.
- **Tenant-spoof.** Send `X-Tenant-Id: <other>` and a body `tenant_id`; confirm both
  are ignored and only tenant A's data is reachable.
- **Mass-assignment.** Include `tenant_id`, `role`, `isAdmin` in a create/update body;
  confirm the stored row keeps the server-derived tenant and no privilege was granted.
- **Function-level authz.** A `member` calls an `admin`-only route → 403/404; confirm
  the deny-by-default gate fires.
- **No-context fail-closed.** Invoke the repo with no tenant in context → it **errors**
  (does not return all rows). Run a background job with a missing tenant payload →
  it fails closed.
- **RLS backstop.** As `app_role`, run a raw query missing the filter → RLS returns
  only the current tenant's rows. Confirm `app_role` is not a superuser and cannot
  `SET ROLE`.
- **Webhook forgery/replay.** POST an unsigned and a tampered Stripe event → 400, no
  entitlement change. Replay a valid event twice → applied once (idempotent).
- **Price tamper.** Submit a checkout with a client-named price/discount → ignored;
  server computes the total.
- **Per-tenant rate limit.** Saturate tenant A's budget → tenant B unaffected.
- **Crypto isolation.** Encrypt under tenant A, attempt decrypt in tenant B's context
  → AEAD tag check fails, no plaintext.
- **Audit completeness.** Every deny and every privilege/billing change appears in the
  tenant-tagged audit log.

Pair these with the broader program: dependency/secret scanning and SAST in CI
(`checklists/supply-chain-and-deps.md`, `checklists/secrets-and-env.md`),
monitoring/alerting (alert on tenant mismatch, webhook signature failures, authz-deny
spikes), and an independent pentest before GA. Hardened, not unhackable —
keep auditing, scanning, monitoring, and patching.
