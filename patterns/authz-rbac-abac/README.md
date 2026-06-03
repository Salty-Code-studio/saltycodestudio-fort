# Authorization: Deny-by-Default RBAC + ABAC

**Slug:** `authz-rbac-abac`
**Category:** Access Control
**OWASP:** A01:2021 – Broken Access Control · API1:2023 (BOLA) · API3:2023 (BOPLA) · API5:2023 (Broken Function Level Authorization)

---

## The Threat

Broken Access Control is the #1 risk in the OWASP Top 10 (2021) and dominates the OWASP API Security Top 10. Authorization is *who is allowed to do what, to which resource* — and it is the layer attackers probe first because it is the easiest to get subtly wrong.

The classic failures:

- **IDOR / BOLA (Broken Object Level Authorization).** `GET /api/invoices/9182` returns *someone else's* invoice because the handler loaded the row by ID but never checked that the caller owns it. Changing the ID in the URL is the entire exploit.
- **Broken Function Level Authorization.** A regular user POSTs to `/api/admin/users/123/promote`. The UI hides the button, but the endpoint has no server-side role check, so the request succeeds.
- **Privilege escalation via mass assignment (BOPLA).** A user sends `{"name":"...","role":"admin"}` to a profile-update endpoint that blindly spreads the body into the DB write. They just made themselves an admin.
- **Allow-by-default drift.** A new route ships without an authorization decorator. Because the framework allows anything not explicitly denied, the route is wide open from day one and nobody notices until it's in a breach report.
- **Client-trusted claims.** The frontend sends `?isAdmin=true` or a `role` field in a JSON body / cookie, and the backend believes it.

## Why It Matters

Authorization bugs are *direct* breaches: no malware, no phishing, no zero-day required. A logged-in user (or a leaked low-privilege token) reads or mutates data they should never touch. These bugs are:

- **Trivial to exploit** — usually just editing an ID or a JSON field.
- **High blast radius** — one missing check can expose every record of a given type.
- **Hard to spot in review** — the code "works" in the happy path; the missing check is an *absence*, and absences don't show up in tests you didn't write.

## The Secure Approach

This pattern enforces authorization through a **single central policy engine** with five principles baked in:

1. **Deny by default (fail-closed).** Every decision starts at `DENY`. Access is granted *only* if an explicit, matching rule says so. Any error, missing rule, unknown action, or unexpected exception resolves to `DENY` — never `ALLOW`.
2. **RBAC for coarse-grained capability.** Subjects hold *roles*; roles map to *permissions* (`action:resource`, e.g. `invoice:read`). Roles are checked server-side against a trusted store, never against client-supplied claims.
3. **ABAC / ownership for fine-grained, per-object decisions.** Even with the `invoice:read` permission, a non-admin may only read invoices *they own* (or that belong to their tenant). This is the layer that defeats IDOR/BOLA — and it requires the actual resource attributes, so the object must be loaded first and the check applied to *that object*.
4. **Central policy, single source of truth.** All decisions flow through one `can(subject, action, resource?)` function. No ad-hoc `if (user.role === 'admin')` scattered across handlers. One place to read, audit, and test.
5. **Least privilege + no privilege escalation.** Roles grant the minimum needed. A subject can never grant itself a role or permission it doesn't already have; role assignment is itself a guarded action, and the request body can never set privileged fields (allow-list, never trust client input).

**Defense in depth:** authentication (verifying *who*) happens at the trust boundary and is a *precondition*, not a substitute, for authorization. Authorization is enforced again at the data layer (ownership/tenant scoping in the query) so that a missed handler check is not a single point of failure.

### Decision flow

```
request
  → authenticated subject (trusted, server-derived; NEVER client-claimed role)
  → can(subject, action, resource?)
        START: decision = DENY
        1. Does any role grant the permission `action:resourceType`?   no → DENY
        2. Is there an ABAC constraint for this action?                no → ALLOW (RBAC sufficient)
        3. Does the subject satisfy the constraint for THIS object?
           (ownership / tenant / attribute)                            no → DENY
        → ALLOW
  → handler proceeds  (and the DB query is STILL tenant/owner-scoped)
```

## DO

- **DO** start every decision at `DENY` and grant only on an explicit match (fail-closed).
- **DO** route every authorization decision through one central `can()` / policy module.
- **DO** derive the subject's roles/permissions from a *trusted server-side source* (verified session/JWT claims issued by you, or a DB lookup) — re-validate at the trust boundary.
- **DO** load the resource first, then run the **ownership/tenant (ABAC) check against the real object**, for any per-object route. This is what stops IDOR/BOLA.
- **DO** scope the data-access query itself by owner/tenant (`WHERE tenant_id = $1`) as a second layer — defense in depth.
- **DO** use parameterized queries / bound parameters everywhere (no string interpolation into SQL).
- **DO** treat role assignment and permission grants as privileged, audited actions guarded by their own permission.
- **DO** use an allow-list of writable fields on every create/update so privileged fields (`role`, `isAdmin`, `tenantId`, `ownerId`) can never be set from the request body.
- **DO** return `404` (not `403`) for objects the caller may not even know exist, to avoid leaking existence — but `403` is fine when existence isn't sensitive. Be consistent.
- **DO** log every `DENY` (and sensitive `ALLOW`) for audit and anomaly detection.

## DON'T

- **DON'T** rely on `default allow` — never let an unmatched/unknown action fall through to access.
- **DON'T** trust any role, permission, `isAdmin`, `userId`, `tenantId`, or `ownerId` value that came from the client (query string, body, cookie, or unverified header).
- **DON'T** check authorization only in the UI / only at the route gate. Hidden buttons are not security; the function-level check must be on the server.
- **DON'T** do object-level authz by checking the ID *before* loading the object's real owner — always compare against the persisted record.
- **DON'T** spread the request body into a DB write (`{ ...req.body }`) — that is mass-assignment privilege escalation (BOPLA).
- **DON'T** scatter `if (role === 'admin')` checks across handlers; centralize so there's one auditable policy.
- **DON'T** build SQL by string concatenation — always parameterize.
- **DON'T** let an exception in the policy engine resolve to "allow." Catch and **fail closed**.

## Common Mistakes

| Mistake | Why it's dangerous | Fix |
|---|---|---|
| Loading by ID without ownership check | IDOR/BOLA — any ID is readable | Run ABAC ownership check on the loaded object |
| Trusting `role` from JWT *body* the client can edit, or from request body | Privilege escalation | Verify JWT signature; look up role server-side |
| Route added without authz | Allow-by-default exposure | Deny-by-default gate + test that every route is covered |
| `Object.assign(user, req.body)` | Mass assignment → `role: admin` | Allow-list writable fields only |
| `if (!isAdmin) {}` with empty/early-return-less branch | Logic falls through to allow | Fail-closed: explicit `return DENY` |
| Policy throws → caught → returns true | Exception bypass | Catch → `return DENY` |
| Tenant filter only in app code, not in query | One missed check leaks cross-tenant | Scope the query *and* the policy |

## OWASP References

- [OWASP Top 10 — A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization (BOLA)](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP API Security Top 10 — API3:2023 Broken Object Property Level Authorization (BOPLA / mass assignment)](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [OWASP API Security Top 10 — API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [OWASP Cheat Sheet — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Access Control](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html)

---

> **Note on framing:** This pattern *hardens* authorization and follows access-control best practice; it raises the bar substantially against the most common breach class. No control is "unhackable." Pair it with authentication, input validation, rate limiting, monitoring, and regular review.

## Files

- `authz-rbac-abac.ts` — TypeScript central policy engine + Express/Fastify middleware + Next.js usage (node-ts).
- `authz-rbac-abac.py` — Python central policy engine + FastAPI dependency-injection guards.
