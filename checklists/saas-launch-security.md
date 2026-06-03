# SaaS Pre-Launch Security Checklist

> Owner: ___________  Target launch date: ___________  Last reviewed: ___________
>
> **Security philosophy.** Defense-in-depth (multiple independent layers, no single point of failure), secure-by-default (the safe configuration is the default one), least privilege (every identity gets the minimum access it needs), fail-closed (on error or ambiguity, deny — never fall through to allow), validate at every trust boundary, never trust client input, and deny by default (allowlist, not denylist).
>
> **Honesty note.** Nothing here makes a system "unhackable." These controls *raise the bar*, shrink the attack surface, and limit blast radius. Treat security as a continuous program, not a launch gate you pass once.
>
> References: [OWASP Top 10 (2021)](https://owasp.org/Top10/), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/), [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/).

---

## 0. Pre-flight / governance

- [ ] Assign a single accountable security owner for launch sign-off.
- [ ] Maintain a data-flow diagram marking every trust boundary (client → edge → app → DB → third parties).
- [ ] Inventory all data classified by sensitivity (PII, payment, secrets, internal) and where it lives.
- [ ] Document the threat model (STRIDE or attacker-goal based); review before launch.
- [ ] Run automated dependency scanning (`npm audit` / `pip-audit` / `osv-scanner`) in CI; fail build on high/critical.
- [ ] Run SAST (e.g. Semgrep, CodeQL) and secret scanning (e.g. gitleaks, trufflehog) in CI on every PR.
- [ ] Schedule a third-party penetration test (or at minimum an internal one) before GA.
- [ ] Define a security incident runbook with on-call, severity levels, and comms templates.
- [ ] Stand up a vulnerability disclosure path (`/.well-known/security.txt`, security@ inbox).

---

## 1. Tenant isolation (multi-tenancy)

> OWASP API1:2023 Broken Object Level Authorization (BOLA) is the #1 SaaS killer. Every query that touches tenant data MUST be scoped to the caller's tenant — server-side, derived from the session, never from a client-supplied tenant ID.

- [ ] Decide and document the isolation model: separate DB / separate schema / shared schema with `tenant_id`.
- [ ] Every tenant-scoped table has a non-null `tenant_id` (or `org_id`) column with a foreign key.
- [ ] `tenant_id` is **always derived from the authenticated session/token server-side**, never trusted from request body, query string, or path when it can be spoofed.
- [ ] Enforce tenant scoping at the data layer (e.g. Postgres Row-Level Security) so an app bug cannot leak cross-tenant — defense-in-depth, not just an app-layer `WHERE`.
- [ ] Object lookups verify ownership: fetching resource `X` checks `X.tenant_id == session.tenant_id` and returns 404 (not 403) on mismatch to avoid leaking existence.
- [ ] No global/admin queries run without an explicit, audited "cross-tenant" code path.
- [ ] Caches (Redis, CDN, app-memory) are keyed by `tenant_id`; no shared cache keys across tenants.
- [ ] Background jobs, exports, and webhooks carry and re-validate tenant context.
- [ ] Object storage (S3/GCS) paths are tenant-prefixed and access is enforced by IAM/signed URLs, not obscurity.
- [ ] Test: automated test asserting tenant A cannot read/modify tenant B's objects via direct ID enumeration.

**Postgres Row-Level Security pattern (fail-closed, deny-by-default):**

```sql
-- Enable RLS and FORCE it so even the table owner is subject to policy.
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

-- Default is deny: with RLS enabled and no permissive policy, no rows are visible.
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);
```

```ts
// Set the tenant GUC per request/transaction from the SESSION, not the client body.
// Use set_config with is_local=true so it is scoped to the transaction.
// Parameterized — never string-concatenate the tenant id.
await client.query('SELECT set_config($1, $2, true)', [
  'app.current_tenant_id',
  session.tenantId, // derived from verified auth token, not req.body
]);
```

---

## 2. AuthN, RBAC & authorization

> OWASP A01:2021 Broken Access Control. Authorize on the server, for every request, deny by default.

- [ ] Authentication uses a vetted library/provider; no hand-rolled crypto or session logic.
- [ ] Passwords hashed with a memory-hard algorithm (argon2id preferred, or bcrypt cost ≥ 12); never MD5/SHA-1/plain.
- [ ] MFA available for all users and enforced for admin/privileged roles.
- [ ] Sessions: short-lived access tokens + rotating refresh tokens; refresh-token reuse detection revokes the family.
- [ ] Session cookies are `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`); no tokens in `localStorage` if avoidable.
- [ ] Logout and password change invalidate existing sessions/tokens server-side.
- [ ] Account lockout / progressive delay on repeated failed logins; alert on credential-stuffing patterns.
- [ ] RBAC roles and permissions are defined in one place; checks are **deny-by-default** (no permission match ⇒ reject).
- [ ] Authorization is enforced **per request at the server**, on both object level (BOLA) and function level (BFLA — OWASP API5:2023). The UI hiding a button is not a control.
- [ ] No privilege escalation paths: users cannot grant themselves roles or edit `role`/`is_admin` via mass-assignment.
- [ ] Allowlist bindable fields on writes; reject unknown/protected fields (guard against mass assignment).
- [ ] Server-to-server and machine identities use scoped, least-privilege API keys/tokens — not user credentials.
- [ ] Test: automated tests that a low-privilege user gets 403/404 on every privileged route and object.

**Fail-closed authorization middleware (deny by default):**

```ts
// Returns true only on an explicit, matched allow. Any error or gap => false (deny).
function can(session: Session, action: string, resource: Resource): boolean {
  try {
    if (!session?.tenantId) return false;             // unauthenticated => deny
    if (resource.tenantId !== session.tenantId) return false; // cross-tenant => deny
    const granted = ROLE_PERMISSIONS[session.role] ?? []; // unknown role => [] => deny
    return granted.includes(action);
  } catch {
    return false; // fail closed: never allow on error
  }
}

function authorize(action: string) {
  return async (req, res, next) => {
    const resource = await loadResource(req.params.id); // scoped load
    if (!resource || !can(req.session, action, resource)) {
      return res.sendStatus(resource ? 403 : 404); // 404 hides existence cross-tenant
    }
    next();
  };
}
```

---

## 3. Input validation & injection (trust boundaries)

> OWASP A03:2021 Injection. Validate and canonicalize all input at the boundary; encode all output for its sink.

- [ ] Validate every external input against a strict schema (type, length, range, format) — allowlist, reject the rest.
- [ ] **Parameterized queries / prepared statements only.** No string concatenation into SQL, ever. Use the ORM's parameter binding or `$1`-style placeholders.
- [ ] NoSQL/ORM queries reject operator injection (e.g. `$where`, `$gt` from user objects); cast/validate types first.
- [ ] OS commands avoided; if unavoidable, use `execFile` with an argument array (never a shell string), allowlisted binary.
- [ ] Output encoding is contextual: HTML-escape for HTML, attribute-escape for attributes, JS-escape for inline JS.
- [ ] Templating auto-escaping is ON; raw/`dangerouslySetInnerHTML` paths are audited and sanitized (DOMPurify).
- [ ] File uploads: validate content type by sniffing magic bytes, cap size, store outside web root, randomize names, scan for malware.
- [ ] SSRF guard: outbound fetches from user-supplied URLs use an allowlist of hosts; block link-local/metadata IPs (169.254.0.0/16, 100.64.0.0/10, RFC1918, `::1`).
- [ ] Deserialization of untrusted data uses safe formats (JSON) — never native pickle/Java serialization on untrusted input.
- [ ] Path traversal blocked: canonicalize and assert the resolved path stays within the intended base directory.

---

## 4. Billing & webhooks (Stripe et al.)

> Webhooks are an unauthenticated public endpoint until you prove otherwise. Treat the request body as hostile.

- [ ] Webhook signatures verified using the provider's library against the **raw, unparsed body** with the signing secret.
- [ ] Webhook secret loaded from env/secret store — never hardcoded; rotate-able.
- [ ] Reject webhooks whose timestamp is outside a tolerance window (replay protection); the SDK verifier handles this — keep the default tolerance.
- [ ] Webhook handling is **idempotent**: persist processed event IDs and no-op on duplicates (providers retry).
- [ ] Endpoint responds 2xx quickly and processes async (queue) to avoid timeouts triggering floods of retries.
- [ ] Entitlements/feature access are derived from **server-confirmed** subscription state, never from client claims of "I paid."
- [ ] Prices, plan IDs, and amounts are server-authoritative; never trust an amount sent from the browser.
- [ ] Handle the full lifecycle: `payment_failed`, dunning, `subscription.updated/deleted`, downgrades, proration, refunds, chargebacks.
- [ ] Fail-closed on entitlements: if subscription state is unknown/unreachable, grant no premium access (or last-known-good with a hard expiry).
- [ ] PCI scope minimized: card data never touches your servers — use Stripe Elements / Checkout / hosted fields (SAQ-A).
- [ ] Test mode and live mode keys are separated by environment; no test keys in prod, no live keys in dev.
- [ ] Webhook endpoint is rate-limited and IP-allowlisted to the provider's published ranges where feasible.

**Stripe webhook verification (raw body, signature-checked, idempotent, fail-closed):**

```ts
import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!); // from secret store
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET!;  // never hardcoded

// IMPORTANT: this route must receive the RAW body (e.g. express.raw),
// not JSON-parsed, or signature verification will fail.
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig as string, webhookSecret);
  } catch {
    return res.sendStatus(400); // bad signature => reject (fail closed)
  }

  // Idempotency: skip events we've already handled.
  const inserted = await db.query(
    'INSERT INTO processed_webhook_events (event_id) VALUES ($1) ON CONFLICT DO NOTHING',
    [event.id],
  );
  if (inserted.rowCount === 0) return res.sendStatus(200); // duplicate, no-op

  await enqueue('stripe-event', event); // process async, off the request path
  return res.sendStatus(200);
});
```

---

## 5. Audit logging

> OWASP A09:2021 Security Logging and Monitoring Failures. You cannot investigate what you did not record — and you must not log what you should not keep.

- [ ] Log all security-relevant events: logins (success/fail), MFA, password/role changes, permission grants, data exports, admin actions, billing changes, API key create/revoke.
- [ ] Each audit entry records: who (actor + tenant), what (action), which (object id), when (UTC), where (IP/UA), and outcome.
- [ ] Audit logs are **append-only / immutable** to the app (write-once store or restricted permissions); separate from app DB if possible.
- [ ] Logs are tamper-evident (hash chaining or a managed immutable log) for high-trust actions.
- [ ] **Never log secrets, full card numbers, passwords, tokens, or session IDs.** Redact PII per data-classification policy.
- [ ] Log retention period defined to meet compliance and minimization (e.g. 1 year security events) and enforced automatically.
- [ ] Time sync (NTP) across services so timestamps correlate; store in UTC.
- [ ] Audit log access is itself logged and least-privilege.
- [ ] Admin/super-admin "impersonate user" actions are loudly logged and time-boxed.

---

## 6. Backups & recovery

- [ ] Automated backups for every datastore (DB, object storage, secrets) on a defined schedule.
- [ ] Backups are **encrypted at rest** with a key separate from the primary data's key.
- [ ] Backups stored in a separate account/region with restricted, least-privilege access (limits ransomware blast radius).
- [ ] Backup write/delete uses immutability / object-lock where supported (protects against malicious deletion).
- [ ] **Restore is tested on a schedule** (a backup you've never restored is a hope, not a backup); document last successful restore.
- [ ] RPO and RTO are defined, agreed with the business, and validated by a restore drill.
- [ ] Point-in-time recovery enabled for the primary DB where available.
- [ ] Backup access and restores are audited and alert-on-use.
- [ ] Disaster-recovery runbook exists and a tabletop exercise has been run.

---

## 7. GDPR / privacy basics

> Not legal advice — confirm with counsel. These are baseline engineering controls. See [GDPR](https://gdpr.eu/) and OWASP privacy guidance.

- [ ] Lawful basis for each processing activity documented; maintain a Record of Processing Activities (RoPA, Art. 30).
- [ ] Data minimization: collect only what's needed; no "just in case" PII.
- [ ] Privacy policy and cookie/consent banner live; non-essential cookies/trackers gated behind opt-in consent.
- [ ] **Right of access / portability**: can export a user's data in a portable format on request.
- [ ] **Right to erasure**: a working delete path that purges PII across primary DB, replicas, caches, search indexes, backups (or documents backup-expiry handling), and processors.
- [ ] Data Processing Agreements (DPAs) signed with all sub-processors; sub-processor list published.
- [ ] Data residency / cross-border transfer mechanism in place (e.g. SCCs) where required.
- [ ] PII encrypted in transit and at rest; field-level encryption for the most sensitive fields.
- [ ] Breach-notification process can meet the 72-hour regulator notification window.
- [ ] Data retention schedule defined per data type; automated deletion of expired data.
- [ ] DPIA completed for high-risk processing.

---

## 8. Environment & secrets management

> OWASP A05:2021 Security Misconfiguration. Secure-by-default config, least-privilege everywhere.

- [ ] **No secrets in source control** — verified by secret-scanning in CI and a pre-commit hook; scan git history too.
- [ ] Secrets stored in a dedicated manager (AWS Secrets Manager, GCP Secret Manager, Vault, Doppler) — not `.env` files in prod.
- [ ] `.env*` files are gitignored; provide a committed `.env.example` with **placeholder** values only.
- [ ] Secrets injected at runtime via the platform; not baked into Docker images or build artifacts.
- [ ] Distinct credentials per environment (dev/staging/prod); prod secrets never present in dev/CI.
- [ ] Secret rotation policy and procedure exist; rotation tested (DB creds, API keys, signing secrets).
- [ ] Every service identity uses least-privilege IAM; no wildcard `*` admin roles for app workloads.
- [ ] Debug mode, verbose errors, and stack traces are **off in prod**; clients get generic error messages.
- [ ] Default/sample credentials removed; admin panels not exposed on public paths without auth + IP restriction.
- [ ] TLS enforced everywhere (HSTS with `includeSubDomains; preload`); HTTP redirects to HTTPS; no mixed content.
- [ ] Security headers set: `Content-Security-Policy` (no `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options: DENY` / CSP `frame-ancestors`, `Permissions-Policy`.
- [ ] CORS is an explicit origin allowlist — never reflect arbitrary `Origin`, never `*` with credentials.
- [ ] Container images scanned; run as non-root; read-only root filesystem where feasible; minimal base image.
- [ ] No `eval`, dynamic `require`/`import` of user-controlled strings, or template injection anywhere in the codebase.

---

## 9. Monitoring, alerting & observability

> OWASP A09:2021. Detection turns an incident into an inconvenience instead of a headline.

- [ ] Centralized, structured logging shipped off-host to an aggregator; logs survive instance termination.
- [ ] Real-time alerting on: auth failure spikes, 5xx surges, latency anomalies, new admin grants, secret access, RLS/authorization denials spiking.
- [ ] Error tracking (Sentry/equivalent) with PII scrubbing enabled.
- [ ] Uptime/health checks and dependency checks with paging to on-call.
- [ ] Alert on anomalous data-access volume (possible exfiltration) and on cross-tenant access attempts.
- [ ] Dashboards for the golden signals (latency, traffic, errors, saturation) plus security KPIs.
- [ ] Alert thresholds tuned to avoid fatigue; every alert has a runbook link and an owner.
- [ ] Audit/security logs are monitored, not just stored (someone or something looks at them).
- [ ] Synthetic monitoring exercises critical flows (login, checkout) and pages on failure.

---

## 10. Rate limiting & abuse prevention

> OWASP API4:2023 Unrestricted Resource Consumption. Deny-by-default budgets on every expensive operation.

- [ ] Global and per-identity (per-IP, per-user, per-tenant, per-API-key) rate limits on all public endpoints.
- [ ] Stricter limits on sensitive/expensive endpoints: login, signup, password reset, OTP, search, export, file upload, AI/LLM calls.
- [ ] Rate limiter is centralized (e.g. Redis token bucket) so it holds across horizontally-scaled instances.
- [ ] On limit exceeded: return `429` with `Retry-After`; fail closed if the limiter backend is unreachable on auth-sensitive routes.
- [ ] Request body size limits and pagination caps (max page size) to prevent resource exhaustion.
- [ ] Bot mitigation on signup/login (CAPTCHA/proof-of-work/device checks) to blunt credential stuffing and fake accounts.
- [ ] Per-tenant usage quotas tied to plan; overage is throttled, not silently absorbed.
- [ ] Expensive queries have timeouts and result-row caps; no unbounded `SELECT *` to clients.
- [ ] GraphQL (if used): query depth/complexity limits and disabled introspection in prod.

**Distributed, fail-closed rate limiter (Redis token bucket):**

```ts
import type { Redis } from 'ioredis';

// Atomic token-bucket via a Lua script (no race between read and write).
const SCRIPT = `
local tokens = tonumber(redis.call('get', KEYS[1]) or ARGV[1])
if tokens <= 0 then return -1 end
redis.call('decr', KEYS[1])
redis.call('expire', KEYS[1], ARGV[2])
return tokens - 1
`;

async function allow(redis: Redis, key: string, limit: number, windowSec: number): Promise<boolean> {
  try {
    const remaining = await redis.eval(SCRIPT, 1, `rl:${key}`, String(limit), String(windowSec));
    return Number(remaining) >= 0;
  } catch {
    return false; // limiter down => deny on sensitive routes (fail closed)
  }
}
```

---

## 11. DDoS posture & edge defense

> You cannot make a service un-DDoS-able. The goal is to absorb, shed, and degrade gracefully — defense-in-depth at the edge.

- [ ] All ingress sits behind a CDN/WAF (Cloudflare, AWS Shield + WAF, etc.); origin IPs are not publicly reachable.
- [ ] Origin firewall only accepts traffic from the CDN/edge (IP allowlist or authenticated origin pull).
- [ ] WAF rules enabled for OWASP-style attacks (SQLi/XSS signatures) plus managed bot rules — in blocking mode after a tuning period.
- [ ] L3/L4 volumetric protection enabled (provider-managed or AWS Shield Advanced for high-risk).
- [ ] L7 rate limiting and anomaly challenges at the edge (separate from app-level limits — defense-in-depth).
- [ ] Autoscaling configured with sane upper bounds + cost circuit-breakers so a flood scales out but cannot bankrupt you.
- [ ] Timeouts, connection limits, and circuit breakers between services so one slow dependency can't cascade.
- [ ] Graceful degradation plan: shed non-critical features, serve cached/static content, queue under load.
- [ ] DNS provider supports DDoS protection; TTLs tuned for fast failover; consider secondary DNS.
- [ ] Runbook for active DDoS: who to call, how to flip "under attack" mode, escalation to upstream provider.
- [ ] Load/stress test before launch to know the real ceiling and where it breaks first.

---

## 12. Launch sign-off

- [ ] All high/critical findings from scans, pentest, and this checklist are remediated or have a documented, accepted, time-boxed risk exception.
- [ ] Incident response runbook reviewed and on-call rota confirmed for launch window.
- [ ] Rollback plan tested; feature flags ready to disable risky surfaces quickly.
- [ ] Backups verified by a fresh restore within the last 30 days.
- [ ] Security owner sign-off: ___________  Date: ___________
- [ ] Re-review scheduled (set a recurring cadence — security is continuous, not a one-time gate).
