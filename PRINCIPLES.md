# Security Principles & Generic Threat Model

> **saltycodestudio-fort** — the baseline security doctrine for everything we
> design, build, and ship.
>
> A note on language: nothing here, and nothing we build, is ever
> "unhackable." Security is not a state you reach; it is a posture you
> maintain. Every control below exists to **raise the cost of attack** and
> **shrink the blast radius** when — not if — something goes wrong. We speak in
> terms of *hardened*, *defense-in-depth*, and *best-practice*, never in terms
> of guarantees. Treat any claim of perfect security as a defect in the claim.

---

## 1. Security Philosophy

These are the load-bearing beliefs. Every decision should trace back to at
least one of them.

1. **Defense-in-depth.** No single control is trusted to be sufficient. Layer
   independent controls so the failure of any one does not result in
   compromise. A WAF does not excuse unparameterized queries; TLS does not
   excuse plaintext-at-rest.
2. **Secure-by-default.** The safe configuration is the default configuration.
   Shipping insecurely should require a deliberate, documented, reviewed
   override — never the reverse. New features arrive locked down and are opened
   intentionally.
3. **Least privilege.** Every user, service, token, container, and process gets
   the minimum access required to do its job, for the minimum time, scoped to
   the minimum resources. Default to *no* access and grant up.
4. **Fail-closed.** When a security control errors, times out, or cannot reach
   its dependency, it denies. An auth service that is unreachable must reject
   requests, not wave them through. Availability is never bought with a
   security bypass.
5. **Validate at trust boundaries.** Every place data crosses from a
   less-trusted zone to a more-trusted one is a checkpoint. Validate,
   canonicalize, and authorize there — not just at the UI, not just once.
6. **Never trust client input.** The client is attacker-controlled. Headers,
   cookies, hidden fields, JWT claims, request bodies, file names, and
   timestamps are all forgeable. The server re-validates and re-authorizes
   everything.
7. **Deny by default.** Allowlists over denylists. Default routes, firewall
   rules, CORS policies, IAM policies, and feature flags start at "no" and open
   only what is explicitly required and reviewed.

> OWASP alignment: these principles map directly onto the
> [OWASP Top 10 (2021)](https://owasp.org/Top10/) — especially A01 Broken
> Access Control, A04 Insecure Design, and A05 Security Misconfiguration — and
> the [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/).

---

## 2. STRIDE — Threat Model Overview

STRIDE is Microsoft's mnemonic for the six categories of threats. We use it as
a checklist when modeling any system: walk each component and data flow and ask
"how does each of these apply here?"

| Threat | Violates | Question to ask | Primary mitigations |
|---|---|---|---|
| **S**poofing | Authentication | Can an attacker pretend to be someone/something else? | Strong auth (MFA, mutual TLS), session integrity, signed tokens, anti-replay nonces |
| **T**ampering | Integrity | Can data or code be modified in transit or at rest? | TLS, signatures/HMAC, checksums, immutable logs, input validation, parameterized queries |
| **R**epudiation | Non-repudiation | Can an actor deny having done something? | Tamper-evident audit logs, signed actions, time sync, correlation IDs |
| **I**nformation disclosure | Confidentiality | Can someone read data they shouldn't? | Encryption in transit & at rest, least privilege, output encoding, error message hygiene |
| **D**enial of service | Availability | Can someone exhaust resources or take it offline? | Rate limiting, quotas, timeouts, circuit breakers, autoscaling, input size limits |
| **E**levation of privilege | Authorization | Can a low-privilege actor gain high privilege? | Server-side authorization on every action, deny-by-default, sandboxing, no client-trusted roles |

### How to run a STRIDE pass
1. Draw the data-flow diagram: external entities, processes, data stores, and
   the flows between them.
2. Mark **trust boundaries** (see §3) on every flow that crosses a privilege
   level.
3. For each element and each crossing, enumerate applicable STRIDE categories.
4. For each threat, record the mitigation, the residual risk, and who owns it.
5. Re-run on material design changes. Threat models rot; treat them as living
   documents.

> Reference: [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)
> and the [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).

---

## 3. Trust Boundaries

A **trust boundary** is any line where the level of trust changes — where data
or control passes from a zone we control less to one we control more (or
vice-versa). Compromise tends to happen *at* these lines, so this is where
validation, authentication, and authorization concentrate.

Common boundaries to identify and harden:

- **Internet → edge** (browser/mobile/API client → load balancer/gateway):
  terminate TLS, enforce WAF/rate limits, strip and normalize headers.
- **Edge → application**: authenticate, authorize, validate and canonicalize
  all input.
- **Application → datastore**: parameterized queries only; least-privilege DB
  credentials; no schema-owner accounts at runtime.
- **Application → third-party / outbound**: validate responses, pin/verify
  TLS, time out, and treat external data as untrusted input (think SSRF —
  OWASP A10).
- **Service → service** (internal): mutual TLS and per-service identity; the
  internal network is *not* a trust grant ("the LAN is hostile" — zero trust).
- **Tenant → tenant** (multi-tenancy): every query is scoped to the
  authenticated tenant; never rely on a client-supplied tenant/account ID.
- **User → user** (same app, different authz): enforce object-level
  authorization (prevents IDOR / A01 Broken Access Control).
- **Privilege levels** (user → admin, container → host): sandbox, drop
  capabilities, separate credentials and consoles.

Rule: **data is only as trustworthy as the least-trusted boundary it has
crossed without revalidation.** When in doubt, validate again.

---

## 4. Secure-by-Default

The default path must be the safe path. Concretely:

- **Authentication required by default.** Endpoints are private unless
  explicitly and reviewably made public.
- **Encryption on by default.** TLS for transit; encryption-at-rest for stores
  holding sensitive data. HTTP redirects to HTTPS; HSTS is set.
- **Safe headers by default.** `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy`, `Strict-Transport-Security`, and a restrictive
  `Permissions-Policy` ship with every web response.
- **Cookies hardened by default.** `Secure`, `HttpOnly`, and `SameSite`
  (`Lax` or `Strict`) on session cookies.
- **CORS denies by default.** Explicit origin allowlist; never reflect the
  `Origin` header; never `Access-Control-Allow-Origin: *` with credentials.
- **Closed config.** New cloud resources start with no public access, no `0.0.0.0/0`
  ingress, and logging enabled.
- **Dependencies pinned.** Lockfiles committed; reproducible builds.

> Reference: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/).

---

## 5. Least Privilege

- **Identities, not shared accounts.** Every human and service has its own
  identity. No shared logins, no shared API keys.
- **Scoped, short-lived credentials.** Prefer short-TTL tokens and workload
  identity over long-lived static secrets. Rotate what must persist.
- **Minimal IAM.** Grant specific actions on specific resources. No wildcard
  admin roles at runtime. Separate roles for read vs. write vs. admin.
- **Runtime hardening.** Containers run as non-root, read-only root filesystem,
  dropped Linux capabilities, no privileged mode, minimal base images.
- **DB privileges.** App connects with an account that can do exactly what the
  app needs — no `DROP`, no schema migration rights at request time.
- **Time-bound elevation.** Admin/break-glass access is requested, logged,
  approved, and auto-expiring.

---

## 6. Fail-Closed

When something breaks, default to denial.

- An unreachable auth/authz service → **reject**, do not allow.
- A failed signature/token verification → **reject**, do not "best-effort" parse.
- A timeout calling a policy engine → **deny**, then alert.
- A malformed or oversized input → **reject** early, before business logic.
- Feature flags controlling security behavior default to the secure state when
  the flag service is down.

Counter-balance: fail-closed must be paired with monitoring and graceful
degradation design so that "deny" does not silently become a self-inflicted
outage. The decision is deliberate, observable, and alarmed — never an accident.

---

## 7. Secrets Hygiene

- **Never hardcode secrets.** No API keys, passwords, tokens, or private keys
  in source, config committed to VCS, container images, logs, error messages,
  URLs, or client-side code.
- **Use a secrets manager.** Vault, AWS/GCP/Azure secret stores, or at minimum
  environment variables injected at runtime from a managed source.
- **`.gitignore` and scanning.** Keep `.env` and key material out of git;
  run secret scanning (e.g. `gitleaks`, `trufflehog`) in CI and pre-commit.
- **Rotate and revoke.** Rotate on a schedule and immediately on suspected
  exposure. Assume a leaked secret is compromised the moment it leaks.
- **Least privilege for secrets, too.** Each secret is readable only by the
  workloads that need it.
- **No secrets in logs or telemetry.** Redact tokens, PII, and credentials
  before they hit logs or third-party observability tools.
- **Encrypt at rest and in transit.** Secrets are encrypted everywhere they
  live and move.

> Reference: [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

---

## 8. The Assume-Breach Mindset

Design as though an attacker is already inside. This is the heart of zero-trust
thinking and it changes how you build:

- **Segment and contain.** Network and account segmentation so a foothold in
  one component does not yield the whole estate. Minimize the blast radius.
- **No implicit trust by location.** Being "on the internal network" or "behind
  the VPN" grants nothing. Authenticate and authorize every hop.
- **Detect, don't just prevent.** Invest in logging, alerting, and anomaly
  detection. You cannot respond to what you cannot see.
- **Limit standing privilege.** Just-in-time, just-enough access shrinks what a
  compromised credential can reach.
- **Have a plan.** Incident response runbooks, defined owners, tested backups,
  and rehearsed recovery. Backups are verified by restoring them.
- **Practice.** Tabletop exercises, red-team/purple-team, and post-incident
  reviews that are blameless and produce concrete fixes.

The goal is resilience: detect quickly, contain tightly, recover cleanly.

---

## 9. Things That Are NOT Optional

A short list. These are baseline. Absence of any of these is a defect, not a
trade-off.

1. **TLS everywhere.** TLS 1.2+ (prefer 1.3) for all transport, internal and
   external. Valid, automatically renewed certificates. HSTS. No mixed content.
2. **Password & secret hashing.** Passwords hashed with a memory-hard,
   purpose-built algorithm — **Argon2id** (preferred), **scrypt**, or
   **bcrypt** — with a per-credential salt. **Never** MD5/SHA-1/SHA-256 for
   passwords; those are not password hashes.
   ([OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html))
3. **Input validation & output encoding.** Allowlist validation at every trust
   boundary; context-aware output encoding to defeat injection and XSS.
   Parameterized queries / prepared statements for **all** database access — no
   string-concatenated SQL, ever.
   ([OWASP Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html),
   [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html))
4. **Rate limiting & throttling.** On authentication, expensive operations, and
   public endpoints, to blunt brute-force, credential-stuffing, and DoS.
5. **Logging & monitoring.** Security-relevant events are logged (auth success/
   failure, authz denials, admin actions), tamper-evident, time-synced,
   centralized, alerted on, and **free of secrets/PII**.
   ([OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html);
   addresses A09 Security Logging and Monitoring Failures)
6. **Patching & updates.** Dependencies and base images are inventoried (SBOM),
   scanned (SCA / dependency audit), and patched on a defined cadence — fast for
   criticals. ([OWASP A06 Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/))

---

## 10. Code Standards (non-negotiable)

When this doctrine produces code, the code is **production-grade and correct**:

- **Parameterized queries only.** Use prepared statements / bound parameters or
  a vetted query builder/ORM. Never interpolate untrusted input into SQL, shell
  commands, LDAP filters, or any interpreter.
- **No `eval`** or dynamic code execution on untrusted input — no `eval`,
  `exec`, `Function(...)`, deserialization of untrusted data into live objects,
  or template injection.
- **No hardcoded secrets.** Read from environment/secrets manager; provide
  `.env.example` with placeholders only.
- **No insecure shortcuts.** No disabled TLS verification, no `# nosec`/
  `// eslint-disable` to mute real findings, no "temporary" auth bypasses, no
  custom crypto. Use the platform's vetted libraries.
- **Validate inputs at the boundary**, encode outputs at the sink, and handle
  errors fail-closed without leaking internals to the client.
- **Reviewed and tested.** Security-relevant changes get a second set of eyes
  and tests, including negative/abuse cases.

---

## References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)
- [OWASP Proactive Controls](https://owasp.org/www-project-proactive-controls/)
- [NIST SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)

---

*This document raises the bar. It does not promise invulnerability. Re-read §1
whenever someone is tempted to say "this is secure" — say "this is hardened"
instead, and keep layering.*
