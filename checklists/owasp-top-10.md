# OWASP Top 10 (2021) — Hardening Checklist

> A concrete, checkable review gate for the
> [OWASP Top 10 (2021)](https://owasp.org/Top10/). Run it against a service,
> a PR, or an inherited codebase. Each item is something you can verify with
> evidence (a test, a config line, a log entry, a query), not a vibe.
>
> **No system is unhackable.** Finishing this list makes you *meaningfully
> harder to attack* — it does not make you invulnerable. It is one layer of the
> larger program described in the [root README](../README.md) (threat modeling,
> independent review, pentest, SCA, monitoring, IR). Frame every result as
> *hardened / best-practice*, never as *secure / done*.

This checklist follows the toolkit doctrine in [`PRINCIPLES.md`](../PRINCIPLES.md):
**defense-in-depth, secure-by-default, least privilege, fail-closed, validate at
trust boundaries, never trust client input, deny by default.**

### Pattern slugs referenced below

Each control links to the secure pattern in [`patterns/`](../patterns/) that
implements it. (Patterns are documented separately; the slugs are stable.)

| Slug | Pattern |
|---|---|
| [`authentication`](../patterns/authentication/) | Authentication, session & token handling |
| [`authorization`](../patterns/authorization/) | Deny-by-default authorization (RBAC/ABAC, object-level) |
| [`input-validation`](../patterns/input-validation/) | Allow-list input validation at trust boundaries |
| [`output-encoding`](../patterns/output-encoding/) | Context-aware output encoding / escaping |
| [`parameterized-data-access`](../patterns/parameterized-data-access/) | Parameterized queries / prepared statements |
| [`rate-limiting`](../patterns/rate-limiting/) | Rate limiting & abuse prevention |
| [`secrets-handling`](../patterns/secrets-handling/) | Secrets management (no hardcoding, rotation) |
| [`secure-headers`](../patterns/secure-headers/) | Secure HTTP response headers + cookies |
| [`cors`](../patterns/cors/) | Deny-by-default CORS |
| [`file-upload`](../patterns/file-upload/) | Hardened file-upload handling |
| [`webhook-signature-verification`](../patterns/webhook-signature-verification/) | Inbound webhook signature verification |

---

## A01:2021 — Broken Access Control

**What it is.** The application does not correctly enforce *what an authenticated
user is allowed to do or see*. The user is who they claim to be, but they reach
data or actions outside their authority. #1 on the
[OWASP Top 10](https://owasp.org/Top10/A01_2021-Broken_Access_Control/).
Includes IDOR (object references with no ownership check), missing function-level
authorization, privilege escalation, and tenant cross-over.

**How it happens.**
- Authorization checked on the client / hidden form fields / JWT claims the
  server trusts blindly, or not checked server-side at all.
- Object IDs taken straight from the request (`/orders/{id}`) with no "does this
  user own this object?" check (IDOR).
- Tenant or account ID supplied by the client and used as-is in the query.
- Admin/privileged routes protected only by being "unlinked" or obscure.
- Default-allow routing: a new endpoint ships reachable before authz is wired.

**Concrete prevention (check each).**
- [ ] **Deny by default.** Every route/handler/RPC requires an explicit,
      server-side authorization decision; the default for an unmatched/unguarded
      route is **deny**, not allow. ([`authorization`](../patterns/authorization/))
- [ ] **Object-level (ownership) checks on every access.** For every
      `GET/PUT/PATCH/DELETE /resource/{id}`, verify the authenticated principal
      owns or is granted that specific object — never trust the ID alone (defeats
      IDOR). ([`authorization`](../patterns/authorization/))
- [ ] **Tenant scoping is server-derived.** Multi-tenant queries are scoped to
      the tenant from the *authenticated session/token*, never from a
      client-supplied `tenant_id`/`account_id`. ([`authentication`](../patterns/authentication/), [`authorization`](../patterns/authorization/))
- [ ] **Roles/permissions come from the server.** Never trust a `role`, `isAdmin`,
      or scope claim that the client can set; resolve authority from trusted
      server state on each request. ([`authentication`](../patterns/authentication/))
- [ ] **Function-level checks on privileged actions** (admin, billing, export,
      impersonation) — independent of UI visibility. ([`authorization`](../patterns/authorization/))
- [ ] **Fail closed.** If the authz check errors or its dependency (policy engine,
      DB) is unreachable, deny — never fall through to allow.
- [ ] **CORS does not grant authorization.** A permissive CORS policy is not an
      access-control layer; authz still runs server-side. ([`cors`](../patterns/cors/))
- [ ] **Negative tests exist.** Automated tests assert that user A cannot read/
      mutate user B's objects and that non-admins get `403` on admin routes.
- [ ] **Authz denials are logged** (see A09) for detection of probing.

---

## A02:2021 — Cryptographic Failures

**What it is.** Sensitive data is exposed because crypto is missing, weak, or
misconfigured — in transit or at rest. Formerly "Sensitive Data Exposure."
([OWASP A02](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/))

**How it happens.**
- Plaintext transport (no TLS, or TLS downgradeable / mixed content).
- Passwords stored with fast/general hashes (MD5, SHA-1, SHA-256) or worse, plaintext.
- Home-grown crypto, ECB mode, static IVs, hardcoded keys, predictable tokens.
- Sensitive data (PII, tokens, card data) stored unencrypted at rest or logged.
- Tokens/IDs generated with non-cryptographic randomness (`Math.random`).

**Concrete prevention (check each).**
- [ ] **TLS everywhere**, 1.2+ (prefer 1.3), internal and external; HTTP →
      HTTPS redirect; `Strict-Transport-Security` (HSTS) set; no mixed content. ([`secure-headers`](../patterns/secure-headers/))
- [ ] **Passwords hashed with a memory-hard KDF** — **Argon2id** (preferred),
      `scrypt`, or `bcrypt` — with a per-credential salt and tuned cost. **Never**
      MD5/SHA-1/SHA-256 for passwords.
      ([OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [`authentication`](../patterns/authentication/))
- [ ] **No custom crypto.** Use vetted platform libraries (libsodium/`crypto`/
      `cryptography`); AEAD modes (e.g. AES-GCM, ChaCha20-Poly1305) with unique nonces.
- [ ] **CSPRNG for all security tokens/IDs** (session IDs, reset tokens, API keys,
      nonces) — `crypto.randomBytes` / `secrets` / `os.urandom`, never
      `Math.random`/`rand()`. ([`authentication`](../patterns/authentication/))
- [ ] **Sensitive data encrypted at rest** (DB/disk/backups/object storage) with
      managed keys; classify what is sensitive first.
- [ ] **Keys/secrets are never hardcoded** and never in VCS, images, or logs;
      sourced from a secrets manager and rotated. ([`secrets-handling`](../patterns/secrets-handling/))
- [ ] **No secrets or PII in logs, URLs, or error messages** (see A09).
- [ ] **Disable weak TLS ciphers/versions**; never disable cert verification "to
      make it work."
- [ ] **Constant-time comparison** for secrets/MACs/tokens (e.g.
      `crypto.timingSafeEqual`, `hmac.compare_digest`).

---

## A03:2021 — Injection

**What it is.** Untrusted input is interpreted as code/commands by an interpreter
— SQL, NoSQL, OS shell, LDAP, ORM, XPath, or template engines — because data and
control are not separated. Cross-Site Scripting (XSS) is injection into the
browser. ([OWASP A03](https://owasp.org/Top10/A03_2021-Injection/))

**How it happens.**
- String-concatenated/interpolated SQL: `"... WHERE id = " + userId`.
- Building shell commands from input (`exec("convert " + filename)`).
- Reflecting user input into HTML without context-aware encoding (XSS).
- `eval`, `Function(...)`, dynamic `require`, or template engines fed raw input.
- NoSQL operators smuggled in via object-typed JSON (`{ "$gt": "" }`).

**Concrete prevention (check each).**
- [ ] **Parameterized queries / prepared statements for ALL database access** —
      bound parameters or a vetted ORM/query-builder safe API. **Zero**
      string-concatenated or interpolated SQL anywhere. (Non-negotiable house
      rule.) ([`parameterized-data-access`](../patterns/parameterized-data-access/))
- [ ] **Allow-list identifiers that can't be parameterized** (table/column/sort
      direction) against a fixed enum — never interpolate raw input as SQL identifiers.
      ([`input-validation`](../patterns/input-validation/), [`parameterized-data-access`](../patterns/parameterized-data-access/))
- [ ] **No shell string-building.** Use `execFile`/`spawn` with an argument array
      / `subprocess.run([...], shell=False)`; never pass untrusted input to a shell. ([`input-validation`](../patterns/input-validation/))
- [ ] **Context-aware output encoding** at every sink — HTML, attribute, JS, URL,
      CSS — to defeat XSS; prefer auto-escaping template engines and never disable
      escaping (`dangerouslySetInnerHTML`, `|safe`, `v-html`) on untrusted data. ([`output-encoding`](../patterns/output-encoding/))
- [ ] **Content-Security-Policy** as a second XSS layer (defense-in-depth). ([`secure-headers`](../patterns/secure-headers/))
- [ ] **No `eval` / dynamic code execution / template injection on untrusted
      input.** (House rule.) ([`input-validation`](../patterns/input-validation/))
- [ ] **Type- and shape-validate JSON** so query operators/objects can't be
      smuggled into NoSQL filters; cast to expected primitive types. ([`input-validation`](../patterns/input-validation/))
- [ ] **Least-privilege DB account** so injection blast radius is limited (no
      `DROP`, no DDL at request time) — defense-in-depth, not a substitute for the above.

---

## A04:2021 — Insecure Design

**What it is.** Flaws baked into the *design* — missing or ineffective security
controls — that no amount of clean implementation can fix. Distinct from bugs:
the code can be correct and the design still unsafe.
([OWASP A04](https://owasp.org/Top10/A04_2021-Insecure_Design/))

**How it happens.**
- No threat model; trust boundaries never identified.
- Business logic that assumes a happy path (no abuse cases: race conditions on
  redemption, negative quantities, replay, workflow step-skipping).
- No rate limiting / resource limits designed in.
- Security treated as a late add-on rather than a requirement.

**Concrete prevention (check each).**
- [ ] **Threat model exists** for the feature/system (STRIDE pass per
      [`PRINCIPLES.md` §2](../PRINCIPLES.md)); trust boundaries are drawn and each
      crossing has a documented control.
- [ ] **Abuse cases are enumerated and tested**, not just happy paths (replay,
      double-spend, negative/oversized values, out-of-order workflow steps,
      TOCTOU/race conditions).
- [ ] **Rate limits and resource quotas are designed in** for expensive/abusable
      flows from day one, not bolted on after an incident. ([`rate-limiting`](../patterns/rate-limiting/))
- [ ] **Secure-by-default posture**: new features arrive locked down (auth
      required, deny-by-default) and are opened deliberately. ([`authorization`](../patterns/authorization/), [`authentication`](../patterns/authentication/))
- [ ] **Input size/shape limits** are part of the contract (max body size, max
      array length, max string length, allowed types). ([`input-validation`](../patterns/input-validation/))
- [ ] **Defense-in-depth by design** — no single control is load-bearing; assume
      each layer fails.
- [ ] **Security requirements are written down** and reviewed alongside the
      feature spec, with a second set of eyes on security-relevant design.

---

## A05:2021 — Security Misconfiguration

**What it is.** The stack is insecure because of how it's *configured* (or
defaulted): unnecessary features on, defaults left in place, verbose errors,
missing hardening. ([OWASP A05](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/))

**How it happens.**
- Default credentials / sample accounts left enabled.
- Debug mode, stack traces, directory listings, or admin consoles exposed in prod.
- Missing security headers; permissive CORS (`Access-Control-Allow-Origin: *`).
- Unnecessary ports/services/features enabled; cloud buckets/DBs publicly open.
- Verbose error messages leaking internals (stack traces, SQL, versions).

**Concrete prevention (check each).**
- [ ] **Secure HTTP headers on every response by default**:
      `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
      `Referrer-Policy`, `Strict-Transport-Security`, restrictive
      `Permissions-Policy`; omit/neutralize `X-Powered-By`/`Server`. ([`secure-headers`](../patterns/secure-headers/))
- [ ] **Cookies hardened by default**: `Secure`, `HttpOnly`, `SameSite=Lax|Strict`
      on session cookies. ([`secure-headers`](../patterns/secure-headers/), [`authentication`](../patterns/authentication/))
- [ ] **CORS denies by default** — explicit origin allow-list, never reflect the
      `Origin` header, never `*` with credentials. ([`cors`](../patterns/cors/))
- [ ] **Debug off in prod**; **generic error responses** to clients (no stack
      traces, SQL, or versions) while logging detail server-side (fail-closed). ([`output-encoding`](../patterns/output-encoding/))
- [ ] **No default/sample credentials, accounts, or routes** in any environment.
- [ ] **Attack surface minimized** — unused features/ports/services/endpoints
      disabled (least privilege).
- [ ] **Cloud resources start closed** — no public buckets, no `0.0.0.0/0`
      ingress, logging enabled by default.
- [ ] **Config comes from env/secrets manager**, not committed files; `.env` is
      git-ignored, only `.env.example` with placeholders is committed. ([`secrets-handling`](../patterns/secrets-handling/))
- [ ] **Hardened, reproducible builds** — pinned dependencies, lockfiles committed,
      minimal/non-root container images.
- [ ] Reference: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/).

---

## A06:2021 — Vulnerable and Outdated Components

**What it is.** You're running dependencies, runtimes, or OS/base images with
known vulnerabilities, or you don't even know what you're running.
([OWASP A06](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/))

**How it happens.**
- No inventory (SBOM) of direct *and* transitive dependencies.
- Unpinned versions; no lockfile; "we'll update eventually."
- No scanning in CI; CVEs land and sit unnoticed.
- End-of-life runtimes/base images with no patches available.

**Concrete prevention (check each).**
- [ ] **Inventory everything (SBOM)** — direct and transitive deps, runtimes, base
      images are enumerated.
- [ ] **Pin versions; commit lockfiles** (`package-lock.json`, `poetry.lock`,
      `go.sum`, etc.) for reproducible builds.
- [ ] **SCA / dependency audit runs in CI** (`npm audit`, `pip-audit`,
      Dependabot, Trivy, OSV-Scanner) and **fails the build** on criticals.
- [ ] **A patch cadence is defined and followed** — fast for criticals, scheduled
      for the rest; not "eventually."
- [ ] **No end-of-life runtimes/base images**; track upstream support windows.
- [ ] **Remove unused dependencies** (less surface = less risk; least privilege).
- [ ] **Verify integrity of what you pull** (lockfile hashes, signed images,
      trusted registries) to reduce supply-chain risk.

> This one is mostly *process*, not code — it's part of the surrounding program
> the [README](../README.md) insists on. A starter can ship pinned and scannable;
> staying current is on you.

---

## A07:2021 — Identification and Authentication Failures

**What it is.** Weaknesses in confirming *who the user is* — letting attackers
guess, steal, reuse, or bypass credentials and sessions. Formerly "Broken
Authentication." ([OWASP A07](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/))

**How it happens.**
- No brute-force / credential-stuffing protection on login.
- Weak password storage (see A02); permitting known-breached passwords.
- Session IDs predictable, not rotated on login, no idle/absolute timeout, not
  invalidated on logout.
- Secrets/tokens in URLs; missing or trivially-bypassed MFA; user enumeration
  via differing error messages or timing.

**Concrete prevention (check each).**
- [ ] **Rate-limit + lockout/backoff on authentication** and other credential
      endpoints (login, reset, MFA, token) to blunt brute-force / credential
      stuffing. ([`rate-limiting`](../patterns/rate-limiting/), [`authentication`](../patterns/authentication/))
- [ ] **Strong password storage** — Argon2id/scrypt/bcrypt + per-credential salt
      (see A02); screen against known-breached password lists. ([`authentication`](../patterns/authentication/))
- [ ] **Secure session management** — CSPRNG session IDs, **rotate on
      authentication / privilege change**, idle + absolute timeouts, server-side
      invalidation on logout. ([`authentication`](../patterns/authentication/))
- [ ] **Hardened session cookies** — `Secure`, `HttpOnly`, `SameSite`. ([`secure-headers`](../patterns/secure-headers/), [`authentication`](../patterns/authentication/))
- [ ] **MFA available** for sensitive accounts/actions; step-up auth for
      high-risk operations.
- [ ] **No credentials/tokens in URLs**, logs, or error messages.
- [ ] **Uniform responses & timing** on auth failures to prevent user
      enumeration; generic "invalid credentials" messages.
- [ ] **JWTs verified correctly** — verify signature, `alg` (reject `none`),
      `exp`/`nbf`, `iss`/`aud`; never trust unverified claims for authz. ([`authentication`](../patterns/authentication/))
- [ ] **Fail closed** — unverifiable token/session ⇒ reject, never best-effort parse.
- [ ] **Auth successes and failures are logged** (see A09).

---

## A08:2021 — Software and Data Integrity Failures

**What it is.** Code or data is trusted without verifying its integrity —
unsigned updates, untrusted deserialization, and insecure CI/CD pipelines.
Includes insecure deserialization. ([OWASP A08](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/))

**How it happens.**
- Deserializing untrusted data into live objects (Java/PHP/Python `pickle`,
  Node `node-serialize`) ⇒ remote code execution.
- Auto-updates / plugins / packages pulled without signature or hash verification.
- CI/CD that runs untrusted code, or unsigned/unverified build artifacts.
- Trusting client-provided serialized state (e.g. signed-but-unverified cookies).

**Concrete prevention (check each).**
- [ ] **Never deserialize untrusted data into live objects.** Use plain data
      formats (JSON) with strict schema validation; never `pickle`/native-object
      deserialization on input. (House rule.) ([`input-validation`](../patterns/input-validation/))
- [ ] **Verify signatures/digests on artifacts and dependencies** — signed images,
      lockfile hash integrity, trusted registries (ties to A06).
- [ ] **Verify inbound webhook signatures** before acting on the payload —
      HMAC with the shared secret, constant-time compare, timestamp/nonce to stop
      replay. ([`webhook-signature-verification`](../patterns/webhook-signature-verification/))
- [ ] **Sign or server-side-store any state round-tripped through the client**;
      verify integrity on return — never trust client-held serialized state. ([`authentication`](../patterns/authentication/), [`input-validation`](../patterns/input-validation/))
- [ ] **Harden CI/CD** — least-privilege pipeline credentials, no plaintext
      secrets, protected branches, reviewed pipeline changes, pinned action/image
      versions. ([`secrets-handling`](../patterns/secrets-handling/))
- [ ] **Validate and bound uploaded/imported data** before it's processed or
      stored (ties to file-upload). ([`file-upload`](../patterns/file-upload/), [`input-validation`](../patterns/input-validation/))

---

## A09:2021 — Security Logging and Monitoring Failures

**What it is.** Insufficient logging, detection, monitoring, and response means
breaches go unnoticed and unanswerable. You can't respond to what you can't see.
([OWASP A09](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/))

**How it happens.**
- Auth failures, authz denials, and admin actions aren't logged.
- Logs aren't centralized, time-synced, or alerted on; no one watches them.
- Logs are mutable (attacker erases tracks) or — the opposite failure — leak
  secrets/PII.
- No incident-response plan; detection happens via a third party months later.

**Concrete prevention (check each).**
- [ ] **Log security-relevant events** — authentication success/failure, authz
      denials, admin/privileged actions, input-validation rejections, rate-limit
      trips, signature-verification failures. ([`authentication`](../patterns/authentication/), [`authorization`](../patterns/authorization/), [`rate-limiting`](../patterns/rate-limiting/))
- [ ] **Logs are centralized, time-synced, and retained** per policy.
- [ ] **Logs are tamper-evident / append-only** (integrity for non-repudiation).
- [ ] **Alerting exists** on suspicious patterns (auth-failure spikes, authz-denial
      bursts, anomalous admin actions) — detection, not just collection.
- [ ] **No secrets or PII in logs** — tokens, passwords, card data, and personal
      data are redacted before they hit logs or third-party observability. ([`secrets-handling`](../patterns/secrets-handling/))
- [ ] **Correlation IDs** propagate across services for traceability.
- [ ] **An incident-response runbook exists**, with owners, tested backups, and
      rehearsed recovery (assume-breach).
- [ ] Reference: [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

---

## A10:2021 — Server-Side Request Forgery (SSRF)

**What it is.** The server can be tricked into making requests to attacker-chosen
destinations — internal services, cloud metadata endpoints, or other tenants —
because it fetches a URL supplied (directly or indirectly) by the user.
([OWASP A10](https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/))

**How it happens.**
- A feature fetches a user-supplied URL (webhooks, image/PDF import, link
  preview, "fetch from URL") with no destination restrictions.
- Attacker points it at `169.254.169.254` (cloud metadata), `localhost`, or
  internal `10.x/172.16.x/192.168.x` services.
- Redirects or DNS rebinding bypass a naive front-end check (TOCTOU).
- The fetched response is reflected back, leaking internal data.

**Concrete prevention (check each).**
- [ ] **Allow-list destinations** (scheme + host) for any server-side fetch;
      deny by default. Permit only the exact external hosts required. ([`input-validation`](../patterns/input-validation/))
- [ ] **Block private/reserved/link-local ranges** — RFC1918 (`10/8`,
      `172.16/12`, `192.168/16`), loopback, link-local (`169.254/16` incl. cloud
      metadata), `::1`, ULA — *after DNS resolution*, on the final resolved IP.
- [ ] **Re-resolve and re-check after redirects** (or disable redirects) to defeat
      redirect-based and DNS-rebinding bypasses (TOCTOU). ([`input-validation`](../patterns/input-validation/))
- [ ] **Restrict schemes** to `https` (and `http` only if required) — block
      `file://`, `gopher://`, `ftp://`, etc.
- [ ] **Network-layer egress controls** — the fetching workload can only reach
      approved destinations (defense-in-depth; least privilege). The internal
      network is not a trust grant (zero-trust).
- [ ] **Don't reflect raw upstream responses/errors** back to the caller (avoids
      leaking internal data; ties to A05 error hygiene).
- [ ] **Disable/strip cloud instance metadata access** (e.g. IMDSv2-only / hop
      limit) for workloads that don't need it.
- [ ] **Apply the same controls to webhook delivery / callbacks** and any "import
      from URL" surface. ([`webhook-signature-verification`](../patterns/webhook-signature-verification/), [`file-upload`](../patterns/file-upload/))

---

## How to use this checklist

- [ ] **Drop it into your PR template / release gate.** A security-relevant change
      checks the boxes it touches, with a link to the evidence (test, config, log).
- [ ] **Run the whole thing pre-launch** and on inherited codebases; the unchecked
      boxes are your backlog.
- [ ] **Pull the linked [`patterns/`](../patterns/)** for any gap and adapt them —
      read and understand each one; do not cargo-cult.
- [ ] **Remember the limits.** This addresses the OWASP Top 10 *application*
      risks. It does **not** replace threat modeling, independent review, pentest,
      SCA/SAST/secret-scanning in CI, or monitoring — see the
      [README disclaimer](../README.md). Completing it raises the bar; it does not
      make anything unhackable.

### References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP Proactive Controls](https://owasp.org/www-project-proactive-controls/)
- Toolkit doctrine: [`PRINCIPLES.md`](../PRINCIPLES.md) · [`README.md`](../README.md)
