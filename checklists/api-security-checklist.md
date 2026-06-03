# API Security Checklist

> **saltycodestudio-fort** — a practical, copy-into-your-PR checklist for
> hardening HTTP/REST/GraphQL APIs. Organized around the
> [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/)
> with additional cross-cutting controls.
>
> **Nothing here makes an API "unhackable."** Every box you check *raises the
> cost of attack* and *shrinks the blast radius*. Treat this as a baseline to
> harden against, not a guarantee. Pair it with threat modeling, independent
> review, and pentesting (see the repo [README](../README.md) disclaimer).

How to use this checklist:

- Check an item **only with evidence** — a test, a config line, a log entry, a
  code reference — not a vibe.
- Items marked **(MUST)** are baseline; their absence is a defect, not a
  trade-off. Items marked **(SHOULD)** are strongly recommended and need a
  documented reason to skip.
- The governing principles are: **defense-in-depth, secure-by-default, least
  privilege, fail-closed, validate at trust boundaries, never trust client
  input, deny by default.** Every item below derives from one of these. See
  [`PRINCIPLES.md`](../PRINCIPLES.md).

---

## 0. Inventory & Pre-flight

You cannot secure what you cannot see. Start here.

- [ ] **(MUST)** Maintain a current inventory of every API and version
      (`/v1`, `/v2`, internal, partner, public). Old versions are attack
      surface. — *OWASP API9:2023 Improper Inventory Management*
- [ ] **(MUST)** Retire or hard-block deprecated/`beta`/`debug`/`test`
      endpoints in production. Confirm they return `404`/`410`, not stale logic.
- [ ] **(MUST)** Document, for every endpoint: auth requirement, required
      role/scope, expected inputs (types, ranges, formats), and the data
      classification it returns (public / internal / PII / secret).
- [ ] **(SHOULD)** Maintain a machine-readable API spec (OpenAPI / GraphQL SDL)
      and diff it in CI so new/changed endpoints get a security review.
- [ ] **(SHOULD)** Inventory all hosts exposing the API (incl. forgotten
      staging, demo, and partner subdomains) and confirm each is intended to be
      reachable.
- [ ] **(SHOULD)** Map every trust boundary the API sits on (internet → edge,
      edge → app, app → datastore, app → third party, service → service,
      tenant → tenant). Validation and authorization concentrate at these lines.

---

## 1. API1:2023 — Broken Object Level Authorization (BOLA / IDOR)

The #1 API risk. The server must verify **this caller may act on this specific
object** — on every request, server-side. An object ID in the request is
*client-controlled* and proves nothing.

- [ ] **(MUST)** Every endpoint that accepts an object ID (`/orders/{id}`,
      `?accountId=`, body `userId`) re-checks ownership/authorization against the
      **authenticated principal**, not against the supplied ID.
- [ ] **(MUST)** Scope every data query by the authenticated subject. Prefer
      `WHERE id = $1 AND owner_id = $2` (the `owner_id` from the session/token,
      **never** from the request) over a bare lookup-by-id.
- [ ] **(MUST)** Authorization is **deny-by-default**: the absence of an explicit
      allow rule is a denial, and the check **fails closed** on error/timeout.
- [ ] **(MUST)** Never derive the acting tenant/user/org from a client-supplied
      header, body field, or JWT claim that the client could forge — derive it
      from the verified session/token only.
- [ ] **(SHOULD)** Use unguessable, non-sequential identifiers (UUIDv4 / ULID)
      for externally exposed objects. This is *defense-in-depth* — it does **not**
      replace the authorization check above.
- [ ] **(SHOULD)** Centralize object-level authorization in one
      reviewed/tested chokepoint (policy function/middleware) rather than
      reimplementing the check per handler.
- [ ] **(MUST)** Add automated negative tests: user A cannot read/update/delete
      user B's objects (expect `403`/`404`), including via list, batch, and
      GraphQL node lookups.

> Ref: [OWASP API1:2023 BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/),
> [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

```python
# CORRECT — ownership enforced in the query, owner from the session (parameterized)
async def get_order(order_id: str, principal: Principal, db) -> Order | None:
    row = await db.fetchrow(
        "SELECT id, owner_id, total_cents, status "
        "FROM orders WHERE id = $1 AND owner_id = $2",
        order_id,            # client-supplied — only an additional filter
        principal.user_id,   # trusted — from the verified session/token
    )
    return Order(**row) if row else None  # missing OR not-owned -> 404, fail-closed

# WRONG — trusts the client-supplied id with no ownership check (classic BOLA/IDOR)
# row = await db.fetchrow("SELECT * FROM orders WHERE id = $1", order_id)
```

---

## 2. API2:2023 — Broken Authentication

Authentication answers "who are you?" Get it wrong and every other control is
moot.

- [ ] **(MUST)** All non-public endpoints require authentication by default;
      "public" is an explicit, reviewed exception (secure-by-default).
- [ ] **(MUST)** Verify token signatures with a **pinned algorithm allowlist**.
      Reject `alg: none` and reject asymmetric/symmetric confusion
      (e.g. `RS256` key used as `HS256` secret).
- [ ] **(MUST)** Validate **all** standard claims: `exp`, `nbf`, `iat`, `iss`,
      `aud`. Reject expired, not-yet-valid, wrong-issuer, or wrong-audience
      tokens. Verification failure → **reject**, never best-effort parse.
- [ ] **(MUST)** Hash passwords with a memory-hard algorithm — **Argon2id**
      (preferred), `scrypt`, or `bcrypt` — with a per-credential salt. **Never**
      MD5/SHA-1/SHA-256 for passwords. — *OWASP A07; Password Storage Cheat Sheet*
- [ ] **(MUST)** Rate-limit and exponentially back off on login, token refresh,
      OTP, password-reset, and any auth endpoint to blunt brute-force and
      credential stuffing. Lock or step-up after repeated failures.
- [ ] **(MUST)** Use generic auth errors ("invalid credentials") — never reveal
      whether the username, the password, or the OTP was the wrong part (no user
      enumeration).
- [ ] **(MUST)** Compare secrets/tokens/signatures with **constant-time**
      comparison; never with `==` on raw bytes.
- [ ] **(SHOULD)** Short-lived access tokens (minutes) + rotating refresh
      tokens; detect refresh-token reuse and revoke the family.
- [ ] **(SHOULD)** Support and encourage MFA; require step-up auth for
      sensitive actions (changing email, payout details, deleting account).
- [ ] **(MUST)** Provide server-side token/session revocation (logout, password
      change, and admin-forced) that takes effect immediately.
- [ ] **(MUST)** Session cookies set `Secure`, `HttpOnly`, `SameSite=Lax|Strict`.
- [ ] **(SHOULD)** API keys are random, high-entropy, hashed at rest, scoped,
      rotatable, and revocable — treated as credentials, never logged.

> Ref: [OWASP API2:2023 Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/),
> [JWT for Java Cheat Sheet / JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html).

```python
import jwt  # PyJWT
from jwt import InvalidTokenError

def verify_access_token(token: str, public_key: str, *, issuer: str, audience: str) -> dict:
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],          # pinned allowlist — rejects alg:none / HS confusion
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except InvalidTokenError:
        # fail-closed: any verification problem is a hard rejection, no fallback parse
        raise AuthError("invalid token")  # caller returns 401, generic message
```

---

## 3. API3:2023 — Broken Object Property Level Authorization

Covers two classic bugs: **excessive data exposure** (returning more fields than
the caller may see) and **mass assignment** (accepting more fields than the
caller may set).

### Excessive data exposure (response side)

- [ ] **(MUST)** Serialize responses through an explicit **output allowlist**
      (DTO / response schema / serializer with named fields). Never `return
      JSON(model)` of a raw DB row/ORM object.
- [ ] **(MUST)** Strip sensitive fields by default —
      `password_hash`, `mfa_secret`, internal flags, soft-delete markers, other
      users' PII. Filter on the **server**; "the frontend hides it" is not a
      control.
- [ ] **(SHOULD)** Field-level authorization: high-sensitivity fields (SSN, full
      card, internal notes) are returned only to principals explicitly entitled
      to them.
- [ ] **(SHOULD)** Audit GraphQL/`?fields=`/`?expand=` selection so a caller
      cannot select fields or traverse relations they shouldn't reach.

### Mass assignment (request side)

- [ ] **(MUST)** Bind incoming bodies to an explicit **input allowlist** of
      writable fields. Never `Model(**request.json)` / `Object.assign(entity,
      body)` / `update(**body)`.
- [ ] **(MUST)** Privilege/ownership/state fields (`role`, `is_admin`,
      `account_balance`, `owner_id`, `verified`, `price`) are **server-set
      only** and ignored if present in the request body.
- [ ] **(MUST)** Reject unknown/extra fields (`forbid`/`additionalProperties:
      false`) rather than silently dropping them, so abuse is visible.

> Ref: [OWASP API3:2023 BOPLA](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/),
> [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html).

```python
from pydantic import BaseModel, ConfigDict, EmailStr, constr

# Input allowlist: ONLY user-writable fields. Unknown fields rejected.
class UserUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")   # blocks mass assignment of extras
    display_name: constr(min_length=1, max_length=80)
    email: EmailStr
    # NOTE: no role / is_admin / verified / owner_id here — those are server-set only.

# Output allowlist: ONLY safe-to-return fields. password_hash etc. can never leak.
class UserOut(BaseModel):
    id: str
    display_name: str
    email: EmailStr
    created_at: str
    # password_hash, mfa_secret, internal flags intentionally omitted
```

---

## 4. API4:2023 — Unrestricted Resource Consumption

Rate limiting, quotas, and size limits protect availability and your bill
(DoS, and "denial of wallet" on pay-per-use backends/LLMs).

- [ ] **(MUST)** Enforce rate limits per authenticated principal **and** per IP
      (and per API key), with sensible global ceilings. Return `429` + a
      `Retry-After` header.
- [ ] **(MUST)** Cap request body size and reject oversized payloads **before**
      parsing/business logic (fail-closed, early).
- [ ] **(MUST)** Set timeouts on every inbound request and every outbound
      dependency call; never wait forever.
- [ ] **(MUST)** Bound pagination — enforce a max `limit`/`pageSize`; reject or
      clamp unbounded "give me everything" queries.
- [ ] **(MUST)** Cap multiplicity on batch/bulk endpoints (max items per batch,
      max array length) so one request can't fan out into thousands of
      operations.
- [ ] **(SHOULD)** GraphQL: enforce **query depth limits, complexity/cost
      analysis, and amount limits**; disable introspection in production unless
      deliberately public. — *prevents query-amplification DoS*
- [ ] **(SHOULD)** Apply stricter quotas to expensive operations (search,
      export, report generation, file processing, model inference) than to cheap
      reads.
- [ ] **(SHOULD)** Validate and constrain inputs that drive resource use
      (image dimensions, file size/count, regex inputs — guard against ReDoS).
- [ ] **(SHOULD)** Use connection pooling and concurrency limits so a spike
      cannot exhaust DB connections or worker threads.

> Ref: [OWASP API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/),
> [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html).

---

## 5. API5:2023 — Broken Function Level Authorization

Object-level authz (§1) is "can you touch *this object*"; function-level is "can
you call *this operation* at all" — especially admin functions.

- [ ] **(MUST)** Every endpoint enforces a required role/scope server-side,
      **deny-by-default**. No "hidden" admin route relies on obscurity.
- [ ] **(MUST)** Administrative functions are grouped, gated, and tested
      separately; a normal user calling an admin route gets `403`.
- [ ] **(MUST)** Authorization is enforced on the server for **every** HTTP
      method on every path. Do not assume `POST`/`PUT`/`DELETE` are protected
      just because `GET` is (verb tampering).
- [ ] **(MUST)** The check derives the caller's role from the verified
      token/session — never from a client-supplied `role`/`isAdmin` field or
      header.
- [ ] **(SHOULD)** Define roles/scopes in one place; review changes to the
      role→permission mapping like any other security-sensitive change.
- [ ] **(MUST)** Automated tests assert that low-privilege and unauthenticated
      callers are rejected from privileged functions (regular, admin, and
      cross-tenant).

> Ref: [OWASP API5:2023 BFLA](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/).

---

## 6. API6:2023 — Unrestricted Access to Sensitive Business Flows

Some endpoints are technically authorized but abusable at scale (bulk signups,
ticket scalping, gift-card draining, comment spam, inventory hoarding).

- [ ] **(SHOULD)** Identify business flows that are damaging when automated and
      model the abuse case, not just the happy path.
- [ ] **(SHOULD)** Layer anti-automation on those flows: device
      fingerprinting, CAPTCHA/challenge on anomalies, velocity limits per
      account/payment-instrument/device, and human-review for outliers.
- [ ] **(SHOULD)** Detect and block headless/bot patterns and known bad ASNs/
      proxies where appropriate — as one layer, not the only layer.
- [ ] **(SHOULD)** Add idempotency keys to sensitive state-changing flows
      (payments, orders) to prevent duplicate/replayed side effects.

> Ref: [OWASP API6:2023 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/).

---

## 7. API7:2023 — Server-Side Request Forgery (SSRF)

If the API fetches a URL the client influences (webhooks, "import from URL",
avatar-by-URL, link previews), an attacker can pivot to your internal network or
cloud metadata.

- [ ] **(MUST)** Treat any client-supplied URL/host as hostile input. Parse,
      canonicalize, and validate it before fetching.
- [ ] **(MUST)** **Allowlist** permitted schemes (`https` only), and where
      possible permitted hosts/domains. Deny by default.
- [ ] **(MUST)** Resolve the hostname and **block private/reserved ranges**:
      `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254.0.0/16` (cloud
      metadata `169.254.169.254`), `::1`, ULA/link-local, and `0.0.0.0`.
- [ ] **(MUST)** Re-validate after DNS resolution and follow-up redirects to
      defeat **DNS rebinding** and redirect-to-internal (validate the *resolved
      IP*, not just the hostname; cap/inspect redirects).
- [ ] **(MUST)** Set tight timeouts and response-size limits on outbound
      fetches; do not reflect raw upstream errors/bodies back to the caller.
- [ ] **(SHOULD)** Disable unneeded protocols in the HTTP client
      (`file://`, `gopher://`, `ftp://`) and require IMDSv2 / disable IMDS on
      cloud workloads.
- [ ] **(SHOULD)** Egress-filter the network so the workload can only reach the
      destinations it actually needs (defense-in-depth behind the app check).

> Ref: [OWASP API7:2023 SSRF](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/),
> [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

```python
import ipaddress, socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"https"}

def assert_safe_outbound_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError("scheme/host not allowed")  # deny by default
    # Resolve and check EVERY address the host maps to (defeats split-horizon tricks).
    for family, _, _, _, sockaddr in socket.getaddrinfo(parsed.hostname, parsed.port or 443):
        ip = ipaddress.ip_address(sockaddr[0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise ValueError("resolved to a blocked address range")
    return raw_url
    # NOTE: still pin the resolved IP for the actual connection and re-check on redirects
    # (TOCTOU / DNS rebinding). Prefer a vetted SSRF-safe HTTP client where available.
```

---

## 8. API8:2023 — Security Misconfiguration

The boring, common, exploited stuff. Secure defaults; deny by default.

- [ ] **(MUST)** TLS 1.2+ (prefer 1.3) everywhere, internal and external; valid
      auto-renewed certs; HTTP→HTTPS redirect; HSTS. No TLS-verification
      disabling in clients.
- [ ] **(MUST)** **CORS denies by default**: explicit origin allowlist; never
      reflect the `Origin` header; never `Access-Control-Allow-Origin: *`
      combined with `Allow-Credentials: true`.
- [ ] **(MUST)** Ship security headers on every response:
      `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
      `Referrer-Policy`, `Strict-Transport-Security`, restrictive
      `Permissions-Policy` (`X-Frame-Options`/frame-ancestors for any HTML). —
      *OWASP Secure Headers Project*
- [ ] **(MUST)** Disable verbose errors/stack traces/debug mode in production.
      Errors are generic to the client and detailed only in server logs
      (fail-closed without leaking internals).
- [ ] **(MUST)** Remove/disable default accounts, sample apps, admin consoles,
      and unused HTTP methods (`TRACE`); restrict allowed verbs per route.
- [ ] **(MUST)** Restrict `Content-Type`: parse only expected media types;
      reject unexpected ones. Do not auto-deserialize untrusted formats into live
      objects (no unsafe deserialization).
- [ ] **(SHOULD)** Remove fingerprinting headers (`Server`, `X-Powered-By`,
      framework version banners).
- [ ] **(SHOULD)** Harden the runtime: containers non-root, read-only root FS,
      dropped capabilities, no `0.0.0.0/0` ingress unless required, logging on.
- [ ] **(SHOULD)** Configuration is reproducible (IaC), reviewed, and
      automatically scanned for drift/misconfig.

> Ref: [OWASP API8:2023 Security Misconfiguration](https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/),
> [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/).

---

## 9. API9:2023 — Improper Inventory Management

Covered in §0; the release-gate items live here.

- [ ] **(MUST)** A new or changed endpoint cannot ship without an inventory
      entry and a security review of its authz + data classification.
- [ ] **(MUST)** Deprecated versions have a published sunset date and are
      disabled — not left running "just in case."
- [ ] **(SHOULD)** Non-production environments (staging/demo) are not exposed to
      the public internet, or are separately authenticated and contain no real
      production data/secrets.
- [ ] **(SHOULD)** Document data flows to third parties; know which APIs send
      which data where.

> Ref: [OWASP API9:2023 Improper Inventory Management](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/).

---

## 10. API10:2023 — Unsafe Consumption of APIs

Your upstream/third-party APIs are untrusted input too. "It came from our
vendor" is not a trust grant.

- [ ] **(MUST)** Validate, type-check, and bound **responses** from third-party
      APIs before using them — same rigor as client input.
- [ ] **(MUST)** Call third parties over TLS with certificate verification
      **on**; set timeouts; fail-closed on errors rather than proceeding with
      partial/garbage data.
- [ ] **(MUST)** Verify webhook authenticity: validate HMAC signatures with a
      **constant-time** comparison, check timestamp/nonce to prevent replay, and
      reject anything that fails. — *never trust an unsigned inbound webhook*
- [ ] **(SHOULD)** Do not blindly follow redirects from third-party endpoints;
      treat redirect targets with the SSRF controls in §7.
- [ ] **(SHOULD)** Isolate/limit the blast radius of a compromised or
      misbehaving upstream (circuit breakers, quotas, sandboxed processing).

> Ref: [OWASP API10:2023 Unsafe Consumption of APIs](https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/).

```python
import hashlib, hmac

def verify_webhook(secret: bytes, payload: bytes, signature_header: str) -> bool:
    # secret comes from env / secrets manager — NEVER hardcoded.
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    # constant-time comparison defeats timing attacks; mismatch -> reject (fail-closed)
    return hmac.compare_digest(expected, signature_header)
```

---

## 11. Cross-Cutting: Input Validation & Injection

Applies to every endpoint regardless of the above. The client is
attacker-controlled; re-validate on the server.

- [ ] **(MUST)** **Parameterized queries / prepared statements only** for all
      database access — no string-concatenated or interpolated SQL, ever. Same
      rule for NoSQL operators, OS commands, LDAP filters, and any interpreter. —
      *OWASP A03 Injection*
- [ ] **(MUST)** Allowlist-validate all inputs at the trust boundary: type,
      length, range, format, enum membership. Reject, don't sanitize-and-hope.
- [ ] **(MUST)** Context-aware output encoding at the sink (HTML, JSON, SQL,
      shell, header) to defeat injection and XSS.
- [ ] **(MUST)** No `eval`, `exec`, `Function(...)`, template injection, or
      deserialization of untrusted data into live objects.
- [ ] **(MUST)** Validate `Content-Type` and the structure of request bodies
      against a schema; reject malformed/oversized input before business logic.
- [ ] **(SHOULD)** Canonicalize/normalize inputs (Unicode, paths, URLs) before
      validating, so validation can't be bypassed by encoding tricks.
- [ ] **(SHOULD)** Guard file paths and identifiers against traversal
      (`../`) — resolve and confirm the result stays within an allowed root.

> Ref: [OWASP API8 + A03 Injection](https://owasp.org/Top10/A03_2021-Injection/),
> [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html),
> [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html),
> [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).

```python
# CORRECT — parameterized, inputs bound as values (works for any supported DB driver)
await db.execute(
    "INSERT INTO comments (user_id, post_id, body) VALUES ($1, $2, $3)",
    principal.user_id, post_id, validated_body,  # validated upstream by an input model
)

# WRONG — string interpolation = SQL injection. Never do this.
# await db.execute(f"INSERT INTO comments (...) VALUES ('{user_id}', '{post_id}', '{body}')")
```

---

## 12. Cross-Cutting: Secrets, Logging & Monitoring

- [ ] **(MUST)** No hardcoded secrets — keys, tokens, passwords, signing keys —
      in source, config in VCS, images, URLs, or client code. Load from
      env/secrets manager; commit only `.env.example` with placeholders.
- [ ] **(MUST)** Secrets are scoped, rotated on schedule, and revoked
      immediately on suspected exposure; secret scanning runs in CI/pre-commit.
- [ ] **(MUST)** Log security-relevant events: auth success/failure, authz
      denials, admin actions, rate-limit trips, validation rejections — with
      correlation IDs, time-synced, centralized, tamper-evident. — *OWASP A09*
- [ ] **(MUST)** **No secrets, tokens, passwords, full card numbers, or PII in
      logs / error responses / telemetry.** Redact before logging.
- [ ] **(SHOULD)** Alert on anomalies (auth-failure spikes, authz-denial spikes,
      sudden egress, error-rate spikes) — detect, don't just prevent.
- [ ] **(SHOULD)** Run dependency/SCA scanning (`npm audit`, `pip-audit`,
      Dependabot, Trivy, OSV-Scanner) in CI; pin lockfiles; patch on a defined
      cadence, fast for criticals. — *OWASP A06*

> Ref: [OWASP A09 Logging & Monitoring](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/),
> [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html),
> [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

---

## Release Gate (TL;DR — block the release if any MUST is unchecked)

- [ ] Every endpoint authenticated by default; public is an explicit exception.
- [ ] Object-level (BOLA/IDOR) **and** function-level authz enforced
      server-side, deny-by-default, fail-closed, with negative tests.
- [ ] Responses use an output allowlist; requests use an input allowlist (no
      excessive exposure, no mass assignment).
- [ ] Rate limits, body-size caps, timeouts, and pagination bounds in place.
- [ ] All DB access parameterized; inputs validated at the boundary; no `eval`.
- [ ] SSRF controls on every client-influenced outbound fetch.
- [ ] TLS everywhere, CORS deny-by-default, secure headers, no debug/verbose
      errors in prod.
- [ ] Webhooks/third-party responses verified and validated (constant-time
      signature checks).
- [ ] No hardcoded secrets; security events logged without secrets/PII;
      dependency scanning green.

---

## References

- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/)
- [OWASP API Security Project](https://owasp.org/www-project-api-security/)
- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- Repo: [`PRINCIPLES.md`](../PRINCIPLES.md) · [`README.md`](../README.md)

---

*This checklist hardens an API and raises the cost of attack. It does not make
the API unhackable — no checklist does. Keep threat-modeling, reviewing,
scanning, and pentesting. Security is maintained, never finished.*
