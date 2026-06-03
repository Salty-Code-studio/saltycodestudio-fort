# SECURITY-INDEX — saltycodestudio-fort

> **Local model: read this first.** This maps the backend security toolkit. To make a
> feature secure: find the matching **pattern** below by `tags`, open its folder, read
> `README.md`, and copy the `.ts`/`.py` into your code. Start new services from a
> hardened **starter**. Before shipping, run the relevant **checklist**.
> ⚠️ Nothing is "unhackable" — this is defense-in-depth. Pair with audits, pentests,
> dependency scanning, and monitoring. See `PRINCIPLES.md`.

**24 patterns · 9 checklists · 4 hardened starters · 3 blueprints**

---

## 🧩 Patterns — copy the secure implementation (TS + Python)

### abuse-prevention

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Rate Limiting & Throttling** | TS/Py | Without throttling, a single client can abuse endpoints at machine speed: brute-forcing credentials, credential-stuffing leaked password lists, enumerating IDs/coupons/accounts, ex | rate-limiting, throttling, token-bucket, brute-force, credential-stuffing, anti-automation | `patterns/rate-limiting` |

### Access Control

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Authorization: Deny-by-Default RBAC + ABAC** | TS/Py | Broken Access Control (OWASP A01:2021). | authorization, access-control, rbac, abac, deny-by-default, fail-closed | `patterns/authz-rbac-abac` |
| **Multi-Tenant Data Isolation** | TS/Py | Cross-tenant data leakage: tenant A reading, modifying, or deleting tenant B's data in a shared deployment. | multi-tenancy, tenant-isolation, data-isolation, access-control, cross-tenant, idor | `patterns/multi-tenant-isolation` |

### Account Protection

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Account Security — Protect the Account, Not Just the Login** | TS/Py | Authentication is only the front door; the account itself is the asset, and attackers go after it from every side. | account-security, account-takeover, brute-force, credential-stuffing, login-throttling, account-lockout | `patterns/account-security` |

### API Security / Access Control

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **API Object-Level Authorization: BOLA/IDOR, Mass Assignment, Excessive Data Exposure** | TS/Py | Object-level authorization failures are the most common API breach class. | api-security, bola, idor, object-level-authorization, mass-assignment, bopla | `patterns/api-bola-idor-mass-assignment` |

### api-security

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Webhook Signature Verification & Replay Protection** | TS/Py | Forged, tampered, or replayed inbound webhooks: a publicly-reachable webhook endpoint that acts on requests without verifying their origin lets an attacker forge events (the body i | webhooks, hmac, hmac-sha256, signature-verification, constant-time-comparison, replay-protection | `patterns/webhook-signing-replay` |

### authentication

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **OAuth 2.0 / OIDC Authorization Code Flow with PKCE** | TS/Py | Authorization-code interception, login/OAuth CSRF, ID-token replay & forgery, token substitution (audience confusion), open-redirect / IdP mix-up, and token leakage in social-login | oauth2, oidc, openid-connect, pkce, authorization-code-flow, state-csrf | `patterns/authn-oauth-pkce` |
| **Password Hashing & Storage** | TS/Py | Offline credential recovery and account compromise after a database breach: weak or absent password hashing (plaintext, MD5/SHA-1/SHA-256, unsalted, or fast hashes) lets an attacke | password, hashing, argon2, argon2id, bcrypt, salt | `patterns/password-hashing` |
| **Passwordless Auth (Magic Link & Email OTP) + TOTP MFA** | TS/Py | Account takeover via phishing, credential stuffing, brute force, token replay, link/OTP interception, enumeration, and weak second factors. | authentication, passwordless, magic-link, email-otp, mfa, 2fa | `patterns/authn-passwordless-mfa` |

### Authentication & Session Management

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Hardened Server-Side Sessions** | TS/Py | Session hijacking, session fixation, privilege-change token replay, and indefinite/over-long sessions that enable account takeover without a password (OWASP A07 Identification and  | authentication, session-management, session-fixation, session-hijacking, cookies, httponly | `patterns/authn-session` |
| **JWT Authentication — Done Right** | TS/Py | JWTs are stateless bearer credentials: a forged or stolen token grants full account access with no password and often no trace. | jwt, authentication, session-management, access-token, refresh-token, token-rotation | `patterns/authn-jwt` |

### business-logic-integrity

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Idempotency Keys & Concurrency Control** | TS/Py | Mutating endpoints that are not idempotent run their side effect again on every retry (double-click, mobile timeout, LB/gateway retry, queue redelivery, webhook re-send) — double-c | idempotency, idempotency-key, concurrency, optimistic-locking, row-versioning, compare-and-swap | `patterns/idempotency-concurrency` |

### cryptography-and-data-protection

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Encryption & Data Protection** | TS/Py | Sensitive data exposed in transit or at rest: cleartext transport (HTTP, TLS 1.0/1.1, disabled certificate verification) lets a man-in-the-middle read or tamper with data, and plai | encryption, data-protection, tls, tls-1.3, hsts, encryption-at-rest | `patterns/encryption-data-protection` |

### input-handling

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Allow-list input validation at trust boundaries** | TS/Py | Untrusted input (request bodies, query strings, route params, headers, cookies, file metadata, webhook payloads, JWT claims) is consumed without being validated, normalized, and co | input-validation, zod, pydantic, allowlist, type-coercion, size-limits | `patterns/input-validation` |

### input-validation-and-data-access

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Injection Prevention (SQL / NoSQL)** | TS/Py | Untrusted input interpreted as query structure or code instead of data, enabling SQL/NoSQL injection: authentication bypass, mass data exfiltration, data tampering/destruction, and | injection, sql-injection, nosql-injection, parameterized-queries, prepared-statements, orm | `patterns/injection-prevention` |
| **Secure File Uploads** | TS/Py | Attacker-controlled file bytes, filename, and Content-Type uploaded and later served, enabling remote code execution via executable uploads, stored XSS (SVG/HTML/polyglots), path t | file-upload, content-type-validation, magic-bytes, allow-list, size-limits, object-storage | `patterns/file-upload-security` |

### input-validation-and-outbound-requests

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **SSRF Prevention** | TS/Py | Server-Side Request Forgery (SSRF): an attacker influences a server-side outbound fetch and steers it at destinations the server can reach but the attacker cannot - cloud metadata  | ssrf, server-side-request-forgery, url-allowlist, scheme-allowlist, private-ip-blocking, link-local | `patterns/ssrf-prevention` |

### Logging, Monitoring & Detection

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Logging, Audit & Monitoring — Without Leaking Secrets** | TS/Py | Logs are a double-edged control: too little and a breach goes undetected for months (OWASP A09:2021 Security Logging & Monitoring Failures); too careless and the log itself becomes | logging, audit-trail, monitoring, detection, structured-logging, json-logs | `patterns/logging-audit-monitoring` |

### payments

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Payments & PCI for E-commerce (never touch raw card data)** | TS/Py | Price/total tampering (client-supplied amount), cardholder-data exposure & Magecart/formjacking, fulfillment without payment (forged success redirect), webhook forgery & replay, do | payments, pci-dss, saq-a, stripe, stripe-elements, stripe-checkout | `patterns/payments-pci-ecom` |

### Secrets & Configuration Management

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Secrets Management** | TS/Py | Secrets (DB passwords, API keys, signing/encryption keys, OAuth client secrets, service tokens) are the keys to the kingdom, and they leak predictably: hardcoded in source and comm | secrets-management, secret-manager, kms, envelope-encryption, config-validation, boot-validation | `patterns/secrets-management` |

### secure-http-headers

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **CORS done safely** | TS/Py | CORS misconfiguration (OWASP A05:2021 Security Misconfiguration): reflecting an arbitrary Origin, pairing Access-Control-Allow-Origin: * with credentials, and loose origin matching | cors, origin-allowlist, preflight, credentials, same-origin-policy, security-misconfiguration | `patterns/cors` |

### web-http-hardening

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Secure Headers & Strict Content-Security-Policy** | TS/Py | Cross-site scripting (XSS), clickjacking, MIME sniffing, protocol downgrade / SSL stripping, referrer leakage, and over-broad browser-feature access caused by missing or weak HTTP  | csp, content-security-policy, hsts, x-content-type-options, referrer-policy, permissions-policy | `patterns/secure-headers-csp` |

### web-security

| Pattern | Code | Defends against | Tags | Path |
|---|---|---|---|---|
| **Cross-Site Scripting (XSS) Prevention** | TS/Py | Cross-Site Scripting (XSS): untrusted input is reflected, stored, or assembled into a page such that the browser executes attacker-controlled script in your origin, with your user' | xss, cross-site-scripting, reflected-xss, stored-xss, dom-xss, output-encoding | `patterns/xss-prevention` |
| **CSRF Protection (Cookie-Based Auth)** | TS/Py | Cross-Site Request Forgery (CSRF): a malicious site causes an authenticated user's browser to send a state-changing request to your application using the user's automatically-attac | csrf, xsrf, cookies, samesite, synchronizer-token, double-submit-cookie | `patterns/csrf-protection` |

## ✅ Checklists — run before shipping

- `checklists/api-security-checklist.md`
- `checklists/auth-checklist.md`
- `checklists/deployment-hardening.md`
- `checklists/ecommerce-security.md`
- `checklists/incident-response.md`
- `checklists/owasp-top-10.md`
- `checklists/saas-launch-security.md`
- `checklists/secrets-and-env.md`
- `checklists/supply-chain-and-deps.md`

## 🚀 Hardened starters — scaffold new services from these

- `starters/express-ts/`
- `starters/fastapi/`
- `starters/fastify-ts/`
- `starters/nextjs-route-handlers/`

## 🏗️ Blueprints — domain architectures

- `examples/auth-service/`
- `examples/ecommerce/`
- `examples/saas-multitenant/`

---
_Generated by `scripts/build-security-index.mjs` — re-run after adding patterns._
