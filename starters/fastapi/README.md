# saltycodestudio fort — Hardened FastAPI Starter

A **secure-by-default**, runnable Python + FastAPI API starter. Security is wired
in from line one: validated config, locked-down headers, strict CORS, rate
limiting, centralized non-leaking errors, Argon2id password hashing, and **two**
fully worked auth flows (JWT access+refresh **and** CSRF-protected session
cookies) plus an ownership-scoped protected resource.

> This starter is **hardened** and follows current best practices. It is **not**
> "unhackable" — no system is. Treat it as a strong baseline, then complete the
> deployment-specific items in *What you still must do* below.

---

## Quick start

```bash
cd starters/fastapi

# 1) Configure (NEVER commit the resulting .env)
cp .env.example .env
python -c "import secrets; print('JWT_SECRET=' + secrets.token_urlsafe(64))"
python -c "import secrets; print('SESSION_SECRET=' + secrets.token_urlsafe(64))"
python -c "import secrets; print('CSRF_SECRET=' + secrets.token_urlsafe(64))"
# paste those three values into .env (they must be distinct)

# 2) Install (do this yourself; this starter does not auto-install)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# 3) Run
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# 4) Test
pytest
```

If config is missing or insecure, **the app refuses to boot** (fail-closed).

Docs (dev only): http://127.0.0.1:8000/docs — disabled automatically in production.

### Docker

```bash
docker build -t saltycode-fort .
docker run --rm -p 8000:8000 --env-file .env saltycode-fort
```

The image runs as a **non-root** user (uid 10001) from a minimal multi-stage build.

---

## Endpoints

| Method | Path                  | Auth            | Notes |
|--------|-----------------------|-----------------|-------|
| GET    | `/health`             | none            | liveness; no internal detail |
| GET    | `/ready`              | none            | readiness; DB ping |
| POST   | `/auth/register`      | none (rate-limited) | min 12-char password |
| POST   | `/auth/login`         | none (rate-limited) | returns JWT access + refresh |
| POST   | `/auth/refresh`       | none (rate-limited) | rotates tokens; refresh-type enforced |
| POST   | `/auth/session/login` | none (rate-limited) | sets signed session + CSRF cookies |
| POST   | `/auth/session/logout`| session + CSRF  | clears cookies |
| GET    | `/auth/me`            | JWT or session  | current user |
| GET    | `/notes`              | JWT or session  | only the caller's notes |
| POST   | `/notes`              | JWT or session (+CSRF if cookie) | create |
| GET    | `/notes/{id}`         | JWT or session  | 404 if not owned (no existence leak) |
| DELETE | `/notes/{id}`         | JWT or session (+CSRF if cookie) | 404 if not owned |

---

## THREAT MODEL (short)

**Assets:** user credentials, session/JWT tokens, per-user data (`notes`), the
config secrets, and service availability.

**Trust boundaries:** the network edge (untrusted clients), the process
environment (config), and the database. All input crossing these boundaries is
validated; secrets never cross outward into responses or logs.

**Adversaries & primary mitigations:**

| Threat (STRIDE / OWASP) | Mitigation in this starter |
|---|---|
| **Spoofing** — forged identity | Argon2id password verify; signed JWT (HS256, explicit alg allow-list, no `none`); signed+expiring session cookie |
| **Tampering** — altered tokens/cookies | HMAC/JWT signatures; `itsdangerous` signed session; CSP `default-src 'none'` |
| **Repudiation** — "wasn't me" | Structured access logs with per-request correlation id (no secrets) |
| **Information disclosure** (A05/CWE-209) | Centralized error handler returns generic messages; full detail only in server logs; docs disabled in prod; fingerprint headers stripped |
| **DoS / brute force** (A07) | Per-client rate limiting; **tighter** limits on auth routes; bounded request field sizes |
| **Elevation of privilege** (A01/API1) | Deny-by-default auth; `require_role` for RBAC; ownership-scoped queries prevent IDOR/BOLA |
| **Injection** (A03) | Parameterized SQLAlchemy ORM/Core only — no string-built SQL; strict Pydantic input schemas; `extra="forbid"` |
| **CSRF** (cookie path) | Signed double-submit token (cookie + header), `SameSite` + `HttpOnly` cookies, enforced on state-changing requests |
| **Cross-origin abuse** | Strict CORS allow-list; **never** `*` with credentials; `TrustedHost` Host-header allow-list |
| **Crypto failures** (A02) | Argon2id (OWASP params), distinct secrets per purpose (key separation), short-lived access tokens |
| **Misconfiguration** (A05) | Fail-closed env validation at boot; HSTS + secure cookies enforced in production |

---

## What's protected (in the box)

- **Env schema validation at boot** (`app/core/config.py`) — typed, fail-closed,
  rejects placeholder/short/duplicate secrets; enforces HTTPS cookies + no
  wildcard CORS in production.
- **Secure headers / CSP** (`app/middleware/security_headers.py`) — CSP, HSTS
  (prod), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Permissions-Policy`, COOP/CORP/COEP; strips `Server`/`X-Powered-By`.
- **Strict CORS** — explicit origin allow-list, credentials only with named
  origins, never `*` + credentials.
- **Rate limiting** (`slowapi`) — global default + tighter auth-route limits.

> ### ⚠️ Rate limiting in production
> The default token-bucket limiter in `app/core/rate_limit.py` is **in-memory and
> per-process**. Behind multiple load-balanced instances, each worker keeps its own
> counters, so an attacker who round-robins across instances multiplies the effective
> limit by the number of instances. **Multi-instance deployments MUST use a shared
> store (Redis)** — configure `slowapi` with a Redis `storage_uri`
> (e.g. `Limiter(..., storage_uri="redis://...")`).
- **Request validation** — Pydantic v2 with bounds and `extra="forbid"`.
- **Centralized error handler** — generic client messages, correlation id,
  detail logged server-side only.
- **Structured logging with secret redaction** (`app/core/logging.py`).
- **Password hashing** — Argon2id with rehash-on-login upgrade.
- **JWT (access + refresh)** — explicit alg, required claims, type enforcement,
  `jti` for future revocation.
- **Session-cookie auth** — signed, expiring, `HttpOnly` + `SameSite` + Secure
  (prod), with **CSRF** double-submit protection.
- **Ownership/authz** — `/notes` rows are filtered by `owner_id`; non-owners get
  404 (IDOR/BOLA defense). `require_role` available for RBAC.
- **`/health` + `/ready`**, **graceful shutdown** (lifespan disposes DB pool),
  non-root **Dockerfile**, security-focused **tests**.

## What you still MUST do (deployment-specific)

This starter cannot make these decisions for you. They are **required** before
production:

1. **Terminate TLS** at a trusted proxy/LB and set `COOKIE_SECURE=true`,
   `ENVIRONMENT=production`. Run uvicorn with `--proxy-headers` and a trusted
   `--forwarded-allow-ips` list so client IPs / rate limits are accurate. Set
   `TRUSTED_HOSTS` to your real hostname(s) — it is **required in every non-dev
   environment (staging AND production)**; boot fails closed if it is unset or
   left at the localhost default (otherwise every real request 400s).
2. **Use a real database** (Postgres) and **Alembic migrations** instead of
   `create_all`. Keep using the ORM (parameterized) — never raw SQL with f-strings.
3. **Shared rate-limit + token store** (e.g. Redis) so limits and refresh-token
   revocation work across instances. Persist refresh `jti` to enable revocation
   and replay detection; the current refresh rotation is stateless.
4. **Secrets management** — load `JWT/SESSION/CSRF_SECRET` from a vault/KMS, not
   a committed file. Rotate periodically; the three keys must stay distinct.
5. **Hash-pin dependencies** (`pip-compile --generate-hashes`) and run SCA/CVE
   scanning + image scanning in CI (OWASP A06:2021).
6. **Email/account flows** — verification, password reset (single-use,
   expiring tokens), account lockout/backoff, and optional MFA are out of scope
   here; add them per your needs.
7. **Centralized logging + alerting + monitoring** (OWASP A09) and an incident
   runbook keyed off the `x-correlation-id`.
8. **Pen-test / threat-model review** before launch, and keep dependencies and
   the base image patched.

---

## Project layout

```
app/
  main.py                  # app factory, middleware order, lifespan/graceful shutdown
  core/
    config.py              # fail-closed env validation
    logging.py             # structured logging + secret redaction
    security.py            # Argon2id, JWT, CSRF, constant-time compare
    session.py             # signed/expiring session cookies
    rate_limit.py          # slowapi limiter (default + auth limits)
    errors.py              # centralized, non-leaking error handlers
  db/session.py            # SQLAlchemy engine/session (parameterized only)
  models/                  # ORM models (User, Note)
  schemas/                 # Pydantic request/response models
  services/                # domain logic (user auth, note ownership)
  middleware/              # security headers + request-context/access log
  api/
    deps.py                # auth extraction, RBAC, CSRF, ownership helpers
    routes/                # health, auth (JWT + session), notes (protected)
tests/                     # security-focused behavioral + config tests
Dockerfile                 # non-root, minimal, multi-stage
.env.example               # NO real secrets
```

## OWASP references

OWASP Top 10 2021 (A01–A09), OWASP API Security Top 10 2023 (API1 BOLA),
OWASP Cheat Sheets: Password Storage, Session Management, CSRF Prevention,
Secure Headers Project, and ASVS for verification.
