# fastify-ts-fort

A **hardened, secure-by-default** API starter — Node + Fastify + TypeScript — by
saltycodestudio. It ships with the controls you usually bolt on too late:
validated config at boot, secure headers + CSP, strict CORS, rate limiting,
input validation, a centralized non-leaking error handler, structured logging
with redaction, Argon2id password hashing, **both** JWT (access + refresh) and
session-cookie auth (with CSRF), an ownership-checked protected route, health
checks, and graceful shutdown.

> ### This is hardened, not "unhackable."
> No software is unhackable. This starter applies current best practices to
> raise the bar and shrink the attack surface. Security is a process: keep
> dependencies patched, run a real WAF/IdP where appropriate, pen-test, and
> review the **"What you still must do"** section before production.

---

## Security philosophy

- **Defense-in-depth** — multiple independent layers (headers + CORS + CSRF +
  rate limit + authz), so one failure isn't fatal.
- **Secure-by-default** — safe defaults out of the box; you opt *into* looser
  settings, never *out of* unsafe ones.
- **Least privilege** — DB role, container user, and route authorization all
  grant the minimum needed.
- **Fail closed** — invalid config, bad tokens, DB-down readiness, and
  unexpected errors all deny rather than degrade open.
- **Validate at trust boundaries** — every request body/param/query is parsed
  with zod before use.
- **Never trust client input** — IDs, roles, origins, and tokens are verified
  server-side every time.
- **Deny by default** — CORS allowlist, ownership-scoped queries, and role
  checks reject unless explicitly permitted.

---

## Quick start

```bash
cp .env.example .env
# Generate strong secrets (three DIFFERENT values):
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"  # x3
# Paste into JWT_ACCESS_SECRET, JWT_REFRESH_SECRET, COOKIE_SECRET

npm install          # (the generator does NOT run this for you)
npm run migrate:dev  # create schema (needs a reachable Postgres)
npm run dev          # http://127.0.0.1:3000
```

Build & run for production:

```bash
npm run build && npm start
```

Docker (non-root, minimal):

```bash
docker build -t fastify-ts-fort .
docker run --rm -p 3000:3000 --env-file .env fastify-ts-fort
```

---

## Endpoints

| Method | Path                   | Auth            | Notes |
|--------|------------------------|-----------------|-------|
| GET    | `/health`              | none            | liveness |
| GET    | `/ready`               | none            | DB readiness (503 if down) |
| POST   | `/auth/jwt/register`   | none (throttled)| returns access + opaque refresh |
| POST   | `/auth/jwt/login`      | none (throttled)| generic failure message |
| POST   | `/auth/jwt/refresh`    | refresh token   | **rotates** the refresh token |
| POST   | `/auth/jwt/logout`     | refresh token   | revokes the refresh token |
| GET    | `/auth/session/csrf`   | none            | issues a CSRF token |
| POST   | `/auth/session/login`  | none (throttled)| sets httpOnly signed session cookie |
| POST   | `/auth/session/logout` | session + CSRF  | revokes session, clears cookie |
| GET    | `/notes`               | JWT or session  | lists **your** notes only |
| POST   | `/notes`               | + CSRF if cookie| create |
| GET    | `/notes/:id`           | owner or admin  | 404 to non-owners (no leak) |
| DELETE | `/notes/:id`           | owner + CSRF if cookie | owner-only |

### Two auth schemes, on purpose
- **JWT Bearer** for first-party SPAs / mobile / service-to-service. Access
  tokens are short-lived; refresh tokens are **opaque + server-stored** so they
  can be revoked and are **rotated** on every use (replay-detectable).
- **Session cookie** for classic browser apps. Cookie is `httpOnly`, `signed`,
  `sameSite=strict`, `secure` in prod, and **CSRF-protected** via a double-submit
  token. The session value is opaque and revocable.

---

## THREAT MODEL (short)

**Assets:** user credentials, access/refresh tokens, session cookies,
user-owned data (`notes`), and the database.

**Trust boundaries:** the network edge (any HTTP client is untrusted), the
browser (cookies/headers are attacker-influenceable), and the database (treated
as a downstream that must receive only parameterized queries).

**Adversaries:** unauthenticated internet attackers, authenticated users trying
to reach **other users'** data (IDOR / privilege escalation), malicious websites
(CSRF), credential-stuffing/brute-force bots, and DoS via oversized/abusive
requests.

| Threat (STRIDE)                | Mitigation in this starter |
|--------------------------------|----------------------------|
| **Spoofing** identity          | Argon2id password verify with uniform failure path; signed+verified JWT (alg pinned HS256, iss/aud checked); signed session cookies. |
| **Tampering** with requests    | zod validation at every boundary; signed cookies; CSRF double-submit token; parameterized SQL. |
| **Repudiation**                | Structured logs with a correlation `requestId` per request. |
| **Information disclosure**     | Centralized error handler returns generic messages (CWE-209); log redaction of secrets/tokens/cookies; non-owners get 404 not 403; minimal `/health`. |
| **Denial of service**          | Global + stricter auth rate limits; request body limit; DB `statement_timeout`; graceful shutdown. |
| **Elevation of privilege**     | `requireRole` (least privilege); ownership enforced **in the SQL WHERE clause** (deny-by-default), not just app-side. |

**Mapped to OWASP Top 10 (2021):** A01 Broken Access Control (ownership +
roles + CORS + CSRF), A02 Cryptographic Failures (Argon2id, TLS-to-DB in prod,
hashed token storage), A03 Injection (parameterized queries, no eval), A04
Insecure Design (fail-closed config, secret-reuse refusals), A05 Security
Misconfiguration (helmet/CSP, env schema, non-root container), A07
Identification & Authentication Failures (rate limiting, generic errors, token
rotation), A09 Logging & Monitoring (structured + redacted logs).

---

## What's protected (in the box)

- **Config**: env schema validated at boot; process **refuses to start** if
  secrets are missing/short, secrets are reused, CORS is wildcarded in prod, or
  TLS-to-DB is off in prod.
- **Headers/CSP**: helmet with a locked-down `default-src 'none'` CSP,
  `frame-ancestors 'none'`, `no-referrer`, HSTS in prod, nosniff, COOP/CORP.
- **CORS**: explicit origin **allowlist**; no `*`; credentials enabled only for
  allowlisted origins.
- **Rate limiting**: global per-IP limiter + a much stricter limiter on all
  auth/credential routes.
- **Input validation**: zod schemas with `.strict()` (unknown keys rejected),
  length-first password policy, UUID param validation.
- **Errors**: one handler, one safe JSON envelope, stack/driver details logged
  server-side only.
- **Logging**: pino, JSON in prod, with redaction of `authorization`, `cookie`,
  `set-cookie`, CSRF header, and password/token/secret fields.
- **Passwords**: Argon2id at OWASP-recommended cost, opportunistic rehash,
  constant-time verify, dummy-hash path to blunt user enumeration timing.
- **Tokens**: access JWT (short TTL, pinned alg, iss/aud); refresh + session are
  opaque, **stored only as SHA-256 hashes**, revocable, and refresh **rotates**.
- **CSRF**: double-submit token required for mutating cookie-authenticated
  requests.
- **AuthZ**: authentication guard supporting both schemes + role guard +
  ownership-scoped queries (IDOR-resistant).
- **Ops**: `/health` + `/ready`, graceful shutdown on SIGTERM/SIGINT,
  fail-closed on unhandled rejections, non-root minimal Docker image.

## What you STILL must do (before production)

1. **Terminate TLS** (HTTPS everywhere). Set `trustProxy` correctly in `app.ts`
   for your proxy so rate limiting sees real client IPs — never blindly trust
   `X-Forwarded-For` from the internet.
2. **Use a shared rate-limit / token store** (e.g. Redis) for multi-instance
   deployments; the in-memory limiter is per-process.
3. **Provision a least-privilege DB role** (not a superuser) and enable
   `DATABASE_SSL=true`. Run real migrations with a dedicated tool.
4. **Add email verification, account lockout / step-up, and an audit trail.**
   Consider an external IdP (OIDC) instead of rolling your own long-term.
5. **Rotate secrets** via a secrets manager / KMS; prefer asymmetric JWT keys.
   Never commit `.env`.
6. **Manage dependencies**: enable Dependabot/`npm audit` in CI, pin and review
   updates, and scan the image (Trivy/Grype).
7. **Add observability**: ship logs/metrics/traces, alert on auth-failure and
   rate-limit spikes (OWASP A09).
8. **Tighten CSP / CORS** for your exact frontend; expand the `notes` model's
   authz rules deliberately (admins have read-only here by design).
9. **Pen-test and threat-model your specific features** — this starter covers
   the platform, not your business logic.

---

## Project structure

```
src/
  config/   env.ts (boot validation, fail-closed), logger.ts (redaction)
  lib/      errors.ts (taxonomy), error-handler.ts (no-leak), password.ts, tokens.ts
  db/       pool.ts (parameterized query + tx), migrate.ts
  services/ user / token / jwt / note  (data + crypto logic)
  plugins/  security.ts (helmet/CORS/cookie/CSRF/JWT/rate-limit), auth.ts (guards)
  routes/   health, auth.jwt, auth.session, notes, schemas (zod)
  app.ts    app factory          server.ts  bootstrap + graceful shutdown
```

License: MIT (adapt as needed).
