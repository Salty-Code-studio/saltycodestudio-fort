# fort-express-ts

A **hardened, runnable** Node + Express + TypeScript API starter from
**saltycodestudio**. Built secure-by-default so you start from a defensible
baseline instead of bolting security on later.

> ⚠️ **No system is "unhackable."** This starter applies industry best practices
> and defense-in-depth to raise the cost of attack and shrink the blast radius
> of mistakes. Security is a process, not a finish line. Read the
> **[Threat Model](#threat-model)** and the **[What you still must do](#what-you-still-must-do)**
> checklist before shipping.

---

## Security philosophy

- **Defense-in-depth** — multiple independent controls; no single point of failure.
- **Secure-by-default** — the hardened path is the default path.
- **Least privilege** — non-root container, scoped cookies, narrow CORS, key separation.
- **Fail-closed** — bad config / unknown errors stop or deny, never silently allow.
- **Validate at trust boundaries** — every client input is schema-validated before use.
- **Never trust client input** — owner ids, authz, and identity come from the server.
- **Deny by default** — CORS allowlist, ownership checks return 404, auth required.

---

## Quick start

```bash
cp .env.example .env
# Generate REAL secrets (the boot validator rejects placeholders & weak values):
#   openssl rand -base64 48   # run once per secret, paste into .env
npm install
npm run dev          # ts-node-dev, hot reload
# or
npm run build && npm start
```

No `DATABASE_URL`? The app runs against an **in-memory store** (dev/demo only —
not persistent, not multi-process safe). To use Postgres:

```bash
export DATABASE_URL=postgres://user:pass@localhost:5432/fort
psql "$DATABASE_URL" -f src/db/schema.sql
```

### Docker

```bash
docker build -t fort-express-ts .
docker run --rm -p 3000:3000 --env-file .env \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  fort-express-ts
```

The image runs as the non-root `node` user, contains no source/dev tooling, and
forwards signals via `dumb-init` so graceful shutdown works.

---

## Endpoints

| Method | Path                        | Auth            | Notes                                   |
| ------ | --------------------------- | --------------- | --------------------------------------- |
| GET    | `/health`                   | none            | Liveness                                |
| GET    | `/healthz`                  | none            | Readiness (checks DB)                   |
| POST   | `/api/auth/register`        | none            | Create account                          |
| POST   | `/api/auth/login`           | none            | JWT path: returns access token + sets refresh cookie |
| POST   | `/api/auth/refresh`         | refresh cookie  | Rotate + mint new access token          |
| POST   | `/api/auth/logout`          | none            | Clears refresh cookie                   |
| GET    | `/api/auth/csrf`            | none            | Issues CSRF token for the cookie path   |
| POST   | `/api/auth/session/login`   | CSRF            | Session-cookie path: sets `sid`         |
| POST   | `/api/auth/session/logout`  | CSRF            | Destroys session                        |
| POST   | `/api/auth/password`        | session + CSRF  | Change password, invalidates sessions   |
| GET    | `/api/notes`                | bearer OR session | Lists **only the caller's** notes     |
| POST   | `/api/notes`                | bearer OR session | Owner = authenticated user            |
| GET    | `/api/notes/:id`            | bearer OR session | Ownership-checked (404 if not yours)  |
| DELETE | `/api/notes/:id`            | bearer OR session | Ownership-checked                     |

### Two auth strategies, on purpose

- **JWT (access + refresh)** — stateless, for SPAs/native clients. The access
  token is sent in `Authorization: Bearer …` (an explicit header, so **not**
  CSRF-susceptible). The refresh token lives in an httpOnly, path-scoped cookie
  and is rotated on every refresh.
- **Session cookie** — stateful, for classic browser apps. A high-entropy
  **opaque** session id in a signed httpOnly cookie maps to server-side state
  (instant revocation, idle + absolute timeouts). Because cookies are ambient,
  this path is **CSRF-protected** (signed double-submit token via `csrf-csrf`).

---

## What's protected (in this starter)

| Control | Implementation | Reference |
| --- | --- | --- |
| Boot-time env validation, fail-closed | `src/config/env.ts` (zod, rejects placeholders/weak/duplicate secrets) | OWASP A05 |
| Secure headers + strict CSP | `helmet` in `src/middleware/security.ts` | OWASP A05 / A03 |
| Strict CORS allowlist (no wildcard + credentials) | `src/middleware/security.ts` | — |
| Rate limiting (global + tight auth limiter) | `src/middleware/rateLimit.ts` | OWASP API4 / API2 |

> ### ⚠️ Rate limiting in production
> The default token-bucket limiter in `src/middleware/rateLimit.ts` is **in-memory
> and per-process**. Behind multiple load-balanced instances, each process keeps its
> own counters, so an attacker who round-robins across instances multiplies the
> effective limit by the number of instances. **Multi-instance deployments MUST use a
> shared store (Redis)** — e.g. [`rate-limit-redis`](https://github.com/express-rate-limit/rate-limit-redis)
> as the `express-rate-limit` store.
| Request validation at the boundary (`.strict()`) | `src/middleware/validate.ts`, `*.schema.ts` | OWASP A03 / API3 |
| Centralized error handler, no internal leakage | `src/middleware/errorHandler.ts` | OWASP A04 / A09 |
| Structured logging with secret redaction | `src/config/logger.ts` (pino) | OWASP A09 |
| Argon2id password hashing | `src/utils/password.ts` | OWASP Password Storage |
| JWT with pinned alg, iss/aud, key separation, rotation | `src/utils/tokens.ts` | OWASP API2 |
| Server-side sessions, idle+absolute timeout, regen on login | `src/modules/auth/session.store.ts` | OWASP Session Mgmt |
| CSRF on the cookie path (signed double-submit) | `src/middleware/csrf.ts` | OWASP CSRF |
| CSRF on shared "bearer OR session" state-changing routes (cookie path only) | `csrfForCookieAuth` in `src/middleware/csrf.ts`, used by `notes.routes.ts` | OWASP CSRF |
| Secure cookies (httpOnly, secure, sameSite=strict, signed, scoped) | `src/utils/cookies.ts` | OWASP Session Mgmt |
| Per-object authorization / IDOR defense (404 not 403) | `src/modules/notes/notes.routes.ts` | OWASP API1 (BOLA) |
| Parameterized SQL only (no string concat) | `src/db/index.ts` | OWASP A03 |
| Body size limits + request/header timeouts | `security.ts`, `server.ts` | OWASP API4 |
| Non-root, minimal Docker image | `Dockerfile` | OWASP A05 |
| Graceful shutdown + crash-on-unknown-state | `src/server.ts` | reliability |
| Timing-equalized login (decoy hash) | `src/modules/auth/auth.service.ts` | OWASP API2 (enumeration) |

---

## Threat model

A lightweight STRIDE-style view. This is a **starter**: it addresses common,
high-frequency web/API threats. It does **not** replace a real threat-modeling
exercise for your specific system.

### Trust boundaries

1. **Client → API** (untrusted): all input validated; authz enforced server-side.
2. **API → Database** (semi-trusted): parameterized queries; TLS required in prod.
3. **Operator → secrets** (trusted): secrets injected via env/secret manager, never code.

### Threats considered & mitigations

| STRIDE | Threat | Mitigation here |
| --- | --- | --- |
| **S**poofing | Forged identity / stolen token | Argon2id auth; pinned-alg JWT with iss/aud; opaque server-side sessions; short access TTL; httpOnly cookies |
| **T**ampering | Modified request/cookie/JWT | Signed cookies; JWT signature verification; zod `.strict()` rejects extra fields; ownership taken from server, not client |
| **R**epudiation | "I didn't do that" | Structured logs with request ids + correlation ids (extend with an audit log for sensitive actions) |
| **I**nformation disclosure | Leaking stack traces, secrets, other users' data | Centralized handler returns generic 500s; logger redacts secrets; ownership checks return 404 to avoid resource enumeration |
| **D**enial of service | Flooding, slowloris, oversized bodies, brute force | Rate limiters (global + auth); body size caps; header/request/keep-alive timeouts; bounded password length to protect the KDF |
| **E**levation of privilege | Acting on resources you don't own | `requireAuth` deny-by-default; per-object ownership checks (BOLA/IDOR); CSRF on the ambient-credential path |

### Out of scope for this starter

- Infrastructure (WAF, DDoS scrubbing, network segmentation, TLS termination).
- Account recovery, email verification, MFA, device management.
- Real token revocation store / refresh-reuse detection (hooks are noted in code).
- Secrets management product integration.
- Authorization beyond ownership (roles/ABAC/policy engine).
- Dependency supply-chain scanning, SAST/DAST in CI.

---

## What you still must do

This starter is a strong baseline, **not** a finished product. Before production:

1. **Generate real secrets** with `openssl rand -base64 48` and inject them via a
   secrets manager — never commit `.env`. (Boot validation already blocks
   placeholders and weak/duplicate secrets, but it cannot stop a leaked file.)
2. **Terminate TLS** in front of the app and set `TRUST_PROXY_HOPS` to your real
   proxy count so client IPs (for rate limiting) and `secure` cookies behave.
3. **Use Postgres (or your DB)** and apply `src/db/schema.sql`; run migrations
   properly. The in-memory store is dev-only.
4. **Back rate limiting and sessions with Redis** so they work across multiple
   instances (in-memory counters/sessions are per-process).
5. **Implement real token revocation**: persist refresh `jti`s, detect refresh
   reuse, and revoke on logout/compromise (see TODO notes in `tokens.ts` /
   `auth.routes.ts`).
6. **Add an audit log** for security-relevant events (login, password change,
   privilege changes) — separate from operational logs.
7. **Add automated tests** (auth flows, authz/ownership, validation, CSRF) and a
   CI pipeline with dependency audit (`npm audit`), SAST, and SCA.
8. **Pin & maintain dependencies**: commit the lockfile, enable automated
   updates, and run `npm audit` regularly. Rebuild images for base-image CVEs.
9. **Expand authorization** if you have roles/tenants (RBAC/ABAC). Ownership is
   the floor, not the ceiling.
10. **Tune CSP/CORS** for your actual frontend. The default CSP is locked to
    `'self'`/`'none'` because this is a JSON API.
11. **Add observability**: metrics, tracing, alerting on 4xx/5xx spikes and rate-
    limit hits.
12. **Get a security review / pen test** before handling real user data.

---

## Project structure

```
src/
  config/      env.ts (boot validation), logger.ts (redacting logger)
  db/          index.ts (parameterized repos + in-memory fallback), schema.sql
  middleware/  security.ts, rateLimit.ts, validate.ts, auth.ts, csrf.ts, errorHandler.ts
  modules/
    auth/      auth.routes.ts, auth.service.ts, auth.schema.ts, session.store.ts
    notes/     notes.routes.ts, notes.schema.ts   (sample owned resource)
  utils/       errors.ts, asyncHandler.ts, password.ts, tokens.ts, cookies.ts
  app.ts       Express assembly (middleware order matters)
  server.ts    boot + listen + graceful shutdown
```

---

Made by **saltycodestudio**. Harden early, ship confidently.
