# Secrets & Configuration Security Checklist

> **Scope:** API keys, tokens, passwords, certificates, connection strings, and all environment/runtime configuration.
> **Philosophy:** Defense-in-depth, secure-by-default, least privilege, fail-closed, validate at trust boundaries, deny by default.
> **Reality check:** Nothing here makes a system "unhackable." These controls *harden* secret handling and *raise the bar* for an attacker. Assume any single layer can fail and design so the next layer still holds.
> **Standards referenced:** OWASP ASVS v4 (V2 Auth, V6 Cryptography, V7 Logging, V9 Communications, V14 Config), OWASP Top 10 2021 (A02 Cryptographic Failures, A05 Security Misconfiguration, A07 Identification & Authentication Failures), OWASP Cheat Sheets (Secrets Management, Key Management, Cryptographic Storage), OWASP SAMM, CWE-798 (Hard-coded Credentials), CWE-200, CWE-312, CWE-532, NIST SP 800-57 (Key Management).

---

## 0. Quick triage (do these first)

- [ ] Run a secret scanner across the **full git history**, not just the working tree (see §8). Committed secrets persist in history even after deletion.
- [ ] Confirm `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `credentials.json`, `*.tfstate` are in `.gitignore` (see §3).
- [ ] Confirm no secrets are baked into client-side bundles (browser JS, mobile apps, source maps). Anything shipped to the client is public.
- [ ] Confirm the app **fails to boot** if a required secret is missing or malformed (fail-closed, see §2).
- [ ] Confirm production and development use **separate, non-overlapping** credentials (see §7).

---

## 1. No secrets in code or repo (CWE-798, OWASP A05)

- [ ] No hardcoded API keys, tokens, passwords, private keys, or connection strings anywhere in source, tests, fixtures, seed scripts, or docs.
- [ ] No secrets in configuration files committed to the repo (`config.json`, `settings.py`, `application.yml`, `appsettings.json`, etc.). Commit a **template** with placeholder values instead.
- [ ] No secrets in `Dockerfile` (`ENV SECRET=...`), `docker-compose.yml`, Kubernetes manifests, Helm `values.yaml`, or CI/CD YAML committed to the repo. Use build secrets / runtime injection.
- [ ] No secrets in `package.json` scripts, `Makefile`, shell scripts, or Git hooks.
- [ ] No secrets passed as command-line arguments (visible in `ps`, shell history, and process listings). Use env vars or files with restricted permissions.
- [ ] No secrets in URLs (query strings get logged by proxies, load balancers, and browsers). Use headers or request bodies.
- [ ] No secrets in code comments, TODOs, or commented-out blocks.
- [ ] No secrets embedded in client-side code (React/Vue/mobile). If the client needs to call a protected API, proxy through a backend that holds the secret. **Never trust the client to keep a secret.**
- [ ] No secrets in **source maps** shipped to production, and no secrets recoverable by decompiling mobile binaries.
- [ ] No secrets in test snapshots, recorded HTTP fixtures (VCR/cassettes), or e2e test config. Redact before recording.
- [ ] Provide a documented, committed `.env.example` (or `.env.template`) listing **every** required variable with safe placeholder values and a comment describing each. Keep it in sync with the validator (§2).

**Correct pattern — read from environment, never hardcode:**

```python
# GOOD: secret comes from the environment at runtime
import os
api_key = os.environ["STRIPE_API_KEY"]  # raises KeyError if absent -> fail-closed

# BAD: never do this (CWE-798)
# api_key = "sk_live_51H...REAL_KEY..."
```

---

## 2. Validate configuration at boot (fail-closed, validate at trust boundary)

- [ ] All required env vars are validated **at process startup**, before the app accepts traffic. Missing/invalid config → **refuse to start** with a clear, non-secret-leaking error.
- [ ] Validate **types and shapes**, not just presence: ports are integers in range, URLs parse, booleans are real booleans, enums are within an allowed set, secrets meet minimum length/entropy.
- [ ] Use an allow-list of expected variables. Reject or warn on unexpected/unknown config to catch typos and stale settings.
- [ ] Fail-closed defaults: when a security-relevant flag is unset, default to the **secure** value (auth required, TLS on, debug off, CORS closed). Never default to permissive.
- [ ] Validation errors must **never** print the secret value itself, only the variable name and the nature of the problem.
- [ ] Validate once, expose a typed/immutable config object to the rest of the app. Do not call `os.environ` / `process.env` ad hoc throughout the codebase.
- [ ] Distinguish *required in prod* vs *optional in dev* explicitly, keyed off an explicit `NODE_ENV` / `APP_ENV` that is itself validated against an allow-list (`development | staging | production`).

**Correct pattern — schema validation at boot (Node/TypeScript with zod):**

```typescript
import { z } from "zod";

const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "staging", "production"]),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  DATABASE_URL: z.string().url(),
  JWT_SECRET: z.string().min(32, "JWT_SECRET must be >= 32 chars"),
  STRIPE_API_KEY: z.string().startsWith("sk_"),
  ENABLE_DEBUG: z.coerce.boolean().default(false), // secure default: off
});

// Parse at import time -> process exits non-zero on invalid config (fail-closed)
const parsed = EnvSchema.safeParse(process.env);
if (!parsed.success) {
  // Log variable names + issues only, never the values.
  console.error("Invalid configuration:", parsed.error.flatten().fieldErrors);
  process.exit(1);
}

export const config = Object.freeze(parsed.data);
```

**Correct pattern — Python (pydantic-settings):**

```python
from pydantic import Field, PostgresDsn
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="forbid")  # reject unknown

    app_env: str = Field(pattern="^(development|staging|production)$")
    database_url: PostgresDsn
    jwt_secret: str = Field(min_length=32)
    enable_debug: bool = False  # secure default

settings = Settings()  # raises ValidationError at import -> fail-closed
```

---

## 3. `.env` file hygiene

- [ ] `.env`, `.env.local`, `.env.*.local`, and all environment-specific variants are in `.gitignore`. The only committed env file is the placeholder template (`.env.example`).
- [ ] Confirm no `.env` file is *already tracked* (a later `.gitignore` does not untrack an already-committed file): run `git ls-files | grep -E '\.env'` and `git rm --cached` any that show up (then rotate, see §0/§5).
- [ ] `.env` files on disk have restrictive permissions: `chmod 600` (owner read/write only). Verify no world/group read.
- [ ] `.env` files are **not** copied into Docker images. Add `.env*` to `.dockerignore`. Inject env at container runtime instead.
- [ ] `.env` files are not bundled, archived, or backed up to unencrypted/world-readable locations.
- [ ] In production, prefer injecting config from a secret manager / orchestrator env (not a flat `.env` on disk). `.env` is acceptable for local dev only.
- [ ] No production secrets in any developer's local `.env`. Local dev uses dev/sandbox credentials only (see §7).
- [ ] Documented onboarding: how a new dev obtains dev secrets (via secret manager or secure share), **never** via Slack/email/commit.
- [ ] Editor/IDE history, `.env.bak`, swap files, and `*~` backups of env files are gitignored and not deployed.

**`.gitignore` minimum:**

```gitignore
# Secrets & local config
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*.crt
credentials.json
service-account*.json
*.tfstate
*.tfstate.*
.terraform/
```

**`.dockerignore` minimum:**

```dockerignore
.env
.env.*
!.env.example
*.pem
*.key
.git
```

---

## 4. Secret managers / KMS (centralize, don't sprinkle)

- [ ] Production secrets live in a dedicated secret manager (AWS Secrets Manager / SSM Parameter Store, GCP Secret Manager, Azure Key Vault, HashiCorp Vault) — not in plaintext env files, not in the repo, not in CI variables long-term.
- [ ] Secrets are encrypted **at rest** (KMS-backed) and **in transit** (TLS to the secret manager). OWASP A02.
- [ ] Application authenticates to the secret manager via workload identity / IAM role / instance profile — **not** a static bootstrap credential committed anywhere. (Solve the "secret-zero" problem with platform-native identity.)
- [ ] Secrets are fetched at runtime (boot or on-demand) and held **in memory only**. Avoid writing fetched secrets back to disk.
- [ ] Caching of fetched secrets has a TTL so rotation propagates (see §5). On a downstream auth failure, force a refresh before failing.
- [ ] Use envelope encryption / KMS for any application-managed encryption keys (DEK encrypted by KMS-held KEK). Do not store data-encryption keys in plaintext alongside the data. OWASP Key Management Cheat Sheet.
- [ ] Access to the secret manager is itself least-privilege (see §6) and **audit-logged** (CloudTrail / Cloud Audit Logs / Vault audit device). Reads of high-value secrets are alertable.
- [ ] No secret manager values are echoed into application logs, error pages, or telemetry (see §9).
- [ ] Disaster recovery: secret manager has backups/replication and a documented break-glass procedure that is itself audited and time-boxed.

**Correct pattern — fetch at runtime from AWS Secrets Manager (cached, TLS, IAM-auth):**

```python
import json, boto3
from functools import lru_cache

@lru_cache(maxsize=8)  # short-lived cache; invalidate/restart on rotation
def get_secret(name: str) -> dict:
    client = boto3.client("secretsmanager")  # auth via IAM role, no static creds
    resp = client.get_secret_value(SecretId=name)
    return json.loads(resp["SecretString"])

db = get_secret("prod/myapp/db")
# use db["password"] in-memory; never log it, never write it to disk
```

---

## 5. Rotation

- [ ] Every secret has a defined rotation policy and owner. Document max lifetime per secret class (e.g., short-lived tokens hours/days; static API keys 30–90 days; signing keys per NIST SP 800-57).
- [ ] Rotation is **automated** where the provider supports it (e.g., Secrets Manager rotation Lambdas, Vault dynamic secrets). Manual rotation has a calendar reminder and runbook.
- [ ] Rotation supports **overlap / dual-validity**: new secret is accepted before the old one is revoked, so rotation causes zero downtime (two-secret / active+next pattern).
- [ ] Application reads secrets in a way that picks up rotated values without a redeploy (TTL cache refresh, or graceful reload), or rotation is paired with a rolling restart.
- [ ] **Immediate rotation on exposure:** any secret that touched a public repo, a log, a chat, a screen-share, or a departing employee's access is rotated, not just deleted. (Deleting a committed secret from a file does not remove it from git history or from anyone who already cloned it.)
- [ ] Signing/encryption keys support key IDs / versioning so old material can verify-only during transition and then be retired.
- [ ] Rotation events are logged and verified (confirm the new secret works end-to-end; confirm the old one is rejected after the grace window).
- [ ] Certificates and TLS material have expiry monitoring and auto-renewal (e.g., ACME). Alert well before expiry. OWASP A02.

---

## 6. Least-privilege keys (deny by default, OWASP A01/A05)

- [ ] Each service/credential is scoped to the **minimum** permissions and resources it needs. Start from deny-all and add only what's required.
- [ ] Prefer **restricted / scoped** keys over full-access keys (e.g., Stripe restricted keys, GitHub fine-grained PATs, cloud IAM policies scoped to specific ARNs/resources and actions).
- [ ] Separate read vs write credentials where feasible. Background jobs, analytics, and reporting should use read-only access.
- [ ] One credential per service/identity — **no shared "god" keys** across multiple apps. This bounds blast radius and makes rotation/revocation surgical.
- [ ] Prefer **short-lived, dynamically-issued** credentials (Vault dynamic DB creds, cloud STS/role assumption, OIDC federation for CI) over long-lived static keys.
- [ ] Bind credentials to context where supported: source IP allow-lists, network/VPC restrictions, mTLS, audience/issuer constraints on tokens.
- [ ] No use of root/owner cloud accounts for application workloads. Root account is locked down with MFA and used only for break-glass.
- [ ] Periodically review and prune unused permissions and dormant credentials (access analyzer / last-used data). Revoke anything unused for N days.
- [ ] Webhook and inbound integrations verify signatures with a dedicated signing secret; that secret is least-privilege and rotatable independent of API keys.

---

## 7. Separating prod / dev / staging (deny by default across environments)

- [ ] Production, staging, and development use **entirely separate** credentials, secret stores, databases, and cloud accounts/projects/subscriptions. No credential is valid across environments.
- [ ] No production data or production secrets ever flow into dev/staging. Use synthetic or anonymized data for non-prod.
- [ ] An explicit, validated `APP_ENV`/`NODE_ENV` selects the config set; the value is allow-listed (§2) and drives fail-closed prod defaults (debug off, verbose errors off, TLS enforced).
- [ ] Debug endpoints, admin panels, mock auth, seed routes, and test backdoors are **compiled/flagged out** of production builds — not merely hidden. Verify they 404 in prod. OWASP A05.
- [ ] Third-party integrations use sandbox/test keys in non-prod (e.g., `sk_test_` vs `sk_live_`) with a guard that prevents live keys in non-prod and test keys in prod.
- [ ] CI/CD pipelines scope environment secrets per stage; a dev/PR pipeline cannot read production secrets. Use environment protection rules / required approvals for prod deploys.
- [ ] Network isolation: prod resources are not reachable from dev networks and vice versa. Separate VPCs/projects, no shared service accounts.
- [ ] Access to production secrets is gated by stronger controls (MFA, just-in-time access, approval) than dev secrets.

---

## 8. Detecting committed secrets (verify at the trust boundary: the commit)

- [ ] A **pre-commit hook** runs a secret scanner locally so secrets are caught before they ever reach the remote (e.g., `gitleaks protect --staged`, `detect-secrets`, `trufflehog`).
- [ ] **CI** runs a secret scan on every push/PR and **fails the build** on findings (fail-closed). Don't merge on detection.
- [ ] Enable provider-side push protection where available (e.g., GitHub Secret Scanning + Push Protection) as a backstop.
- [ ] Periodically scan the **entire git history** (not just HEAD) — secrets may predate the current scanner.
- [ ] Maintain an audited, reviewed allow-list/baseline for false positives (`.gitleaks.toml`, `.secrets.baseline`). Every entry has a justification; the baseline itself is code-reviewed.
- [ ] On any true positive: **rotate the secret first** (§5), then purge from history (`git filter-repo` / BFG), force-push, and notify everyone to re-clone. Treat the secret as compromised regardless.
- [ ] Scanners cover non-obvious locations: notebooks, `.env*` files, IaC, CI YAML, mobile resource bundles, and binary blobs.

**Pre-commit hook (`.pre-commit-config.yaml`):**

```yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.4
    hooks:
      - id: gitleaks
```

**CI gate (GitHub Actions) — scans full history, fails on findings:**

```yaml
name: secret-scan
on: [push, pull_request]
permissions:
  contents: read
jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # full history, not a shallow clone
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITLEAKS_ENABLE_UPLOAD_ARTIFACT: "false"  # don't upload findings as artifacts
```

**Manual full-history scan:**

```bash
# Scan complete history for committed secrets
gitleaks detect --source . --redact --log-opts="--all"

# Deep scan including verified live-credential checks
trufflehog git file://. --only-verified
```

---

## 9. Secrets in logs, errors & telemetry (CWE-532, OWASP A09)

- [ ] No secrets, tokens, passwords, full PANs, or session identifiers in application logs, access logs, or stack traces.
- [ ] Logging framework applies **redaction/masking** for known sensitive keys (`password`, `authorization`, `api_key`, `token`, `secret`, `set-cookie`, etc.) at the formatter level, so it can't be bypassed by ad hoc logging.
- [ ] Request/response logging redacts `Authorization`, `Cookie`, `Set-Cookie` headers and sensitive body fields. Never log full request bodies of auth/payment endpoints.
- [ ] Production error responses are generic; verbose stack traces and config dumps are disabled in prod (fail-closed default, §7). OWASP A05.
- [ ] Crash/error-reporting tools (Sentry, etc.) have data-scrubbing rules for secrets and PII, and the DSN/keys are themselves managed as secrets.
- [ ] Debug/diagnostic endpoints that dump environment/config (`/debug`, `/env`, actuator `/env`, phpinfo) are disabled or locked down in prod.
- [ ] Log storage is access-controlled and retention-limited; logs are not shipped to third parties without scrubbing.

**Correct pattern — redacting logger (Node, pino):**

```typescript
import pino from "pino";

export const logger = pino({
  redact: {
    paths: [
      "req.headers.authorization",
      "req.headers.cookie",
      'res.headers["set-cookie"]',
      "*.password",
      "*.token",
      "*.apiKey",
      "*.secret",
    ],
    censor: "[REDACTED]",
  },
});
```

---

## 10. Cryptography & transport for secrets (OWASP A02, V6/V9)

- [ ] All secrets transit over TLS 1.2+ only. No plaintext transport, no `http://` callbacks for credentials/tokens.
- [ ] Passwords are stored only as salted hashes using a memory-hard KDF (argon2id, scrypt, or bcrypt). **Never** reversible encryption or fast hashes (MD5/SHA-1/unsalted SHA-256) for passwords. OWASP Password Storage Cheat Sheet.
- [ ] Use vetted crypto libraries; never roll your own. No hardcoded IVs, no ECB mode, use authenticated encryption (AES-GCM / libsodium).
- [ ] Randomness for tokens/keys uses a CSPRNG (`secrets`/`os.urandom`, `crypto.randomBytes`), never `Math.random()` or seeded PRNGs.
- [ ] Secret comparisons (tokens, HMACs, signatures) use **constant-time** comparison to avoid timing leaks (`hmac.compare_digest`, `crypto.timingSafeEqual`).
- [ ] Inbound webhook/signature verification is mandatory and fail-closed (reject if signature missing or invalid). Verify against the raw body, not a re-serialized one.
- [ ] Encryption keys are stored/managed via KMS (§4), versioned, and rotatable (§5) — separate from the data they protect.

**Correct pattern — constant-time token comparison:**

```python
import hmac
def token_is_valid(provided: str, expected: str) -> bool:
    return hmac.compare_digest(provided.encode(), expected.encode())  # constant-time
```

---

## 11. Database & connection-string specifics

- [ ] Connection strings are assembled from validated config (§2), never hardcoded, never committed. The password component comes from the secret manager (§4).
- [ ] DB credentials are least-privilege (§6): app user has only the DML it needs, no `SUPERUSER`/`DROP`/schema rights in prod. Migrations run under a separate, elevated, short-lived credential.
- [ ] Prefer dynamic, short-lived DB credentials (Vault DB engine) or IAM auth (RDS IAM) over long-lived passwords.
- [ ] TLS is enforced on DB connections (`sslmode=require`/`verify-full`); reject unencrypted connections server-side.
- [ ] **All queries are parameterized / use prepared statements or a query builder.** No string-concatenated SQL — this is both an injection control (OWASP A03) and prevents secrets/PII leaking through error-based injection.

**Correct pattern — parameterized query (no concatenation, OWASP A03):**

```python
# GOOD: parameters are bound, not interpolated
cur.execute("SELECT id, email FROM users WHERE email = %s", (user_email,))

# BAD: never build SQL by concatenation/format
# cur.execute(f"SELECT id FROM users WHERE email = '{user_email}'")
```

---

## 12. Sign-off / periodic review

- [ ] Secret inventory exists: every secret, its owner, store, rotation policy, and last-rotated date is documented.
- [ ] Secret scanning (pre-commit + CI + full-history) is verified working — confirmed by a deliberate test detection, not assumed.
- [ ] Boot-time config validation is verified to **fail-closed** — confirmed by removing a required var in a test env and observing refusal to start.
- [ ] Least-privilege reviewed: unused permissions/credentials pruned in the last review cycle.
- [ ] Incident runbook exists for "secret leaked" (rotate → revoke → purge history → audit access logs → notify) and has been rehearsed.
- [ ] No control here is treated as making the system "unhackable" — each is a hardening layer; assume one will fail and confirm the next layer holds.
