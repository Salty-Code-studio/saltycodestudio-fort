# Secrets Management

> Part of **saltycodestudio-fort**. Like everything in this toolkit, this pattern
> *raises the bar* — it removes whole classes of cheap, catastrophic mistakes
> (committed credentials, boot-time-undefined secrets, sprawling least-privilege
> violations) and shrinks the blast radius of the rest. It does **not** make
> anything unhackable. Pair it with the program described in the repo
> `README.md` (threat modeling, review, pentest, monitoring, rotation, patching).

---

## The threat

A *secret* is anything that grants access: database passwords, API keys, signing
keys, OAuth client secrets, TLS private keys, webhook signing secrets, encryption
keys, service-account tokens. They are the keys to the kingdom — and they leak in
boringly predictable ways:

- **Hardcoded in source / committed to git.** A key pasted into a file and pushed
  is now in your git history *forever* (and on every clone, fork, and CI cache),
  even if a later commit "removes" it. Public-repo secret-scanners and bots find
  these within **minutes** of a push.
- **Baked into client bundles or container images.** Anything shipped to the
  browser, a mobile app, or a `docker history` layer is readable by anyone who
  has the artifact. There are no secrets on the client.
- **Logged or echoed.** Secrets printed to stdout, dumped into error reports,
  stack traces, request logs, or analytics end up in log aggregators and SaaS
  vendors that were never in scope for "where our keys live."
- **Undefined at boot, discovered in production.** A missing or empty env var
  that the app *silently tolerates* (falling back to a default, an empty string,
  or "development mode") turns a config mistake into an authn/authz bypass or an
  outage at the worst possible moment.
- **Over-scoped and immortal.** A single "god" key with full read/write on every
  resource, no expiry, shared across `dev`/`staging`/`prod`, that nobody can
  rotate without downtime. When (not if) it leaks, the attacker gets everything,
  everywhere, indefinitely.
- **Shared across environments.** A production key sitting in a developer laptop's
  `.env` (or a staging key that also works in prod) means a low-trust environment
  can reach a high-trust one.

These map directly to the OWASP catalogue:

- **OWASP Top 10 — [A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)** (default/empty credentials, secrets in config, over-permissive setup)
- **OWASP Top 10 — [A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)** (weak/shared/long-lived credentials)
- **OWASP Top 10 — [A02:2021 Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)** (hardcoded keys, no rotation)
- **OWASP Top 10 — [A04:2021 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)** (no rotation story, no least privilege by design)
- **OWASP ASVS v4.0.3 — [V6 Stored Cryptography](https://owasp.org/www-project-application-security-verification-standard/)**, V14.1/V14.2 (build, dependency & config — no secrets in source, secrets via secrets manager)
- **OWASP Cheat Sheets — [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)**, [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)
- **CWE — [CWE-798 Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)**, [CWE-256 Plaintext Storage of a Password](https://cwe.mitre.org/data/definitions/256.html), [CWE-321 Use of Hard-coded Cryptographic Key](https://cwe.mitre.org/data/definitions/321.html)

---

## Why it matters

Secrets are the single highest-leverage target in your system. One leaked
long-lived database password can mean the entire dataset; one leaked signing key
means an attacker can mint valid tokens. Unlike a code bug — which often needs a
specific exploit path — a leaked credential is *used directly*.

Two properties decide how bad a leak is:

1. **Scope** — what can this credential do? A least-privilege, read-only,
   single-resource key is a contained incident. A god key is a company-ending one.
2. **Lifetime** — how long is the leaked credential valid? A short-lived,
   rotatable credential closes the window automatically. An immortal one is
   exploitable forever.

Good secrets management is the discipline that keeps both small: **validate at
boot** so the app fails closed instead of running half-configured; **never commit
or hardcode** so secrets never enter durable, copied, scanned artifacts; **use a
secret manager / KMS** so secrets are centralized, access-controlled, audited, and
encrypted at rest; **rotate** so leaked secrets expire; **scope least-privilege**
so a leak is contained; and **separate environments** so a low-trust mistake can't
reach high-trust data.

It is **necessary but not sufficient.** It complements — never replaces — strong
authn/authz, network segmentation, monitoring, and incident response.

---

## The secure approach

### 1. Validate every secret at boot (fail closed)

The application's first act is to **load and validate** all required configuration
against a strict schema, then **refuse to start** if anything is missing,
malformed, or obviously a placeholder. This is *validate-at-the-trust-boundary*
applied to config: the env/secret-store is an untrusted input until proven valid.

- Treat config as a typed, validated object — never `process.env.FOO` scattered
  across the codebase.
- Reject empty strings, dev placeholders (`changeme`, `xxx`, `your-key-here`), and
  values below a minimum entropy/length for keys.
- In production, **require** the real values — no insecure default fallbacks. A
  fallback secret is a backdoor.
- Validate once, at startup, in one module. Fail with a *non-secret* error message
  ("DATABASE_URL is required") — never print the value.

### 2. Never hardcode, never commit

- No secret literals in source, ever (CWE-798/CWE-321). Read from the environment
  or a secret manager at runtime.
- `.gitignore` every `.env*` (keep an `.env.example` with **dummy** values for
  documentation). This repo's `.gitignore` already does this.
- Run a **pre-commit secret scanner** (gitleaks / trufflehog / detect-secrets) and
  the same scan in CI — fail the build on a hit. Enable your platform's push
  protection (e.g. GitHub Secret Scanning) as a backstop.
- Keep secrets out of client bundles, container image layers, build args, CI logs,
  and crash reports. If a value reaches the browser, it is **not** a secret.

### 3. Use a secret manager / KMS

Centralize secrets in a managed store rather than scattering raw env files across
hosts: **AWS Secrets Manager / SSM Parameter Store, GCP Secret Manager, Azure Key
Vault, or HashiCorp Vault**, with envelope encryption backed by a **KMS** (AWS
KMS, GCP KMS, Azure Key Vault keys). This gives you, by default:

- Encryption at rest, fine-grained IAM access policies, and an **audit trail** of
  who read which secret when.
- Versioning and staged rotation (`AWSCURRENT` / `AWSPENDING`).
- Fetch secrets at boot (or via a sidecar/CSI driver) and hold them **in memory**;
  do not write them to disk or bake them into the image.
- Cache with a short TTL and re-fetch so rotation propagates without redeploys.

`.env` files are acceptable for **local development only**. Production secrets
belong in a manager.

### 4. Rotate routinely and on incident

- Every long-lived secret needs an **owner, an expiry, and a documented rotation
  procedure** — ideally automated. Rotation you can't do under pressure isn't a
  control.
- Support **overlapping validity** (two valid keys at once) so rotation is
  zero-downtime: deploy the new key, switch readers, retire the old.
- Prefer **short-lived, dynamically-issued credentials** (IAM role assumption,
  Vault dynamic secrets, OIDC workload identity) over static long-lived keys —
  they self-expire, so a leak has a built-in deadline.
- On any suspected exposure, **revoke and rotate first**, investigate second.

### 5. Least-privilege scoping

- Each service gets its **own** credential, scoped to exactly the resources and
  actions it needs (deny by default; grant the minimum). No shared god keys.
- Prefer per-resource, read-only-where-possible, IP/network-restricted keys.
- Separate **read** from **write/admin** credentials; the web tier rarely needs
  admin.

### 6. Separate environments

- `dev`, `staging`, and `prod` get **distinct** secrets, distinct stores/paths,
  and distinct access policies. A prod secret never appears in a dev config.
- Developers should not hold production secrets on their laptops; production
  workloads authenticate via workload identity, not a checked-out key.
- Namespace secret paths by environment (e.g. `prod/payments/stripe`,
  `staging/payments/stripe`) so cross-environment leakage is structurally hard.

### 7. Handle secrets safely in memory

- Don't log them, don't put them in URLs/query strings, redact them from error
  reporters, and keep them out of templates rendered to clients.
- Compare secret-equality (tokens, signatures, webhook secrets) with a
  **constant-time** comparison to avoid timing side channels.

---

## DO

- **DO** load and **validate all config at boot** against a strict schema, and
  **fail closed** (refuse to start) on anything missing/malformed/placeholder.
- **DO** read secrets from the **environment or a secret manager** at runtime —
  never from source literals.
- **DO** `.gitignore` all `.env*` files and ship an `.env.example` with **dummy**
  values only.
- **DO** run a **secret scanner pre-commit and in CI**, and enable push protection.
- **DO** centralize production secrets in a **secret manager / KMS** with IAM
  access control and audit logging.
- **DO** give each service its **own least-privilege** credential (deny by default).
- **DO** **rotate** on a schedule and immediately on suspected exposure; support
  overlapping keys for zero-downtime rotation.
- **DO** prefer **short-lived / dynamic** credentials (role assumption, OIDC,
  Vault dynamic secrets) over static long-lived keys.
- **DO** keep `dev` / `staging` / `prod` secrets **separate** and namespaced.
- **DO** **redact** secrets from logs, errors, traces, and crash reports, and use
  **constant-time** comparison for secret/token equality.

## DON'T

- **DON'T** hardcode a secret in source or commit a real `.env` — git history is
  forever (CWE-798).
- **DON'T** ship secrets to the **client** (browser bundle, mobile app) or bake
  them into **container image layers** / build args.
- **DON'T** fall back to a **default / empty / placeholder** secret in production —
  that's a backdoor, not a default.
- **DON'T** scatter raw `process.env.X` / `os.environ["X"]` reads across the
  codebase; centralize and validate once.
- **DON'T** share **one god key** across services or environments.
- **DON'T** create secrets that **never expire** and that nobody can rotate.
- **DON'T** put secrets in **URLs, query strings, logs, or templates**.
- **DON'T** compare secrets with `==` / `===` (timing side channel) — use a
  constant-time compare.
- **DON'T** treat a dev `.env` as production secret storage.

---

## Common mistakes

1. **Committed `.env`.** "We'll remove it later." It's already in history, already
   cloned, already scanned by bots. Removing the file doesn't remove the secret —
   you must **rotate** it.
2. **Insecure default fallback.** `const key = process.env.KEY || "dev-secret"`
   silently runs prod on a known secret. Require it; fail closed.
3. **Empty-string passes validation.** `if (process.env.KEY)` is truthy-only;
   an unset var becomes `undefined`, an empty one passes some checks. Validate
   presence **and** shape (length/entropy/format).
4. **Secret in the client bundle.** `NEXT_PUBLIC_*` / `VITE_*` / `REACT_APP_*`
   vars are shipped to the browser. Never put real secrets behind those prefixes.
5. **Secrets in logs.** Logging the full request/config object, or a DB URL with
   the password inline, leaks it to every log sink.
6. **God key everywhere.** One full-access API key shared across services and
   environments turns any single leak into total compromise.
7. **No rotation story.** A key created three years ago, owned by someone who
   left, that nobody dares touch. When it leaks you can't rotate without an outage.
8. **Cross-environment reuse.** The same Stripe/DB key in dev and prod means a dev
   leak is a prod breach.
9. **Baked into the image.** `ENV API_KEY=...` in a Dockerfile is readable via
   `docker history`. Inject at runtime instead.
10. **`==` on tokens.** Non-constant-time comparison of API keys / webhook
    signatures leaks length and content via timing.

---

## How to verify it works

- **Boot-validation test.** Unset a required secret (or set it to `changeme`) and
  confirm the app **refuses to start** with a clear, non-secret error — not a
  silent fallback.
- **Repo-scan test.** Run gitleaks/trufflehog over the working tree **and full
  history**; confirm zero findings. Verify the pre-commit hook blocks a planted
  fake secret.
- **Client-bundle test.** Build the frontend and grep the output bundle for any
  secret value; confirm none are present.
- **Image test.** `docker history --no-trunc <image>` and inspect layers; confirm
  no secrets in build args or `ENV`.
- **Log test.** Trigger errors and log lines that touch config; confirm secrets
  are **redacted**, not printed.
- **Rotation drill.** Rotate a secret in the manager and confirm running instances
  pick up the new value (cache TTL) without a hardcoded redeploy, and that the old
  value stops working after the overlap window.
- **Least-privilege test.** With a service's credential, attempt an action outside
  its scope; confirm it's **denied**.

---

## Files in this pattern

- [`secrets-management.ts`](./secrets-management.ts) — TypeScript (Node, ESM).
  A boot-time config loader/validator (zod) that fails closed, a pluggable
  `SecretProvider` interface with env and AWS-Secrets-Manager reference
  implementations, short-TTL caching for rotation, redaction and constant-time
  compare helpers. Framework-agnostic; usable in Express, Fastify, and Next.js.
- [`secrets-management.py`](./secrets-management.py) — Python (FastAPI). The same
  approach with pydantic-settings for boot validation (fail closed), a
  `SecretProvider` protocol with env and AWS reference implementations, cached
  rotation-aware fetches, redaction and constant-time compare helpers, and a
  FastAPI lifespan/dependency wiring example.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

> The snippets are **production-grade and meant to be read, understood, and
> adapted** — not blindly pasted. Wire your real secret manager via the provider
> interface, keep the boot validation strict, and keep the surrounding program
> (scanning, rotation, monitoring, least-privilege IAM) in place.
