# saltycodestudio-fort

A backend **security toolkit** by saltycodestudio: practical checklists, reusable
secure patterns, hardened project starters, and domain-specific blueprints for
shipping backends that are hard to break.

It is opinionated, defense-in-depth, and secure-by-default. It exists so you do
not have to rediscover the same hardening lessons (and the same OWASP findings)
on every new service.

---

## Honest disclaimer (read this first)

**No system is unhackable. This toolkit does not make your system unhackable, and
anyone who tells you otherwise is selling something.**

What this toolkit does is *raise the bar*. It applies well-understood, industry
best-practice controls so that the cheap, common, automated attacks fail and the
expensive ones become noticeably harder. That is the entire and honest goal:
hardened, not invulnerable.

Security is a process, not a file you copy in once. The patterns here are
**necessary but not sufficient**. To actually defend a system in production you
must pair them with the work that no static toolkit can do for you:

- **Threat modeling** — understand what you are protecting and from whom, before
  you write controls.
- **Independent code review and security audits** — a second set of trained eyes,
  not the author of the code.
- **Penetration testing** — adversarial testing against a deployed, realistic
  environment.
- **Dependency and supply-chain scanning** — your dependencies are your attack
  surface. Run SCA (e.g. `npm audit`, `pip-audit`, Dependabot, Trivy, OSV-Scanner)
  in CI and patch on a schedule, not "eventually."
- **Static and dynamic analysis (SAST/DAST)** and secret scanning in CI.
- **Logging, monitoring, alerting, and a written incident-response plan** —
  assume breach. You cannot respond to what you cannot see.
- **Patching and key rotation** as ongoing operational practice.

If you adopt the patterns here and skip the list above, you are not secure. You
are slightly less easy to attack. Treat this toolkit as one layer of a larger
program.

---

## Security philosophy

Every artifact in this repo is built on the same principles. When in doubt,
re-derive your decision from these:

1. **Defense-in-depth** — never rely on a single control. Assume any one layer
   (the WAF, the auth check, the input filter) will eventually fail, and make
   sure another layer is behind it.
2. **Secure-by-default** — the default configuration is the safe one. Insecure
   behavior must be an explicit, deliberate, documented opt-in — never the path
   of least resistance.
3. **Least privilege** — every component, credential, token, container, and
   database role gets the minimum access it needs to do its job, and nothing
   more. Scope tokens. Scope DB grants. Scope IAM roles.
4. **Fail closed** — when something goes wrong (a check errors, a dependency is
   unreachable, a token can't be verified), deny the request. Errors must never
   silently grant access. A 500 is safer than an unintended 200.
5. **Validate at trust boundaries** — validate, parse, and normalize data the
   moment it crosses from a less-trusted zone into a more-trusted one (client to
   server, service to service, queue to worker). Re-validate on the server even
   if the client already validated.
6. **Never trust client input** — anything that comes from outside your trust
   boundary (request bodies, headers, cookies, query strings, file uploads,
   webhook payloads, JWT claims) is hostile until proven otherwise. Allow-list
   what is valid; do not blocklist what is bad.
7. **Deny by default** — authorization, network rules, CORS origins, and CSP
   sources all start from "nothing is allowed" and explicitly add only what is
   required. Open-by-default-then-restrict is how things get missed.

These principles map directly to the
[OWASP Top 10](https://owasp.org/www-project-top-ten/),
[OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
(Application Security Verification Standard), and the
[OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/). Where a specific
control maps to a specific OWASP item, the relevant checklist or pattern cites it.

---

## Who this is for

- **Backend and full-stack engineers** standing up a new service who want a
  hardened baseline instead of a blank `main.ts` / `main.py`.
- **Tech leads and founders** who need a defensible security posture before a
  launch, an audit, or a customer security questionnaire.
- **Reviewers** who want a concrete checklist to review a PR or a service
  against, instead of relying on memory.
- **Anyone inheriting a codebase** who needs to quickly assess and raise its
  security baseline.

It assumes you are comfortable with a typical backend stack (HTTP APIs, a
relational database, auth, deployment) but does **not** assume you are a security
specialist. That is the point.

---

## Folder layout

```text
saltycodestudio-fort/
├── README.md          ← you are here
├── checklists/        ← actionable, copy-into-your-PR security checklists
├── patterns/          ← documented secure patterns + reference snippets
├── starters/          ← hardened, ready-to-clone project starters
└── examples/          ← domain blueprints: end-to-end secure designs
```

### `checklists/`
Plain, actionable checklists you actually run — pre-launch hardening, auth
review, input-validation review, dependency hygiene, secrets management,
logging/monitoring readiness, and an incident-response readiness check. Each item
is concrete and verifiable (something you can check off with evidence), and items
cite the OWASP control they map to. Use these in PR templates and release gates.

### `patterns/`
Reusable, framework-agnostic secure patterns with reference implementations:
authentication and session/token handling, authorization (deny-by-default
RBAC/ABAC), input validation and output encoding, parameterized data access,
rate limiting and abuse prevention, secrets handling, secure HTTP headers and
CORS, file-upload handling, and webhook signature verification. Each pattern
explains the threat it mitigates, the principle behind it, and how to verify it
works. Snippets are illustrative and meant to be adapted — read them, understand
them, then apply them.

### `starters/`
Hardened, ready-to-clone project starters that wire the patterns together into a
runnable baseline: secure defaults, security headers on by default, structured
logging, input validation at the edge, parameterized DB access, environment-based
configuration (no secrets in code), and a sane dependency posture. Clone, read the
starter's own README, swap in your real configuration via environment variables,
and build on top. **The starters are baselines, not finished products** — you
still owe them the audit/pentest/scanning work from the disclaimer above.

### `examples/`
End-to-end domain blueprints showing how the principles, patterns, and starters
compose for real shapes of system — e.g. a public REST API, a multi-tenant SaaS
backend, a webhook receiver, a file-upload service, a payments/PII-handling flow.
These are reference designs to learn from and adapt, not drop-in production
systems.

---

## Code standards in this repo

All code in this toolkit is held to the same bar. If you contribute, match it:

- **No hardcoded secrets, keys, tokens, or credentials — ever.** Configuration
  comes from environment variables or a secrets manager. The only committed
  example is `.env.example` with placeholder values; real `.env` files are
  git-ignored.
- **Parameterized queries only.** No string-concatenated or string-interpolated
  SQL. Use prepared statements / parameter binding / a query builder's safe API.
  This is non-negotiable (maps to OWASP A03: Injection).
- **No `eval`, no dynamic code execution on untrusted input**, no deserializing
  untrusted data into live objects.
- **Validate and allow-list at the boundary**, encode/escape on output for the
  correct context (HTML, SQL, shell, etc.).
- **Fail closed.** Error and exception paths deny access; they never fall through
  to "allow."
- **Production-grade and correct.** No insecure shortcuts "just for the demo" —
  a demo with an insecure shortcut is how the shortcut ends up in production.

---

## Start here

New to the toolkit? Work through it in this order:

1. **Read the disclaimer and philosophy above.** They are the lens for everything
   else. If you internalize "no system is unhackable / defense-in-depth /
   secure-by-default / fail closed," the rest follows.
2. **Run a baseline assessment with `checklists/`.** Pick the checklist that
   matches what you are doing (new service, pre-launch, inherited codebase) and
   honestly mark where you stand. The gaps are your backlog.
3. **Pull the relevant `patterns/`** for the highest-priority gaps you found —
   typically auth, authorization, input validation, and parameterized data
   access first. Understand each pattern before applying it; do not cargo-cult.
4. **Bootstrap from `starters/`** if you are starting fresh, or graft individual
   patterns into your existing service if you are not.
5. **Study a matching blueprint in `examples/`** to see how the pieces fit
   together for your kind of system.
6. **Set up the surrounding program from the disclaimer** — dependency scanning,
   SAST/secret-scanning in CI, monitoring/alerting, and schedule your first
   independent review or pentest. The toolkit got you to a hardened baseline; this
   step is how you stay there.

> Remember: finishing this list makes you *meaningfully harder to attack*, not
> *impossible to attack*. Keep auditing, keep scanning, keep monitoring, and keep
> patching. Security is maintained, never finished.
