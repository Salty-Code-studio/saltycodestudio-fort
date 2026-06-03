# Supply Chain & Dependency Security Checklist

> Scope: third-party dependency hygiene, lockfiles, SCA/audit tooling, automated updates,
> pinning, package verification, build provenance, typosquat defense, and SBOM basics.
> Stacks covered: Node/npm/pnpm/yarn and Python/pip/Poetry/uv. Patterns generalize to others.
>
> Security philosophy applied throughout: **defense-in-depth, secure-by-default, least
> privilege, fail-closed, validate at trust boundaries, never trust client/registry input,
> deny by default.** No control here makes you "unhackable" — each one *raises the bar* and
> shrinks the blast radius of a compromised or malicious dependency.
>
> Primary references: OWASP Top 10 2021 **A06: Vulnerable and Outdated Components** and
> **A08: Software and Data Integrity Failures**; OWASP Dependency-Check; OWASP CycloneDX;
> SLSA (Supply-chain Levels for Software Artifacts); NIST SSDF (SP 800-218); PEP 740
> (attestations for Python). Treat the package registry as an untrusted trust boundary.

---

## 0. Threat model (read first)

- [ ] Acknowledge the concrete supply-chain attack classes you are defending against:
  - [ ] **Compromised maintainer / hijacked package** (stolen npm/PyPI token, account takeover).
  - [ ] **Typosquatting / combosquatting** (`reqeusts`, `crossenv`, `electron-native-notify`).
  - [ ] **Dependency confusion** (internal package name resolved from public registry — OWASP A08).
  - [ ] **Malicious post-install / build scripts** (`postinstall`, `setup.py`, `build.rs`).
  - [ ] **Transitive vulnerability** (you never imported it; a dep-of-a-dep pulled it in).
  - [ ] **Protestware / sabotage** (maintainer intentionally breaks/poisons their own package).
  - [ ] **Compromised build pipeline** injecting code between source and published artifact.
- [ ] Treat *every* external package — direct and transitive — as untrusted code that runs
  with your process privileges. Deny by default; allow only what is reviewed and pinned.

---

## 1. Lockfiles (the integrity baseline)

- [ ] A lockfile exists, is committed to version control, and is **never** gitignored.
  - Node: `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`
  - Python: `poetry.lock` / `uv.lock` / `requirements.txt` with hashes / `Pipfile.lock`
- [ ] Lockfile pins **exact, fully-resolved versions** of the entire transitive tree, not just
  direct deps.
- [ ] Lockfile records a **cryptographic integrity hash per package** (npm `integrity:` SRI
  `sha512-…`; pip `--require-hashes`). The hash is the trust-boundary check that the bytes you
  install match the bytes that were reviewed/resolved.
- [ ] CI installs **from the lockfile only**, fail-closed if it is out of sync:
  - [ ] npm: `npm ci` (NOT `npm install` — `ci` errors if lockfile and `package.json` disagree).
  - [ ] pnpm: `pnpm install --frozen-lockfile`.
  - [ ] yarn (berry): `yarn install --immutable`.
  - [ ] pip: `pip install --require-hashes -r requirements.txt`.
  - [ ] Poetry: `poetry install --sync` against committed `poetry.lock`; CI runs `poetry lock --check`.
  - [ ] uv: `uv sync --frozen` / `uv pip sync`.
- [ ] Hash-pinned Python requirements are generated reproducibly, e.g.:

  ```bash
  # pip-tools: compile pinned + hashed requirements from a high-level input file
  pip-compile --generate-hashes --output-file=requirements.txt requirements.in
  # install fail-closed: any package missing a matching hash aborts the whole install
  pip install --require-hashes --no-deps -r requirements.txt
  ```

- [ ] A lockfile-drift check runs in CI and **fails the build** if a dev committed code that
  changes deps without regenerating the lockfile.
- [ ] Lockfile changes in PRs are **reviewed**, not rubber-stamped. A diff that adds an
  unexpected package or flips a registry URL is a red flag.

---

## 2. Version pinning & range policy

- [ ] Application (deployable) projects pin dependencies as **exactly as the lockfile allows**;
  do not rely on floating ranges at deploy time.
- [ ] Avoid wildcard / overly-loose ranges in manifests for apps:
  - [ ] Ban `"*"`, `latest`, and bare `>=x` for runtime deps.
  - [ ] Prefer caret/tilde *only* when paired with a committed lockfile that pins the resolution.
- [ ] **Libraries** (published packages) keep sensible ranges to avoid downstream conflicts, but
  still test against a pinned matrix in CI.
- [ ] Pin Git/URL dependencies to an **immutable commit SHA**, never a branch or moving tag.
- [ ] Pin CI/build action versions by **commit SHA**, not by tag (tags are mutable and a common
  pivot point — e.g. GitHub Actions `uses: org/action@<full-40-char-sha>`).
- [ ] Pin container base images by **digest** (`image@sha256:…`), not by floating tag like `:latest`.
- [ ] Document a cadence for *intentional* upgrades so pinning does not silently rot into the
  "outdated components" half of OWASP A06.

---

## 3. SCA / vulnerability scanning (audit tooling)

- [ ] An SCA (Software Composition Analysis) scan runs in CI on **every PR** and on a **scheduled
  job** (new CVEs land against already-merged code).
- [ ] Native audit tools are wired up and **fail the build** at/above a defined severity:
  - [ ] npm: `npm audit --audit-level=high` (and review moderate).
  - [ ] pnpm: `pnpm audit --audit-level=high`.
  - [ ] yarn: `yarn npm audit` (berry) / `yarn audit` (classic).
  - [ ] Python: `pip-audit` (uses the PyPI/OSV advisory data) — `pip-audit -r requirements.txt --strict`.
  - [ ] Python alt: `safety check` if your org standardizes on it.
- [ ] A dedicated SCA scanner runs in addition to native audit (broader DB + transitive graph):
  - [ ] **OWASP Dependency-Check**, **Grype**, **Trivy**, **osv-scanner**, Snyk, or GitHub
    Dependabot alerts.
- [ ] CI gate is **fail-closed**: example threshold gate that blocks merge on high/critical.

  ```yaml
  # .github/workflows/sca.yml — illustrative, pin actions by SHA in real use
  name: sca
  on: [pull_request, schedule]
  jobs:
    audit:
      runs-on: ubuntu-latest
      permissions:
        contents: read        # least privilege: read-only, no write token
      steps:
        - uses: actions/checkout@<full-40-char-sha>
        - uses: actions/setup-node@<full-40-char-sha>
          with: { node-version: '22', cache: 'npm' }
        - run: npm ci --ignore-scripts        # reproducible + no install-time code execution
        - run: npm audit --audit-level=high   # exits non-zero on high/critical -> blocks merge
  ```

- [ ] Suppressions / accepted-risk entries are **explicit, time-boxed, justified, and reviewed**
  (e.g. `.nsprc`, Dependency-Check suppression XML, `pip-audit --ignore-vuln`). No blanket
  "ignore everything" — deny by default, allow specific documented exceptions.
- [ ] Scan results feed a dashboard / issue tracker so vulns are triaged, not just logged.
- [ ] Transitive dependencies are explicitly in scope (most real-world vulns are transitive).
  Use `npm ls <pkg>` / `pip show` / `poetry show --tree` to find *why* a vuln package is present.

---

## 4. Automated updates (Dependabot / Renovate)

- [ ] Automated dependency-update bot is enabled: **Dependabot** or **Renovate**.
- [ ] Security updates are prioritized and can be **auto-merged only after CI + SCA pass**
  (fail-closed: no green pipeline, no merge).
- [ ] Minimal Dependabot config covering app + CI + containers:

  ```yaml
  # .github/dependabot.yml
  version: 2
  updates:
    - package-ecosystem: "npm"
      directory: "/"
      schedule: { interval: "weekly" }
      open-pull-requests-limit: 10
      groups:                       # batch low-risk updates to reduce PR noise
        minor-and-patch:
          update-types: ["minor", "patch"]
    - package-ecosystem: "pip"
      directory: "/"
      schedule: { interval: "weekly" }
    - package-ecosystem: "github-actions"   # keep CI action SHAs current
      directory: "/"
      schedule: { interval: "weekly" }
    - package-ecosystem: "docker"           # keep base-image digests current
      directory: "/"
      schedule: { interval: "weekly" }
  ```

- [ ] **Cooldown / maturity window** is configured so brand-new releases are not auto-pulled the
  instant they publish (mitigates "publish-malicious-then-yank" windows). Renovate example:

  ```json5
  // renovate.json
  {
    "$schema": "https://docs.renovatebot.com/renovate-schema.json",
    "extends": ["config:recommended"],
    "minimumReleaseAge": "3 days",          // wait before adopting a new release
    "internalChecksFilter": "strict",
    "osvVulnerabilityAlerts": true,         // surface OSV advisories
    "lockFileMaintenance": { "enabled": true },
    "packageRules": [
      { "matchUpdateTypes": ["major"], "dependencyDashboardApproval": true }
    ]
  }
  ```

- [ ] Major-version bumps require **human approval** (breaking-change + behavior-change review).
- [ ] Bot PRs run the **full test suite + SCA + lockfile-integrity** check before merge.
- [ ] A human still reviews bot PRs for *suspicious diffs* (new transitive packages, new
  install scripts, registry changes) — automation is a force multiplier, not a substitute for
  the trust-boundary review.

---

## 5. Verifying packages before adoption

- [ ] Before adding **any** new dependency, evaluate it (deny by default until reviewed):
  - [ ] Is it actually needed, or can the platform/stdlib do it? Fewer deps = smaller attack surface.
  - [ ] Maintenance signals: recent commits, release cadence, open-vs-closed issues, # maintainers.
  - [ ] Download/usage popularity sanity check (low downloads + similar-to-popular name = squat risk).
  - [ ] License is compatible and present.
  - [ ] Repo link resolves to real source; published artifact matches the source (provenance, §6).
- [ ] Verify the **exact name** against the canonical package page before installing — confirm
  scope/namespace (`@org/pkg`), correct spelling, and correct registry. (See §7 typosquats.)
- [ ] Cross-check the package against **OSV / advisory DBs** before adoption, not only after:
  - [ ] `osv-scanner` or `pip-audit`/`npm audit` against a scratch install.
- [ ] For high-trust deps, **read the code** of the package (and its install scripts) at the
  pinned version, especially anything with `postinstall`, native bindings, or network calls.
- [ ] Prefer packages that publish **signed provenance / attestations** (§6).
- [ ] Record the decision (why this package, who reviewed, version pinned) so the trust decision
  is auditable later.

---

## 6. Build provenance, signing & install-time hardening

- [ ] **Disable arbitrary install-time script execution by default** (fail-closed), and only
  allow-list specific packages that genuinely need build steps:
  - [ ] npm CI installs use `npm ci --ignore-scripts`; allow-list real build deps explicitly.
  - [ ] pnpm: set `enable-pre-post-scripts=false` / use `onlyBuiltDependencies` allow-list.
  - [ ] Python: prefer prebuilt wheels; `pip install --only-binary :all:` where feasible to
    avoid executing arbitrary `setup.py` at install time.
- [ ] Verify **provenance / attestations** where the registry supports it:
  - [ ] npm: run `npm audit signatures` to verify registry signatures, and prefer packages
    published with **npm provenance** (SLSA-backed attestation linking artifact → source repo
    → CI build).
  - [ ] When *you* publish, publish with provenance: `npm publish --provenance` from CI with
    OIDC, so downstream consumers can verify your artifacts.
  - [ ] Python: prefer packages published via **PyPI Trusted Publishing (OIDC)** and verify
    **PEP 740 attestations** where available.
- [ ] Container/artifact signing & verification in the pipeline:
  - [ ] Sign build outputs and images with **Sigstore cosign**; verify signatures before deploy
    (`cosign verify …`), fail-closed on signature/identity mismatch.
  - [ ] Generate **SLSA provenance** for your own build artifacts.
- [ ] Build in a **clean, ephemeral, least-privilege environment** (fresh CI runner; no
  long-lived creds; read-only tokens where possible — see the `permissions: contents: read`
  pattern in §3).
- [ ] Publish tokens are **scoped, short-lived, and stored as secrets** — never in code, never in
  the repo, never echoed in logs. Prefer OIDC over static long-lived registry tokens.
- [ ] Reproducible builds where practical, so the published artifact can be independently
  re-derived from source and compared.

---

## 7. Typosquat & dependency-confusion defense

- [ ] Lock the registry source explicitly; do **not** let the resolver silently fall back to a
  public registry for internal names (this is the dependency-confusion vector, OWASP A08):
  - [ ] npm: `.npmrc` pins `registry=` and **scopes** internal packages to the private registry
    (`@yourorg:registry=https://registry.internal/…`).
  - [ ] Reserve your internal scope/name on the **public** registry to block name hijack.
  - [ ] Python: pin index with `--index-url` to your private index; avoid `--extra-index-url`
    mixing public+private (use it only with care, or use a single trusted proxy/mirror).
- [ ] Pin/whitelist the registry host; reject unexpected registry URLs in lockfile diffs.
- [ ] Use a **private proxy/mirror** (Artifactory, Verdaccio, Nexus, GitHub Packages, an internal
  PyPI) that caches vetted versions and can block known-malicious packages.
- [ ] Triple-check spelling and namespace on install (`requests` vs `reqeusts`, `python-dateutil`
  vs `dateutil`, `@types/node` vs `types-node`). Copy names from the canonical page; don't type
  from memory.
- [ ] Be suspicious of: packages mimicking a popular name, near-zero downloads, brand-new
  accounts, missing/forked repo links, or packages that "wrap" a popular one.
- [ ] Run a typosquat/heuristic scanner where available (e.g. tools that flag suspicious package
  names and post-install behavior) and review new transitive additions in PRs.
- [ ] Enforce that internal package names are **always scoped/namespaced** so they cannot be
  shadowed by an unscoped public package.

---

## 8. SBOM (Software Bill of Materials) basics

- [ ] Generate an **SBOM for every build/release** — the inventory you need to answer "are we
  affected?" within minutes of the next big CVE.
- [ ] Use a standard format: **CycloneDX** (OWASP) or **SPDX**. Pick one org-wide.
- [ ] Generate from the **resolved dependency graph** (lockfile), so transitive deps are included:

  ```bash
  # CycloneDX generators (examples)
  npx @cyclonedx/cyclonedx-npm --output-file sbom.cdx.json        # Node, from package-lock
  cyclonedx-py environment -o sbom.cdx.json                       # Python environment
  syft dir:. -o cyclonedx-json=sbom.cdx.json                      # language-agnostic (Syft)
  ```

- [ ] **Attach the SBOM to the release artifact** (release asset / registry attestation) so
  consumers and incident responders can retrieve the exact bill of materials per version.
- [ ] **Scan the SBOM**, not just the live tree, for vulns (decouples detection from rebuild):

  ```bash
  grype sbom:sbom.cdx.json --fail-on high        # fail-closed on high/critical
  osv-scanner --sbom=sbom.cdx.json
  ```

- [ ] Store/version SBOMs so you can diff "what changed between releases" and answer audits.
- [ ] Each SBOM includes component name, **exact version**, and ideally hash/purl + license.
- [ ] When a high-profile CVE drops, the SBOM is the **first** lookup: grep all SBOMs for the
  affected component+version range to scope exposure before touching code.

---

## 9. Operational / governance

- [ ] A documented **dependency policy** exists (approval process, allowed licenses, severity
  gates, update cadence, who owns triage). Deny by default; the policy is the allow-list.
- [ ] A documented **incident playbook** for a compromised dependency: detect (SBOM lookup) →
  pin/rollback to known-good → patch/replace → rotate any exposed secrets → post-mortem.
- [ ] Secrets that could enable a supply-chain pivot (registry publish tokens, CI tokens, deploy
  keys) are **rotated on a schedule** and on any suspicion; least-privilege scoped.
- [ ] Periodic prune of unused dependencies (`depcheck`, `pip-autoremove`/`deptry`) — every
  removed package is removed attack surface and one fewer thing to audit.
- [ ] Periodically re-run a **full audit + SBOM diff** on the default branch, not only on PRs, so
  newly disclosed CVEs against already-shipped code are caught.
- [ ] Developers are reminded: a green install is **not** proof of safety — these controls
  *raise the bar* and shrink blast radius; nothing here makes the supply chain "unhackable."

---

### Quick-reference command cheat sheet

| Goal | Node | Python |
|------|------|--------|
| Reproducible install (fail-closed) | `npm ci --ignore-scripts` | `pip install --require-hashes -r requirements.txt` |
| Vulnerability audit | `npm audit --audit-level=high` | `pip-audit -r requirements.txt --strict` |
| Dependency tree (find why) | `npm ls <pkg>` | `poetry show --tree` / `pip show <pkg>` |
| Verify registry signatures | `npm audit signatures` | verify PEP 740 attestations / Trusted Publishing |
| Publish with provenance | `npm publish --provenance` (OIDC CI) | PyPI Trusted Publishing (OIDC) |
| Generate SBOM (CycloneDX) | `npx @cyclonedx/cyclonedx-npm` | `cyclonedx-py environment` |
| Scan SBOM | `grype sbom:sbom.cdx.json --fail-on high` | `osv-scanner --sbom=sbom.cdx.json` |
