# Deployment & Runtime Hardening Checklist

> **Scope:** Production deployment and runtime hardening — TLS/HSTS, reverse proxy, security headers, container hardening, network policy, cloud IAM least privilege, database hardening, and backup/restore verification.
>
> **Security philosophy:** Defense-in-depth · secure-by-default · least privilege · fail-closed · validate at trust boundaries · never trust client input · deny by default.
>
> **Honest framing:** Nothing here makes a system "unhackable." These controls *raise the bar*, reduce blast radius, and buy detection/response time. Treat security as a continuous process, not a finish line.
>
> **References:** OWASP Application Security Verification Standard (ASVS), OWASP Top 10 (2021), OWASP Secure Headers Project, OWASP Cheat Sheet Series, CIS Benchmarks, NIST SP 800-190 (container security).

---

## 0. Pre-Deployment Gate (fail-closed)

- [ ] Deployment pipeline **denies by default**: no deploy proceeds unless all required checks pass (lint, tests, SAST, dependency audit, IaC scan, image scan).
- [ ] No secrets in source, history, image layers, env files committed to VCS, or CI logs. Run a secret scanner (e.g. `gitleaks`, `trufflehog`) as a blocking CI step.
- [ ] All secrets sourced at runtime from a secrets manager (Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault) — never baked into images or `ENV` instructions.
- [ ] Dependency audit clean or triaged: `npm audit --omit=dev`, `pip-audit`, `govulncheck`, etc. Document accepted risks with expiry dates.
- [ ] Reproducible builds: pinned dependency lockfiles committed; base images pinned by **digest** (`@sha256:...`), not floating tags like `latest`.
- [ ] Software Bill of Materials (SBOM) generated (`syft`, CycloneDX) and stored per release.
- [ ] Artifacts signed and verified (`cosign sign` / `cosign verify`) before deploy; admission controller rejects unsigned images.

---

## 1. TLS / HTTPS / HSTS

- [ ] TLS terminated at the edge with **TLS 1.2 minimum, TLS 1.3 preferred**. Disable SSLv3, TLS 1.0, TLS 1.1.
- [ ] Strong cipher suites only; disable RC4, 3DES, CBC-mode legacy ciphers, and null/anon ciphers. Prefer AEAD (AES-GCM, ChaCha20-Poly1305).
- [ ] Certificates from a trusted CA (e.g. Let's Encrypt / ACME) with **automated renewal** and expiry monitoring/alerting (alert >14 days before expiry).
- [ ] Private keys stored with `0600` perms, owned by the service user, never world-readable, never in VCS.
- [ ] OCSP stapling enabled to reduce client-side revocation latency.
- [ ] HTTP → HTTPS redirect (301) enforced for all plaintext requests; no app content served over plaintext.
- [ ] **HSTS** enabled: `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`. Confirm subdomain readiness before `includeSubDomains`/`preload` (OWASP HSTS Cheat Sheet).
- [ ] HSTS preload submission considered only after validating every subdomain is HTTPS-capable (preload is hard to reverse).
- [ ] Internal/east-west traffic encrypted too (mTLS via service mesh or app-level TLS) — do not assume the internal network is trusted (zero-trust).
- [ ] Validate config against **SSL Labs** (or `testssl.sh`); target grade A/A+. Re-test after every TLS config change.
- [ ] Certificate transparency monitored; alert on unexpected certs issued for your domains.

```nginx
# nginx TLS hardening (snippet) — adjust paths to your deployment
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;            # let TLS1.3 client choose; harmless for 1.2 here
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;       # ~40k sessions
ssl_session_tickets off;
ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```

---

## 2. Reverse Proxy / Edge

- [ ] App servers are **not** directly exposed; all ingress flows through a hardened reverse proxy / load balancer / WAF.
- [ ] Proxy forwards real client IP via `X-Forwarded-For`/`Forwarded`, and the app **only trusts these headers from known proxy IPs** (configure `trust proxy` allowlist; never trust blindly — spoofable).
- [ ] Strip/normalize hop-by-hop and dangerous inbound headers; do not reflect unexpected headers.
- [ ] Request limits enforced at the edge: max body size, max header size, max URI length, connection/timeout limits (mitigates Slowloris and large-payload DoS).
- [ ] Rate limiting and connection throttling per IP/identity at the edge (fail-closed under abuse). Tighter limits on auth endpoints.
- [ ] WAF in front (managed ruleset, e.g. OWASP Core Rule Set / ModSecurity) in blocking mode after a tuning period; log-only first to baseline false positives.
- [ ] Server version/banner tokens hidden (`server_tokens off;` in nginx; `ServerTokens Prod` in Apache) — minimize fingerprinting.
- [ ] Proxy timeouts and upstream keepalive tuned to fail-closed rather than hang.
- [ ] Health/readiness endpoints not exposed publicly (or return no sensitive detail); separate from business routes.
- [ ] DDoS protection enabled at the network edge (cloud provider / CDN layer).

```nginx
# Reverse proxy hardening (snippet)
server_tokens off;
client_max_body_size 10m;
client_header_timeout 10s;
client_body_timeout 10s;
send_timeout 10s;
large_client_header_buffers 4 8k;

limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=connperip:10m;

location / {
    limit_req zone=perip burst=20 nodelay;
    limit_conn connperip 20;
    proxy_pass http://app_upstream;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_hide_header X-Powered-By;
}
```

---

## 3. Security Headers (OWASP Secure Headers Project)

- [ ] **Content-Security-Policy** set with a strict, allowlisted policy. Prefer nonce/hash-based script allowlisting over `unsafe-inline`; never use `unsafe-eval`. Start in `Content-Security-Policy-Report-Only` to tune, then enforce.
- [ ] `X-Content-Type-Options: nosniff` (prevents MIME sniffing).
- [ ] `X-Frame-Options: DENY` (or `frame-ancestors 'none'` in CSP) to prevent clickjacking. Prefer CSP `frame-ancestors` as the modern control.
- [ ] `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).
- [ ] `Permissions-Policy` locks down powerful features (camera, microphone, geolocation, etc.) to `()` unless explicitly needed.
- [ ] `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` set (cross-origin isolation where applicable).
- [ ] **Remove** legacy/leaky headers: `X-Powered-By`, `Server` detail, `X-AspNet-Version`, framework banners.
- [ ] **CORS** is explicit and restrictive: no `Access-Control-Allow-Origin: *` paired with credentials; allowlist exact origins; never reflect arbitrary `Origin` (OWASP).
- [ ] Cookies hardened: `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict` for sensitive flows); scoped `Path`/`Domain`; `__Host-` prefix where applicable.
- [ ] Headers validated post-deploy with a scanner (e.g. Mozilla Observatory, `securityheaders.com`) and tracked over time.

```nginx
# Security headers (snippet). Tailor CSP to your actual asset origins.
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), camera=(), microphone=(), payment=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
```

---

## 4. Container Hardening (NIST SP 800-190, CIS Docker Benchmark)

### Image
- [ ] **Minimal base image**: `distroless`, `alpine`, or scratch where feasible. Smaller image = smaller attack surface and fewer CVEs.
- [ ] **Multi-stage build**: build tools, compilers, and dev deps excluded from the final runtime image.
- [ ] Base image pinned by digest; rebuilt and re-scanned on a schedule to absorb upstream security fixes.
- [ ] Image scanned for vulnerabilities in CI (`trivy`, `grype`); deploy **blocks** on fixable High/Critical CVEs (fail-closed).
- [ ] No secrets, SSH keys, `.git`, `.env`, or build caches in final layers. Use `.dockerignore`; verify with `docker history` / layer inspection.
- [ ] No package manager / shell left in runtime image when avoidable (distroless). If a shell exists, it is justified.

### Runtime
- [ ] Container runs as a **non-root** user with a fixed, high, non-zero UID/GID. Never `USER root` at runtime.
- [ ] **Read-only root filesystem**; writable paths are explicit `tmpfs`/volume mounts only.
- [ ] All Linux capabilities dropped (`cap_drop: ALL`), adding back only the few strictly required.
- [ ] `no-new-privileges` set; privilege escalation blocked. **No `--privileged` containers.**
- [ ] seccomp profile applied (default runtime profile at minimum); AppArmor/SELinux enabled where available.
- [ ] No host namespace sharing: no `hostNetwork`, `hostPID`, `hostIPC`; no sensitive host path mounts (esp. **never** mount the Docker socket into app containers).
- [ ] Resource limits set (CPU, memory, PIDs) to contain runaway/abuse and limit blast radius.
- [ ] Health checks defined; orchestrator restarts unhealthy containers.
- [ ] Container logs to stdout/stderr; no sensitive data (tokens, PII, full request bodies) in logs.

```dockerfile
# Multi-stage, non-root, minimal final image (Node.js example)
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .

# Distroless runtime: no shell, no package manager, runs as nonroot
FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=build /app /app
USER nonroot
EXPOSE 3000
ENTRYPOINT ["/nodejs/bin/node", "server.js"]
```

```yaml
# Kubernetes Pod securityContext (hardened, fail-closed)
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: app
    image: registry.example.com/app@sha256:<digest>   # pin by digest
    securityContext:
      allowPrivilegeEscalation: false
      privileged: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    resources:
      limits:   { cpu: "1", memory: "512Mi" }
      requests: { cpu: "100m", memory: "128Mi" }
    volumeMounts:
      - name: tmp
        mountPath: /tmp
volumes:
  - name: tmp
    emptyDir: {}
```

---

## 5. Network Policy (deny by default)

- [ ] **Default-deny** ingress AND egress at the network layer (Kubernetes `NetworkPolicy`, security groups, firewall). Open only the specific flows required.
- [ ] Segmentation: app, data, and management planes isolated; DB subnet has no inbound from the public internet.
- [ ] Only required ports exposed; everything else closed. No `0.0.0.0/0` ingress except the intended public edge (e.g. 443 on the LB).
- [ ] Egress restricted to known destinations (package mirrors, APIs, secrets manager); blocks data exfil and limits compromised-pod reach.
- [ ] Management/SSH/admin access via bastion/VPN/identity-aware proxy only — never open to the world. Prefer SSM/IAP over raw SSH.
- [ ] Service-to-service auth via mTLS (service mesh) so identity, not just network position, gates access (zero-trust).
- [ ] Cloud metadata endpoint protected: IMDSv2 enforced (AWS), metadata blocked from pods that don't need it (mitigates SSRF-to-credential theft).
- [ ] Flow logs / VPC logs enabled and shipped to central logging for detection and forensics.

```yaml
# Kubernetes default-deny-all (apply per namespace), then add explicit allows
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: prod
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
  # No ingress/egress rules = deny all in both directions
```

---

## 6. Cloud IAM — Principle of Least Privilege

- [ ] Each workload has its **own** identity (IAM role / service account / workload identity). No shared "god" credentials.
- [ ] Policies scoped to **specific actions on specific resources** — no `Action: "*"` on `Resource: "*"`. Deny by default; grant explicitly.
- [ ] **No long-lived static keys** for workloads: use instance/pod identity, OIDC workload federation, or short-lived STS tokens.
- [ ] Human access via SSO/federation + **MFA enforced**; no shared logins. Root/owner account locked down, MFA-protected, used only for break-glass.
- [ ] Privileged actions require explicit elevation (just-in-time access / break-glass with approval + audit), not standing admin.
- [ ] Permissions reviewed against actual usage (AWS IAM Access Analyzer / Access Advisor, GCP Recommender) to prune unused grants regularly.
- [ ] Key/secret rotation automated; credential expiry monitored; orphaned keys detected and revoked.
- [ ] Cloud audit logging (CloudTrail / Cloud Audit Logs / Activity Log) enabled across all regions, log-file validation on, shipped to a separate, append-only/locked account or bucket (tamper resistance).
- [ ] IaC for IAM scanned (`tfsec`, `checkov`, `terrascan`) to catch over-broad policies before apply (fail-closed in CI).
- [ ] Cross-account access uses scoped roles with `ExternalId`/conditions; no wildcard trust policies.

```json
// Least-privilege example: read a single prefix in one bucket — not s3:*
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAppConfigPrefixOnly",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::acme-app-config/prod/*",
      "Condition": { "Bool": { "aws:SecureTransport": "true" } }
    }
  ]
}
```

---

## 7. Database Hardening

- [ ] DB reachable **only** from the app tier on a private subnet; **no public IP / no internet ingress** (security group / firewall enforced).
- [ ] **TLS required** for all DB connections; reject non-TLS. Verify server cert from the client (no `sslmode=disable`; use `verify-full`).
- [ ] **Parameterized queries / prepared statements everywhere** — never build SQL by string concatenation (OWASP A03 Injection). ORMs configured to parameterize; raw queries reviewed.
- [ ] Per-service DB users with **least privilege**: app user has only the DML it needs (no `DROP`, no `SUPERUSER`/`rolsuper`, no schema-admin). Separate migration credentials with elevated rights, used only by migrations.
- [ ] Default/sample accounts removed; default passwords changed; anonymous access disabled.
- [ ] Strong, unique DB credentials from the secrets manager; rotated automatically; never in app source or env committed to VCS.
- [ ] Encryption at rest enabled (KMS-managed keys); encryption in transit enabled (see TLS above).
- [ ] Sensitive columns (PII, secrets) encrypted/tokenized at the application layer where warranted; secrets never stored in plaintext.
- [ ] Connection limits / pooling tuned to prevent exhaustion DoS; statement timeouts set.
- [ ] DB audit logging enabled (auth attempts, schema changes, privileged ops); failed-login alerting in place.
- [ ] Backups encrypted and access-controlled (see §8). Restores tested.
- [ ] DB engine patched/upgraded on a defined cadence; EOL versions retired.
- [ ] Admin/console access via bastion/IAP only, MFA-gated.

```python
# Parameterized query — CORRECT (psycopg3). Driver binds params; no string interpolation.
def get_user_by_email(conn, email: str):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, role FROM users WHERE email = %s AND active = TRUE",
            (email,),
        )
        return cur.fetchone()

# DO NOT: f"SELECT ... WHERE email = '{email}'"  <-- SQL injection. Never concatenate user input.
```

---

## 8. Backups & Restore Tests

- [ ] Automated, scheduled backups for all stateful data (DB, object storage, config/secrets material as appropriate).
- [ ] Backups **encrypted at rest and in transit**; encryption keys managed separately from the backups themselves.
- [ ] **Off-site / cross-account / cross-region** copies so a single account/region/credential compromise does not destroy all recovery options.
- [ ] **Immutable / WORM / object-lock** retention on at least one backup copy to resist ransomware and malicious deletion (deny delete even to admins for the retention window).
- [ ] Backup storage access is least-privilege: the app/DB write-identity **cannot delete or overwrite** historical backups.
- [ ] Retention policy defined (e.g. daily 7d / weekly 4w / monthly 12m) and matched to compliance/legal requirements.
- [ ] **Restore tested on a schedule** (not just backup creation) — restore to an isolated environment and verify data integrity. A backup that has never been restored is unverified.
- [ ] Restore drills measure **RTO** (recovery time) and **RPO** (data loss window) against documented targets; gaps tracked and remediated.
- [ ] Backup success/failure monitored and alerted; a missed or failed backup pages someone.
- [ ] Backup integrity verified (checksums; periodic test of a random restored sample) to catch silent corruption.
- [ ] Disaster-recovery runbook documented, version-controlled, and rehearsed (who does what, in what order, with what access).
- [ ] PITR (point-in-time recovery) enabled where the engine supports it, to recover to just before an incident.

---

## 9. Observability, Detection & Response (cross-cutting)

- [ ] Centralized, tamper-resistant logging (app, proxy, host, container, cloud audit) with retention meeting policy.
- [ ] Logs scrubbed of secrets/PII at the source; structured logging with correlation IDs.
- [ ] Alerting on security signals: auth failures spikes, privilege changes, new IAM keys, WAF blocks, unexpected egress, cert expiry, backup failures.
- [ ] Runtime threat detection enabled (e.g. Falco, GuardDuty) for anomalous container/host behavior.
- [ ] Incident response plan documented with on-call, escalation, and communication paths; rehearsed at least annually.
- [ ] Time synced (NTP) across hosts so logs correlate accurately for forensics.

---

## 10. Post-Deploy Verification (evidence before "done")

- [ ] External TLS scan grade A/A+ (SSL Labs / `testssl.sh`).
- [ ] Security headers scan passes (Mozilla Observatory / `securityheaders.com`).
- [ ] Authenticated + unauthenticated vulnerability scan (DAST) run against the deployed environment.
- [ ] Container/image scan shows no unaddressed High/Critical CVEs at deploy time.
- [ ] IAM access analyzer shows no public/over-broad grants.
- [ ] Network policy verified: confirm denied flows are actually denied (test a blocked path), not just assumed.
- [ ] A real restore from the latest backup succeeded in an isolated environment within RTO.
- [ ] Pen test / red-team exercise scheduled for high-value systems before or shortly after launch.

---

**Remember:** these controls *harden* the system and shrink blast radius — they do not make it impenetrable. Re-run this checklist on every significant change, review it on a recurring cadence, and treat findings as work, not noise.
