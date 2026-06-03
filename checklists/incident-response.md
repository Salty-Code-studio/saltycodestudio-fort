# Monitoring & Incident Response Checklist

> **Security philosophy:** defense-in-depth, secure-by-default, least privilege, fail-closed, validate at every trust boundary, never trust client input, deny by default.
>
> **Honesty rule:** Nothing here makes a system "unhackable." These controls *raise the bar*, shrink the attack surface, shorten time-to-detect (MTTD) and time-to-respond (MTTR), and limit blast radius. Treat every control as best-practice hardening, not a guarantee.
>
> **References:** OWASP Top 10 (A09:2021 Security Logging and Monitoring Failures), OWASP Logging Cheat Sheet, OWASP REST Security Cheat Sheet, NIST SP 800-61r2 (Computer Security Incident Handling Guide), CIS Controls v8 (8 Audit Log Management, 13 Network Monitoring, 17 Incident Response).

---

## 0. Pre-Incident Readiness (do this BEFORE you need it)

- [ ] An incident-response (IR) plan exists, is version-controlled, and was reviewed in the last 12 months.
- [ ] Named **Incident Commander (IC)** role + at least one backup; on-call rotation documented.
- [ ] Contact tree is current: IC, eng on-call, legal/DPO, comms/PR, exec sponsor, key vendors (host, CDN, DB, auth provider).
- [ ] **Out-of-band** comms channel exists (e.g. separate Slack workspace, Signal group, phone tree) in case primary infra/email is compromised — never run the war room on the system that may be breached.
- [ ] Severity matrix defined (see §6) with target response times per severity.
- [ ] Logging, alerting, and time sync (NTP, UTC everywhere) verified working in a quarterly game-day / tabletop exercise.
- [ ] Backups are tested and **restorable** (a backup you have never restored is a hypothesis, not a backup); at least one copy is offline/immutable (ransomware-resistant).
- [ ] Asset inventory + data-flow map exists so you can answer "what data lives where" during a breach within minutes, not days.
- [ ] Breach-notification clock obligations are known *in advance* (see §7) — you will not have time to research them mid-incident.

---

## 1. What to Log

> **Principle:** Log security-relevant events at every trust boundary. Deny-by-default also applies to logging detail — log enough to reconstruct *who did what, when, from where, and what happened* without logging secrets. OWASP A09 exists precisely because most breaches are detected late or by third parties.

### Always log (security events)
- [ ] **Authentication**: every login success AND failure, logout, MFA challenge/result, password reset request + completion, SSO/OAuth token issuance and refresh.
- [ ] **Authorization**: access-denied (403) events, privilege escalation, role/permission changes, attempts to access objects the user does not own (IDOR probes).
- [ ] **Account lifecycle**: user create/delete/disable, email change, MFA enroll/remove, API key / token create/revoke.
- [ ] **Admin & privileged actions**: config changes, feature-flag flips, data exports, impersonation/"login as user", access to PII at scale.
- [ ] **Input-validation failures** at trust boundaries: schema rejects, type coercion failures, oversized payloads, malformed JSON, rejected file uploads.
- [ ] **Rate-limit / throttle hits** and WAF blocks (per IP, per account, per route).
- [ ] **Server-side errors** (5xx), unhandled exceptions, dependency/timeout failures, circuit-breaker trips.
- [ ] **Data access**: reads/writes to sensitive tables (financial, PII, credentials), bulk queries, unusual export volume.
- [ ] **Integrity events**: file/config checksum changes, deployment events, schema migrations, IAM policy changes.
- [ ] **Outbound**: unexpected egress, calls to unknown hosts (possible exfiltration or C2).

### Each log record SHOULD contain
- [ ] Timestamp in **UTC, ISO-8601, with milliseconds** (and synced clocks).
- [ ] Event type / category + outcome (success/failure/denied).
- [ ] Actor: user ID (not PII where avoidable), session ID, API key ID (the *identifier*, never the secret).
- [ ] Source: client IP (respecting trusted proxy headers only — do not blindly trust `X-Forwarded-For`), user agent, geo if available.
- [ ] Target: resource/route, object ID, HTTP method, status code.
- [ ] **Correlation/trace ID** propagated across services so one request can be reconstructed end-to-end.
- [ ] Service name, environment, version/commit SHA.

### NEVER log (OWASP Logging Cheat Sheet)
- [ ] No passwords, no full session tokens, no API secrets, no MFA codes, no private keys.
- [ ] No full PAN/credit-card numbers, CVV, or full bank details (PCI DSS).
- [ ] No raw PII beyond what's necessary; mask/tokenize (e.g. `j***@example.com`, last-4 only).
- [ ] No full request/response bodies for sensitive endpoints; redact before write.
- [ ] Never log the *content* of failed-login password attempts (avoid capturing near-miss real passwords).

### Log handling & integrity (deny-by-default, fail-closed)
- [ ] Logs shipped off-host to a central store (SIEM / log platform) so an attacker who owns the box can't fully erase the trail.
- [ ] Central log store is **append-only / write-once (WORM)** or has tamper-evidence; restrict who can delete.
- [ ] Access to logs is least-privilege and itself audited (who read the audit log?).
- [ ] Retention policy set (commonly 90 days hot + 1 year cold; align to legal/PCI/contractual requirements) and documented.
- [ ] Logging pipeline failure is alertable — **silent loss of telemetry is itself an incident** (A09).
- [ ] Sampling/rate-limiting on logs to survive a log-flood DoS, while never dropping security events.

---

## 2. Alerting

> **Principle:** Detection without alerting is just a forensic archive. Tune for signal — an alert that always fires is an alert everyone ignores (alert fatigue is a real availability risk to your IR capability).

- [ ] Every alert has an **owner**, a **severity**, and a linked **runbook** (no orphan alerts).
- [ ] Alerts route to a paging tool (PagerDuty/Opsgenie/equivalent) for SEV-1/2; lower severities to a queue/channel.
- [ ] Two-tier model: high-confidence alerts page a human; lower-confidence signals aggregate into a daily/triage digest.
- [ ] De-duplication + grouping so one attack does not generate 10,000 pages.
- [ ] Alert thresholds reviewed monthly; track false-positive rate and tune.
- [ ] Test path: a synthetic "this is a test" alert can be fired on demand to confirm the whole chain works.
- [ ] Heartbeat / dead-man's-switch on critical pipelines (alert if expected signal goes *silent*).

### Alert on (minimum set)
- [ ] Spike in auth failures (see §3) — credential stuffing / brute force.
- [ ] Spike in 403/authorization-denied — privilege probing / IDOR.
- [ ] Rate-limit and WAF block surges per IP/account/route.
- [ ] 5xx error-rate above baseline; latency SLO burn.
- [ ] New admin user created, role elevated, or MFA disabled.
- [ ] Bulk data export / unusual download volume.
- [ ] Login from new country/ASN for privileged accounts (impossible-travel).
- [ ] Deployment from an unexpected source, or config/IAM change outside change windows.
- [ ] Outbound traffic to unknown destinations (exfil/C2).
- [ ] Logging pipeline down or log volume drops to ~0 (blinded).
- [ ] Certificate/secret expiry approaching (avoid self-inflicted outage).

---

## 3. Detecting Attacks (concrete signals & thresholds)

> Thresholds below are **starting baselines** — calibrate to your real traffic. Always express thresholds as a rate over a window, not absolute counts.

### Authentication abuse (OWASP A07 Identification & Authentication Failures)
- [ ] **Brute force (single account):** > 5 failed logins / 5 min for one username → lock or step-up + alert.
- [ ] **Credential stuffing (broad):** failed logins across many distinct usernames from one IP/ASN, or a sudden drop in login *success ratio* fleet-wide.
- [ ] **Password spray:** one or two attempts each against many accounts (low per-account, high per-source) — detectable only by aggregating across accounts, not per-account counters.
- [ ] **MFA fatigue:** repeated push/OTP challenges to one user in a short window.
- [ ] **Impossible travel:** successful logins from geographically incompatible locations within minutes.
- [ ] **Token anomalies:** reuse of a rotated refresh token, token used from a new fingerprint, JWT with bad signature/`alg` confusion attempts.
- [ ] Enforce: account lockout/backoff, CAPTCHA on suspicion, fail-closed (deny on validation error, never "allow on error").

### Rate-limit & abuse signals
- [ ] Per-IP, per-account, AND per-route limits (deny by default once exceeded; return `429` with `Retry-After`).
- [ ] Track rate-limit *hit rate* over time — a rising trend is recon/automation before the real attack.
- [ ] Distinguish a single noisy client from a distributed botnet (many IPs hitting the same costly endpoint).
- [ ] Watch expensive endpoints specifically (search, export, auth, file upload, anything fan-out).

### Injection & input attacks (OWASP A03)
- [ ] WAF / app signals for SQLi, XSS, path traversal, SSRF, command-injection payloads.
- [ ] Spike in input-validation rejects at a trust boundary = active probing.
- [ ] **Defense, not just detection:** parameterized queries / prepared statements ONLY (never string-concatenated SQL); output encoding for XSS; allow-list validation; SSRF egress allow-list.

### Authorization / business-logic abuse (OWASP A01 Broken Access Control)
- [ ] Sequential/enumerated object-ID access from one actor (IDOR scraping).
- [ ] Access-denied bursts followed by a success (attacker found the gap).
- [ ] One account touching an abnormal number of *other* users' records.

### Infrastructure / integrity
- [ ] New process, binary, or scheduled task on a host (EDR).
- [ ] Unexpected config / IAM / security-group change.
- [ ] Outbound to known-bad IPs/domains (threat-intel feed) or unusual egress volume.
- [ ] File integrity monitoring on critical paths flips.

---

## 4. IR Runbook — Detect → Contain → Eradicate → Recover → Post-Mortem

> Maps to NIST SP 800-61r2 lifecycle. Throughout: **document everything in real time** with UTC timestamps in the incident ticket/timeline; assign one **Incident Commander** who coordinates and one **scribe** who records. Decisions, not just events, get logged.

### Phase 1 — DETECT & TRIAGE
- [ ] Capture the trigger (alert, report, third-party tip) and timestamp it.
- [ ] Open an incident ticket; assign Incident Commander + scribe.
- [ ] Move coordination to the out-of-band channel if any chance the primary system is compromised.
- [ ] Assign initial **severity** (§6) — start high if unsure; you can downgrade later (fail-closed on judgment).
- [ ] Confirm it's a real incident vs. false positive (but don't burn the clock — a suspected breach is treated as a breach until disproven).
- [ ] Establish scope hypotheses: which systems, accounts, data, and how it was detected.

### Phase 2 — CONTAIN (stop the bleeding; preserve evidence)
- [ ] **Short-term containment:** isolate affected hosts (network segment/quarantine, security group lockdown), disable compromised accounts, revoke/rotate exposed tokens & API keys, block offending IPs/ASNs, flip kill-switch/feature flags.
- [ ] **Preserve evidence BEFORE wiping:** snapshot disks/memory, export relevant logs to a secure location, record hashes. (Containment and forensics can conflict — IC decides; for legal/regulated incidents, preserve first.)
- [ ] Do **not** tip off the attacker prematurely if law enforcement / counsel is involved and advises otherwise.
- [ ] **Long-term containment:** apply temporary hardening (patch, WAF rule, tighter rate limits, force global re-auth / session invalidation) to keep operating while preparing eradication.
- [ ] Reset the **breach-notification clock awareness** here — note the discovery time precisely (§7 depends on it).

### Phase 3 — ERADICATE (remove the cause)
- [ ] Identify and remove the root cause: close the vulnerability, remove malware/web-shells/backdoors, delete attacker-created accounts and persistence (cron, keys, OAuth grants).
- [ ] Rotate ALL potentially exposed secrets, credentials, certs, and signing keys — assume anything reachable is compromised (least privilege + assume-breach).
- [ ] Patch the exploited vulnerability and audit for the *same class* of bug elsewhere (one IDOR is rarely the only IDOR).
- [ ] Validate the attacker no longer has access (hunt for lingering footholds before declaring clean).

### Phase 4 — RECOVER (return to normal, carefully)
- [ ] Restore from known-good, **verified** backups (confirm backups predate the compromise / are not poisoned).
- [ ] Rebuild compromised hosts from trusted images rather than cleaning in place where feasible.
- [ ] Bring systems back in stages; monitor intensely for re-compromise (heightened logging/alerting for a defined watch period).
- [ ] Confirm integrity (file checksums, data consistency) and that all temporary blocks/rules are intentional going forward.
- [ ] Force user re-authentication / password reset where credentials may be exposed.
- [ ] Formally declare incident **resolved** (IC sign-off) and stand down the war room.

### Phase 5 — POST-MORTEM (learn; blameless)
- [ ] Hold a **blameless** post-incident review within ~5 business days while memory is fresh.
- [ ] Build a complete timeline: detection → containment → eradication → recovery, with MTTD and MTTR.
- [ ] Root-cause analysis (5 Whys / causal chain) — technical *and* process causes.
- [ ] Action items with **owners and due dates**; track to closure (the most important and most-skipped step).
- [ ] Update detections, alerts, runbooks, and this checklist with what you learned.
- [ ] Feed lessons back into §0 readiness and the next game-day exercise.
- [ ] Record what *worked* — keep the controls that paid off.

---

## 5. Evidence & Forensics Handling

- [ ] Maintain **chain of custody** for any evidence (who collected, when, where stored, hashes).
- [ ] Work on **copies**, never originals; store originals read-only / write-once.
- [ ] Preserve volatile data first (memory, network state) before powering off.
- [ ] Involve legal/counsel early if litigation, law enforcement, or regulatory action is plausible.
- [ ] Keep a contemporaneous decision log — useful for both the post-mortem and any later legal scrutiny.

---

## 6. Severity Matrix (tune to your org)

- [ ] **SEV-1 (Critical):** confirmed breach of sensitive/PII data, active attacker with privileged access, full outage of a critical service, or ransomware. → Page immediately, IC + exec + legal engaged, out-of-band war room, notification clock running.
- [ ] **SEV-2 (High):** likely compromise of a single account/system, partial outage, active exploitation attempt with uncertain success. → Page on-call, IC assigned, contain within the hour.
- [ ] **SEV-3 (Medium):** contained suspicious activity, repeated probing, limited-scope vulnerability under exploitation pressure. → Same-day triage.
- [ ] **SEV-4 (Low):** isolated anomalies, false-positive-likely, informational. → Queue/triage digest.
- [ ] Severity can be **upgraded** at any time as scope grows; default upward when uncertain.

---

## 7. Breach-Notification Basics

> **Not legal advice.** Obligations depend on jurisdiction, data type, and contracts. Confirm specifics with counsel/DPO *before* an incident. The recurring theme across regimes: **notify the right parties without undue delay, and document your reasoning** even when you decide not to notify.

### Before you need it
- [ ] Know which regimes apply to your data and users: **GDPR** (EU), state laws (e.g. CCPA/CPRA), **HIPAA** (US health), **PCI DSS** (card data), sector/financial rules, and contractual customer commitments.
- [ ] Pre-draft notification templates (regulator, affected individuals, customers, internal) so you fill in facts, not write from scratch under pressure.
- [ ] Know your **clocks** in advance (examples — verify current text with counsel):
  - [ ] **GDPR Art. 33:** notify the supervisory authority **without undue delay and where feasible within 72 hours** of becoming *aware* of a personal-data breach; **Art. 34:** notify affected individuals without undue delay if there's high risk to their rights/freedoms.
  - [ ] **US state laws:** vary; many require notice "in the most expedient time possible / without unreasonable delay," some specify a fixed number of days. Check every state where affected residents live.
  - [ ] **HIPAA Breach Notification Rule:** notify affected individuals and HHS (timing depends on breach size; large breaches faster, others may be annual log).
  - [ ] **PCI DSS:** notify acquirer/card brands per your merchant agreement.
  - [ ] **Contractual:** many B2B contracts impose tighter windows (e.g. 24–48h) than law — check the DPA/MSA.

### During the incident
- [ ] Pin down the **discovery time** precisely — most clocks start at "awareness," not at "fully understood."
- [ ] Engage legal/DPO and comms early; route external statements through them only (single source of truth).
- [ ] Determine scope: what data, how many records, which individuals/jurisdictions, and the risk of harm.
- [ ] Decide and **document** whether notification is required; if you conclude it isn't, record the risk assessment that justifies it (regulators may ask).
- [ ] Identify mandatory recipients: supervisory authority/regulator(s), affected individuals, business customers (per DPA), card brands, cyber-insurer, and law enforcement if applicable.
- [ ] Prepare clear, honest notifications: what happened, what data, what you're doing, what recipients should do (e.g. reset passwords, watch statements), and a contact point. Avoid speculation and never overstate certainty.

### After
- [ ] Notify your **cyber-insurance** carrier per policy timelines (often a precondition for coverage).
- [ ] Keep records of all notifications sent (who, when, content) for regulatory proof.
- [ ] Fold notification timing/process gaps into the post-mortem (§4 Phase 5).

---

## 8. Continuous Improvement

- [ ] Run a tabletop / game-day at least quarterly; rotate scenarios (credential stuffing, ransomware, insider, vendor breach).
- [ ] Track metrics over time: MTTD, MTTR, false-positive rate, % action items closed.
- [ ] Re-baseline alert thresholds as traffic and architecture change.
- [ ] Review this checklist after every SEV-1/2 and at least every 6 months.
- [ ] Verify backups restore, secrets rotate cleanly, and the out-of-band channel still works — controls rot silently.

---

*This checklist hardens detection and response and raises the cost of a successful attack. It does not make any system "unhackable." Assume breach, limit blast radius, and keep improving.*
