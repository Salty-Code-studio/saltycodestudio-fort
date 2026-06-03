# Pattern: SSRF Prevention

> Part of **saltycodestudio-fort**. Read the repo
> [`PRINCIPLES.md`](../../PRINCIPLES.md) first — this pattern is an application of
> *defense-in-depth*, *deny by default*, *validate at trust boundaries*, *never
> trust client input*, and *fail closed*.
>
> **No control here makes you "unhackable."** SSRF defense is a layered problem:
> a single allowlist check is not enough on its own because of DNS rebinding and
> redirects. The combination below — allowlist + IP-literal blocking + resolve-
> then-pin + no-redirect-following + network egress controls — *raises the bar
> substantially* and removes the cheap, common SSRF paths. It is necessary, not
> sufficient. Keep auditing, scanning, and pentesting, and put a network-layer
> egress firewall in front of everything.

---

## TL;DR

- **Deny by default.** Outbound fetches to user-influenced URLs start from "not
  allowed" and only proceed if they pass every check.
- **Allowlist destinations** (host and/or scheme), do not blocklist. Blocklists
  of "bad" strings are trivially bypassed (`0x7f.0.0.1`, `[::ffff:127.0.0.1]`,
  `127.1`, decimal `2130706433`, `①②⑦...`, redirects, DNS rebinding).
- **Resolve the hostname yourself, then validate every resolved IP** against
  private / loopback / link-local / multicast / reserved ranges — including the
  cloud metadata endpoint `169.254.169.254` (and `fd00:ec2::254` on IPv6).
- **Pin the validated IP for the actual connection** (connect to the IP you
  checked, send the original `Host` header). This closes the **DNS-rebinding**
  TOCTOU window where DNS resolves to a safe IP at check time and an internal IP
  at connect time.
- **Do not follow redirects automatically.** A `302` to
  `http://169.254.169.254/...` or `http://localhost/admin` re-introduces SSRF
  *after* your checks passed. Handle redirects manually and re-validate each hop.
- **Strip credentials and capabilities** from outbound requests to internal-ish
  destinations: no proxies, no auth headers forwarded, no following to `file://`,
  `gopher://`, `dict://`, etc. — scheme allowlist `https` (and `http` only if you
  must).
- **SSRF is OWASP Top 10 A10:2021.** It commonly leads to cloud credential theft
  via the instance metadata service (IMDS), internal port scanning, and reaching
  internal-only admin panels.

---

## 1. The threat — what SSRF is, and what goes wrong

**Server-Side Request Forgery (SSRF)** happens when an application fetches a
URL that an attacker can influence, and the attacker steers that fetch toward a
destination the *server* can reach but the *attacker* normally cannot. The
server becomes a confused deputy: it makes the request on the attacker's behalf,
from inside your trust boundary.

Typical entry points (anywhere a URL or host crosses the trust boundary):

- "Import from URL" / "fetch this image" / "screenshot this page" features.
- Webhooks where the user supplies the callback URL.
- Open-graph / link-preview / favicon fetchers.
- PDF/HTML renderers, document converters, headless browsers.
- File upload via URL, RSS/feed fetchers, OAuth/OIDC `redirect_uri` or JWKS URLs,
  S3-style presigned-URL proxies, image proxies, SSO metadata fetchers.

### Why it matters (impact)

Inside most networks, "localhost" and the link-local range are *far* more
trusted than the public internet. An attacker who controls where your server
connects can:

1. **Steal cloud credentials from the metadata service.** On AWS/GCP/Azure the
   Instance Metadata Service lives at the link-local address
   `http://169.254.169.254/`. IMDSv1 will hand back temporary IAM credentials to
   anything that asks. SSRF to that endpoint is one of the highest-impact bugs in
   cloud environments — it frequently leads to full account compromise. (The
   2019 Capital One breach is the canonical example.)
2. **Reach internal-only services** — admin consoles, databases, Redis/Memcached,
   Elasticsearch, Kubernetes API, CI servers, `http://localhost:8080/actuator`,
   `http://localhost:9200/` — none of which expect a hostile request.
3. **Port-scan and map the internal network** using timing/error differences.
4. **Pivot via dangerous schemes** (`file://` to read local files, `gopher://`
   to smuggle arbitrary TCP payloads into Redis/SMTP, `dict://`, `ftp://`).
5. **Bypass IP-based access control**, since the request originates from a
   trusted internal IP.

### The classic mistakes (and why naïve fixes fail)

```text
# 1. No validation at all — fetch whatever the user sent.
fetch(req.body.url)                      # ← textbook SSRF.

# 2. String blocklist — bypassed a dozen ways.
if url.includes("169.254.169.254"): block()
#   Bypasses: http://[::ffff:169.254.169.254]
#             http://0xA9.0xFE.0xA9.0xFE        (hex octets)
#             http://2852039166                  (decimal IP)
#             http://169.254.169.254.nip.io      (DNS that resolves there)
#             http://metadata.google.internal    (a *name*, not the IP)

# 3. Validate the hostname, then let the HTTP client re-resolve DNS and connect.
#   ← DNS rebinding: attacker's DNS returns a public IP for the check,
#     then 127.0.0.1 / 169.254.169.254 milliseconds later for the connect (TOCTOU).

# 4. Validate the first URL, then follow redirects.
#   ← the 302 Location: http://169.254.169.254/... is never re-checked.
```

The root cause is always the same: **a trust decision is made on a string or a
name, but the actual TCP connection is made later, to an IP, possibly after a
redirect.** Defense has to bind the decision to the connection.

---

## 2. The secure approach (defense-in-depth)

No single check is sufficient. Apply these layers together; the request must
pass **all** of them or it fails closed.

### Layer 0 — Network egress controls (most important, outside the app)

The strongest control is not in your code. Where you can:

- Run outbound fetchers in a **network segment with a default-deny egress
  firewall**; allow only the specific destinations they need.
- **Enforce IMDSv2** (session-token-required) and set the metadata hop limit to
  `1` so a proxied request cannot reach IMDS; on GKE/EKS use the metadata
  concealment / Workload Identity so pods cannot read node credentials.
- Route user-driven fetches through a **forward proxy** that itself enforces an
  allowlist, so the application host has no direct egress at all.

Application-layer checks (below) are the second line, for when those aren't
available or as redundancy.

### Layer 1 — Parse and normalize, scheme allowlist

- Parse with a real URL parser (`new URL(...)` / `urllib.parse`). Reject if it
  doesn't parse.
- **Scheme allowlist:** `https` only (allow `http` only if you genuinely must).
  Reject `file:`, `gopher:`, `dict:`, `ftp:`, `data:`, `blob:`, `ws:`, etc.
- Reject embedded credentials (`https://user:pass@host`), which are a common
  parser-confusion vector.
- Reject non-default ports unless you explicitly allow them.

### Layer 2 — Host allowlist (when you can)

If the feature only needs to talk to a known set of hosts (e.g. a fixed list of
partner APIs), **allowlist the exact hostnames** and you're 90% done. Prefer
this whenever the use case permits — it is the simplest secure-by-default design.

For open-ended "fetch any user URL" features you can't allowlist hosts, so you
must rely on Layers 3–5.

### Layer 3 — Resolve DNS yourself, validate every IP

- Resolve the hostname to **all** its A/AAAA records.
- Reject if **any** resolved address falls in a dangerous range:
  - Loopback (`127.0.0.0/8`, `::1`)
  - Private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7` unique-local)
  - Link-local (`169.254.0.0/16` — this is the metadata range — and `fe80::/10`)
  - "This host" `0.0.0.0/8`, `::`
  - Carrier-grade NAT `100.64.0.0/10`, IETF protocol `192.0.0.0/24`,
    benchmarking `198.18.0.0/15`, documentation ranges, multicast, reserved.
  - **IPv4-mapped/compatible IPv6** (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`)
    — unwrap to the embedded IPv4 and re-check it.
- Reject bare IP literals that decode to those ranges too (handle decimal, hex,
  octal, and shorthand forms — a real `ipaddress` library does this for you).

### Layer 4 — Pin the IP (defeat DNS rebinding)

Validating the name then handing the *name* to the HTTP client lets the client
re-resolve DNS and connect to a different (now-internal) IP — a TOCTOU
**DNS-rebinding** attack. Close it by **connecting to the exact IP you
validated** and passing the original hostname as the `Host` / SNI value (so TLS
and virtual hosting still work). The snippets do this with a custom
socket/connector hook.

### Layer 5 — Do not follow redirects; re-validate hops

- Disable automatic redirect following.
- If you must support redirects, follow them **manually**, capping the count, and
  run Layers 1–4 again on **every** `Location`.

### Layer 6 — Constrain the request and the response

- Short connect/read timeouts; cap response size; cap redirect count.
- Don't forward inbound auth headers/cookies to the outbound request.
- Don't reflect raw upstream errors/bodies back to the user (blind-SSRF oracle).
- Bind to a non-privileged source and never run the fetcher as root.

---

## 3. DO / DON'T

### DO

- **DO** prefer a **host allowlist** when the use case allows a fixed set of
  destinations. It is the simplest secure-by-default design.
- **DO** parse with a real URL parser and **allowlist the scheme** (`https`).
- **DO** resolve DNS yourself and validate **every** resolved IP against the full
  set of private/loopback/link-local/reserved ranges, including
  `169.254.169.254` and its IPv6 forms.
- **DO** **pin the validated IP** for the actual connection (connect-to-IP, send
  original `Host`) to defeat DNS rebinding.
- **DO** **disable redirect following** and, if redirects are required,
  re-validate each hop manually with a hop cap.
- **DO** set tight timeouts, a max response size, and a max redirect count; fail
  closed on anything unexpected.
- **DO** enforce **IMDSv2** and **default-deny egress** at the network layer as
  the primary control. App checks are defense-in-depth, not the only line.
- **DO** log blocked attempts (host, resolved IPs, reason) for detection.

### DON'T

- **DON'T** pass raw user input to `fetch`/`requests`/`axios`/`httpx` and let the
  client resolve DNS, choose the scheme, and follow redirects for you.
- **DON'T** rely on **string blocklists** ("contains 169.254", "contains
  localhost"). They are bypassed by encodings, IPv6, alternate IP notations, and
  DNS names that resolve to those IPs.
- **DON'T** validate the hostname and then connect by hostname — that re-opens
  the DNS-rebinding window.
- **DON'T** follow redirects automatically on user-controlled fetches.
- **DON'T** allow non-`http(s)` schemes (`file:`, `gopher:`, `dict:`, `data:`).
- **DON'T** forward the user's cookies/Authorization to the upstream, or reflect
  upstream response bodies/errors verbatim (blind-SSRF data exfiltration).
- **DON'T** treat "it's behind the firewall" as protection — SSRF is precisely
  the bug that defeats network-position-based trust.

---

## 4. Common mistakes (seen in the wild)

| Mistake | Why it fails | Fix |
| --- | --- | --- |
| Blocklisting the literal `169.254.169.254` | `0xA9.0xFE.0xA9.0xFE`, `2852039166`, `[::ffff:169.254.169.254]`, `metadata.google.internal`, `*.nip.io` all bypass it | Resolve + check IP ranges (Layer 3) |
| Checking the hostname, connecting by hostname | DNS rebinding flips the IP between check and connect (TOCTOU) | Pin the validated IP (Layer 4) |
| Letting the HTTP client follow redirects | `302 Location: http://169.254.169.254/...` is never re-validated | Disable redirects; re-validate each hop (Layer 5) |
| Allowing any scheme | `file:///etc/passwd`, `gopher://` Redis/SMTP smuggling, `dict://` | Scheme allowlist `https` (Layer 1) |
| Validating IPv4 only | `::1`, `fe80::/10`, `fc00::/7`, IPv4-mapped IPv6 reach internal hosts | Validate IPv4 **and** IPv6, unwrap mapped addresses |
| Reflecting upstream body/errors to the user | Turns blind SSRF into a readable oracle | Return generic results; never echo raw upstream output |
| Relying on the app check alone | Bugs happen; a missed code path = full IMDS compromise | Add IMDSv2 + default-deny egress firewall (Layer 0) |
| Trusting `Host`/`X-Forwarded-*` to decide egress | Attacker controls them | Decide on the resolved destination IP, not headers |

---

## 5. Verification

- **Unit test the IP classifier** against: `127.0.0.1`, `::1`, `10.0.0.1`,
  `192.168.1.1`, `172.16.0.1`, `169.254.169.254`, `0.0.0.0`, `0xA9.0xFE.0xA9.0xFE`,
  `2852039166`, `[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`, `100.64.0.1`,
  `198.18.0.1`, and confirm each is **rejected**; confirm a known-public IP is
  allowed.
- **Test the parser** against `file:///etc/passwd`, `gopher://x`, `dict://x`,
  `https://user:pass@host`, and non-default ports — confirm rejection.
- **Simulate DNS rebinding** with a name whose resolver returns a public IP first
  then `127.0.0.1`; confirm the pinned-IP connector connects only to the
  validated IP.
- **Simulate a redirect** to `http://169.254.169.254/` and confirm it is **not**
  followed / is re-validated and blocked.
- **Confirm IMDSv2 + hop limit 1** in your cloud config; attempt to reach IMDS
  through the feature and confirm it fails.
- Run a DAST/SSRF scanner and review egress firewall logs for unexpected
  destinations.

---

## 6. References

- **OWASP Top 10 — A10:2021 Server-Side Request Forgery (SSRF)**:
  <https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/>
- **OWASP Cheat Sheet — Server-Side Request Forgery Prevention**:
  <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- **OWASP WSTG — Testing for SSRF (WSTG-INPV-19)**:
  <https://owasp.org/www-project-web-security-testing-guide/>
- **OWASP API Security Top 10 — API7:2023 SSRF**:
  <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/>
- **CWE-918: Server-Side Request Forgery (SSRF)**:
  <https://cwe.mitre.org/data/definitions/918.html>
- **AWS — Use IMDSv2 / Capital One context** (instance metadata hardening):
  <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html>
- **IANA IPv4 / IPv6 Special-Purpose Address Registries** (the authoritative list
  of reserved ranges to block):
  <https://www.iana.org/assignments/iana-ipv4-special-registry/> and
  <https://www.iana.org/assignments/iana-ipv6-special-registry/>

> Reminder: this pattern hardens user-driven outbound fetches and removes the
> common SSRF paths. It is one layer in a defense-in-depth program — keep the
> network egress controls, IMDSv2, monitoring, and testing in place alongside it.
