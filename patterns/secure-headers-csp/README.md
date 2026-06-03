# Secure Headers & a Strict Content-Security-Policy

**Category:** Web / HTTP response hardening
**Slug:** `secure-headers-csp`

> Security posture note: nothing here makes an application "unhackable." These
> headers are a defense-in-depth layer that *raises the bar* for an attacker and
> shrinks the blast radius of a bug elsewhere (e.g. a missed output-encoding).
> They are necessary, not sufficient. Treat them as one control among many.

---

## The threat

Browsers are an execution environment you do not control. If an attacker can get
the browser to do something on the user's behalf, your server-side validation
never even runs. The headers in this pattern defend against a cluster of classic
browser-side attacks:

- **Cross-Site Scripting (XSS)** — attacker-controlled markup or script executes
  in your origin, with your user's session. A strict `Content-Security-Policy`
  (CSP) is the strongest *secondary* defense: even if an injection slips past
  output encoding, the browser refuses to run inline/foreign script.
  (OWASP Top 10 2021: **A03 Injection**.)
- **Clickjacking / UI redressing** — your page is framed by a malicious site that
  tricks the user into clicking. Defended by CSP `frame-ancestors`
  (and the legacy `X-Frame-Options`).
- **Protocol downgrade / SSL stripping / cookie theft over HTTP** — a
  man-in-the-middle forces the user onto `http://`. Defended by **HSTS**
  (`Strict-Transport-Security`). (OWASP Top 10 2021: **A02 Cryptographic
  Failures**, **A05 Security Misconfiguration**.)
- **MIME sniffing** — the browser guesses a response is JavaScript/HTML and
  executes it even though you served it as something else. Defended by
  `X-Content-Type-Options: nosniff`.
- **Referrer leakage** — full URLs (which may carry tokens, IDs, or PII) leak to
  third parties via the `Referer` header. Defended by `Referrer-Policy`.
- **Over-broad feature access** — third-party iframes or compromised script
  silently use camera, microphone, geolocation, etc. Defended by
  `Permissions-Policy`.

This maps directly to **OWASP Top 10 2021 A05: Security Misconfiguration**,
whose canonical example is *"Security headers are not set, or set to insecure
values."*

## Why it matters

XSS is consistently one of the most common and most damaging web
vulnerabilities. A single injected `<script>` running in your origin can read the
DOM, exfiltrate session tokens not protected by `HttpOnly`, perform actions as
the user, and pivot. Output encoding is the *primary* defense, but humans miss
spots. A strict CSP is the safety net that turns "account takeover" into "blocked
by policy, reported to your CSP endpoint."

Likewise, a site without HSTS is exploitable on the very first request over an
untrusted network. These are cheap, high-leverage controls — there is no excuse
to ship without them.

## The secure approach (defense-in-depth, secure-by-default, deny-by-default)

1. **Default-deny CSP.** Start from `default-src 'none'` and explicitly allow only
   what each resource type needs (least privilege). Never reach for the
   permissive `default-src *`.
2. **No `'unsafe-inline'` / `'unsafe-eval'` for scripts.** These re-open the exact
   hole CSP closes. Use a **per-response nonce** (or hashes) for any inline
   `<script>`. The nonce must be cryptographically random and unique per response
   — never reused, never predictable.
3. **`strict-dynamic`** so that trusted (nonced) scripts may load their own
   dependencies without you whitelisting every CDN host. This also makes the
   policy resilient against host-allowlist bypasses.
4. **`object-src 'none'`** and **`base-uri 'none'`** — kill plugin/`<object>`
   injection and `<base>`-tag based script-path hijacking.
5. **`frame-ancestors 'none'`** (or an explicit allowlist) to stop clickjacking;
   keep `X-Frame-Options: DENY` for ancient browsers.
6. **HSTS with a long `max-age`, `includeSubDomains`, and `preload`** — but only
   once you are confident every subdomain is HTTPS-capable, because preload is
   effectively irreversible for the duration of `max-age`.
7. **`nosniff`, a strict `Referrer-Policy`, and a deny-by-default
   `Permissions-Policy`.**
8. **Fail closed.** If the nonce generator or config is missing, do *not* fall
   back to a permissive policy — refuse to serve. Validate config at the trust
   boundary (startup).
9. **Roll out with report-only first.** Ship `Content-Security-Policy-Report-Only`
   with a reporting endpoint, watch for legitimate breakage, then enforce. This
   prevents a strict policy from silently breaking the app while you tune it.

The code in this pattern uses **`helmet`** for Node (the de-facto standard) and a
small explicit middleware for FastAPI, both configured to the strict baseline
above.

## DO

- **DO** start every CSP from `default-src 'none'` and add the minimum.
- **DO** generate a fresh, ~128-bit, cryptographically random nonce **per
  response** and pass it to your template; reference it as `nonce-<value>` in the
  policy and `nonce="<value>"` on the tag.
- **DO** add `frame-ancestors 'none'` *and* `X-Content-Type-Options: nosniff`.
- **DO** set HSTS only on HTTPS responses, with `includeSubDomains`; add `preload`
  only after verifying all subdomains.
- **DO** deny-by-default in `Permissions-Policy` (empty allowlists `()`).
- **DO** roll out in report-only mode first and monitor violations.
- **DO** apply headers globally (middleware), not per-route, so a forgotten route
  is still protected (secure-by-default).

## DON'T

- **DON'T** use `'unsafe-inline'` or `'unsafe-eval'` in `script-src`. If you "need"
  them, you have an architecture problem — use nonces/hashes instead.
- **DON'T** reuse a nonce across responses, derive it from the timestamp/user, or
  use a non-CSPRNG. A guessable nonce is no nonce.
- **DON'T** use `default-src *` or `script-src *` "to get it working."
- **DON'T** claim CSP makes you immune to XSS — it is a mitigation layer behind
  proper output encoding.
- **DON'T** fall back to a permissive policy when config/nonce is missing — fail
  closed.
- **DON'T** enable HSTS `preload` on a domain whose subdomains can't all do HTTPS.

## Common mistakes

- **`'unsafe-inline'` quietly negated.** When a browser sees a nonce or hash,
  it *ignores* `'unsafe-inline'` — but devs add `'unsafe-inline'` "for old
  browsers" and accidentally weaken modern ones if they forget `strict-dynamic`.
  Use `'strict-dynamic'` + nonce; the `'unsafe-inline'`/host fallbacks are then
  ignored by CSP3 browsers but tolerated by old ones.
- **Forgetting `base-uri` / `object-src`.** A policy without them is bypassable
  via `<base>` hijacking or `<object>` injection even with a tight `script-src`.
- **HSTS on plain HTTP.** Setting `Strict-Transport-Security` on an `http://`
  response is meaningless and ignored; it must ride on HTTPS.
- **Reflecting the nonce into attacker-controllable HTML.** The nonce is only safe
  if attackers can't read it before responding; never echo it into a place the
  attacker controls.
- **Testing only one browser.** Verify with the browser console and with
  report-only violations from real traffic.
- **Setting headers per-route.** One missed route = one unprotected page. Set
  globally.

## References (OWASP & standards)

- OWASP **Secure Headers Project** — https://owasp.org/www-project-secure-headers/
- OWASP **Content Security Policy Cheat Sheet** —
  https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- OWASP **HTTP Strict Transport Security Cheat Sheet** —
  https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
- OWASP **Clickjacking Defense Cheat Sheet** —
  https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html
- OWASP **Cross Site Scripting Prevention Cheat Sheet** —
  https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- **OWASP Top 10 2021** A02, A03, A05 — https://owasp.org/Top10/
- MDN **CSP** — https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP
- W3C **CSP Level 3** — https://www.w3.org/TR/CSP3/

## Files

- `secure-headers-csp.ts` — Node/TypeScript. Helmet-based config + per-request
  nonce. Drop-in for Express; adapter notes for Fastify and Next.js.
- `secure-headers-csp.py` — Python/FastAPI. Starlette middleware setting the same
  strict baseline with a per-request nonce.
