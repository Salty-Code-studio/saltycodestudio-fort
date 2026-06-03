# Pattern: CORS done safely

> **Cross-Origin Resource Sharing (CORS), hardened.** An explicit origin
> allowlist, no reflecting an arbitrary `Origin`, never `*` together with
> credentials, tightly-scoped methods and headers, and a correctly-handled
> preflight — all failing closed by default.
>
> A note on language, per [`PRINCIPLES.md`](../../PRINCIPLES.md): nothing here is
> "unhackable." This pattern *raises the bar*. It removes the cheap, common CORS
> misconfigurations that get found by automated scanners and opportunistic
> attackers. It is one layer; pair it with auth, CSRF defense, and the program
> work in the repo [disclaimer](../../README.md#honest-disclaimer-read-this-first).

---

## TL;DR

- **Deny by default.** Start from "no cross-origin access" and add only the exact
  origins you need.
- **Allowlist exact origins.** Match the `Origin` against a fixed set you control.
  Never echo back whatever the browser sent.
- **`*` and credentials are mutually exclusive.** If you send
  `Access-Control-Allow-Credentials: true`, you must name a single concrete
  origin — never `*`. The browser will block the response if you try both, but
  more importantly *the intent of `*` with credentials is always wrong*.
- **Scope methods and headers.** Allow only the verbs and request headers the
  endpoint actually uses. No blanket `Access-Control-Allow-Headers: *`.
- **Handle preflight correctly.** Answer `OPTIONS` with the right headers and a
  `204`, and set `Vary: Origin` so caches don't serve one origin's policy to
  another.
- **CORS is not access control.** It is a *browser* policy. It does not protect
  your API from non-browser clients (curl, server-to-server, scripts). Keep your
  authn/authz on every request regardless.

---

## 1. The threat — what CORS actually is, and what goes wrong

### What CORS is

Browsers enforce the **Same-Origin Policy (SOP)**: by default, script on
`https://app.example.com` cannot *read* the response of a request to
`https://api.other.com`. CORS is the controlled, server-driven way to relax that
— the server uses `Access-Control-*` response headers to tell the browser
"yes, this specific other origin is allowed to read my responses."

Two critical facts shape every decision below:

1. **The server decides; the browser enforces.** CORS headers are *instructions to
   the browser*. They do nothing to a non-browser client. `curl`, Postman, a
   mobile app, or another server will happily read your response no matter what
   your CORS policy says. **CORS is therefore not an authorization mechanism** —
   it only controls which *web origins running in a victim's browser* can read
   your responses.
2. **A permissive CORS policy hands cross-origin read access to attacker pages.**
   If you get it wrong, a malicious site the victim is browsing can use the
   victim's own browser (and, if you allow credentials, the victim's cookies) to
   call your API and read the response.

### What goes wrong (the classic misconfigurations)

CORS misconfiguration maps to **OWASP A05:2021 – Security Misconfiguration** and
is called out in the
[OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).
The recurring, high-impact mistakes:

| Misconfiguration | Why it's dangerous |
|---|---|
| **Reflecting the `Origin` header** — reading `Origin` from the request and echoing it back verbatim as `Access-Control-Allow-Origin`. | Effectively allows *every* origin. Any attacker site is "allowed." If you also send `Allow-Credentials: true`, any site can read authenticated responses using the victim's session. This is the single most common and most serious CORS bug. |
| **`Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`** | A direct contradiction. Browsers refuse this specific combination, but teams "fix" the resulting error by switching to **reflecting `Origin`** (see above) — trading a broken policy for a dangerous one. The real fix is a named allowlist. |
| **Sloppy origin matching** — `origin.endsWith("example.com")` or a loose regex / substring / prefix check. | `evil-example.com`, `example.com.attacker.com`, and `notexample.com` can all slip through. Allowlist matching must be **exact string equality** against a known set. |
| **Trusting `null`** — allowing the literal `Origin: null`. | `null` is sent by sandboxed iframes, `data:`/`file:` documents, and some redirects. Allowing it is allowing attacker-controllable contexts. Do not allowlist `null`. |
| **Over-broad methods/headers** — `Allow-Methods: *` or reflecting `Access-Control-Request-Headers`. | Widens what a cross-origin script can do and which headers it can send. Grant only what the endpoint needs (least privilege). |
| **Forgetting `Vary: Origin`** with a dynamic allowlist | A shared cache (CDN, reverse proxy) can store the response for origin A and serve it to origin B, leaking the allow decision across origins. |
| **Treating CORS as a security boundary** | CORS does not authenticate, authorize, or rate-limit. Relying on it *instead of* server-side authz is a broken-access-control bug (**OWASP A01:2021**). |

Mapped threats: **Information disclosure** (reading authenticated cross-origin
responses) and, when combined with weak CSRF defenses, **tampering** via
state-changing cross-origin requests. See STRIDE in
[`PRINCIPLES.md` §2](../../PRINCIPLES.md).

---

## 2. Why it matters (a concrete attack)

1. A user is logged into `https://app.bank.example`. Their session cookie is set.
2. The API at `https://api.bank.example` reflects the `Origin` header into
   `Access-Control-Allow-Origin` and also sends
   `Access-Control-Allow-Credentials: true`.
3. The user, still logged in, visits `https://totally-not-evil.example`.
4. Script on the attacker page runs
   `fetch("https://api.bank.example/account", { credentials: "include" })`.
5. The browser attaches the user's `bank.example` cookies, the API reflects
   `Origin: https://totally-not-evil.example` back as allowed, and **the
   attacker's script reads the JSON response** — account numbers, balances,
   tokens, PII.

The fix is not subtle: the API must refuse to acknowledge
`https://totally-not-evil.example` as an allowed origin at all. With an exact
allowlist, step 5 fails — the browser never exposes the response to the attacker
page because the server never named that origin.

---

## 3. The secure approach (the pattern)

This pattern is **secure-by-default and deny-by-default**:

1. **Maintain an explicit allowlist of exact origin strings**, sourced from
   configuration (environment / secrets manager), never hardcoded per-deploy and
   never derived from the request. An origin is `scheme://host[:port]` with no
   path and no trailing slash — e.g. `https://app.example.com`.
2. **On each request, compare `Origin` against the allowlist by exact equality.**
   - Match → set `Access-Control-Allow-Origin` to *that exact origin* (echo the
     **matched allowlisted value**, which is safe because it came from your list),
     and set `Vary: Origin`.
   - No match (or no `Origin` header) → send **no** CORS allow headers. The
     browser's Same-Origin Policy then blocks the cross-origin read. Fail closed.
3. **Credentials only with a concrete origin.** If the endpoint needs cookies or
   `Authorization` on cross-origin requests, send
   `Access-Control-Allow-Credentials: true` *and* a single named origin (from the
   match above). **Never** `*` with credentials. If you don't need credentials,
   don't enable them (least privilege).
4. **Scope methods and headers** to exactly what the endpoint supports — e.g.
   `GET, POST, PUT, PATCH, DELETE` and request headers like
   `Content-Type, Authorization`. No wildcards.
5. **Handle the preflight (`OPTIONS`) request** for "non-simple" requests:
   respond with the allow-origin / allow-methods / allow-headers /
   `Access-Control-Max-Age` headers and a `204 No Content`. Cache the preflight
   with `Max-Age` to cut round-trips, but keep it short enough that policy changes
   propagate.
6. **`Vary: Origin` whenever the allow-origin value depends on the request**, so
   caches don't cross origins.
7. **Keep CORS narrow and orthogonal to auth.** Authentication and authorization
   run on every request independently of CORS. CORS limits *which browser origins
   can read responses*; it never replaces server-side access control.

This maps directly to the repo principles: **deny by default**, **least
privilege** (only the origins/methods/headers you need), **fail closed** (no
match → no allow headers), **never trust client input** (the `Origin` header is
client-controlled and is only ever used to *look up* an allowlist entry, never to
*construct* the response value), and **validate at the trust boundary**
(Internet → edge/app).

---

## 4. DO / DON'T

### DO
- **DO** keep an explicit allowlist of full origins (`scheme://host:port`) in
  configuration, and compare with **exact string equality**.
- **DO** echo back only the *matched allowlisted origin* as
  `Access-Control-Allow-Origin`.
- **DO** set `Vary: Origin` whenever the allow-origin value is dynamic.
- **DO** send `Access-Control-Allow-Credentials: true` **only** alongside a single
  named origin, and **only** when the endpoint genuinely needs credentials.
- **DO** enumerate the exact methods and request headers you support.
- **DO** answer preflight `OPTIONS` with the correct headers and `204`, and set a
  reasonable `Access-Control-Max-Age`.
- **DO** keep authentication and authorization on every request, independent of
  CORS.
- **DO** drive the allowlist from environment/secrets config so prod and staging
  differ without code changes — and so localhost is never allowlisted in prod.

### DON'T
- **DON'T** reflect the request `Origin` header back unconditionally. This is the
  cardinal CORS sin.
- **DON'T** send `Access-Control-Allow-Origin: *` together with
  `Access-Control-Allow-Credentials: true`. (And don't "work around" the browser
  error by reflecting `Origin` instead — fix the allowlist.)
- **DON'T** match origins with `endsWith`, `startsWith`, `includes`, or a loose
  regex. Use exact equality against a `Set`.
- **DON'T** allowlist the literal string `null`.
- **DON'T** use `Access-Control-Allow-Headers: *` or reflect
  `Access-Control-Request-Headers` blindly; name the headers.
- **DON'T** treat CORS as authentication, authorization, CSRF protection, or rate
  limiting. It is none of those.
- **DON'T** allowlist `http://localhost` (or `*`) in production builds.

---

## 5. Common mistakes (and the fix)

1. **"It worked once I reflected the Origin."** You didn't fix CORS; you disabled
   it. Every origin is now trusted. Fix: named allowlist, exact match.
2. **"`endsWith('.example.com')` is good enough for subdomains."** It isn't —
   `evil.com/.example.com` tricks, `notexample.com`, and lookalike domains defeat
   suffix checks. If you truly need wildcard subdomains, build the allowlist by
   parsing the origin and matching the registrable domain with a vetted library;
   prefer an explicit list of each subdomain you actually serve.
3. **"We need `*` so partners can call us."** Public, **credential-less** read
   endpoints can use `Access-Control-Allow-Origin: *` *without* credentials — that
   is a legitimate use of `*`. The danger is `*` *with* credentials, or reflecting
   origins. Decide per endpoint.
4. **Preflight returns `200` with no allow headers / requires auth.** Browsers send
   preflight `OPTIONS` *without* credentials and expect a successful, header-bearing
   response. Don't gate the preflight behind auth; gate the *actual* request.
5. **Forgot `Vary: Origin`.** A CDN caches origin A's allowed response and serves
   it to origin B. Always vary on `Origin` for dynamic allowlists.
6. **Relied on CORS to stop CSRF.** CORS does not block the *sending* of simple
   cross-origin requests; it blocks *reading* the response. State-changing
   requests still need CSRF defenses (SameSite cookies, anti-CSRF tokens) — see
   the `csrf-protection` pattern.
7. **Hardcoded origins / committed localhost.** Drive the list from config; keep
   dev origins out of production. (Repo standard: no environment-specific values
   baked into code.)

---

## 6. How to verify

- **Negative test:** `curl -i -H "Origin: https://evil.example" https://your.api/endpoint`
  → response must **not** contain `Access-Control-Allow-Origin: https://evil.example`
  (ideally no `Access-Control-Allow-Origin` at all).
- **Positive test:** same request with an allowlisted `Origin` → response echoes
  *that exact* origin and includes `Vary: Origin`.
- **Credentials test:** confirm you never see `Access-Control-Allow-Origin: *`
  together with `Access-Control-Allow-Credentials: true`.
- **Preflight test:**
  `curl -i -X OPTIONS -H "Origin: <allowed>" -H "Access-Control-Request-Method: POST" https://your.api/endpoint`
  → `204` with the expected `Access-Control-Allow-*` headers; an *un*-allowed
  origin gets no allow headers.
- Add these as automated tests (positive, negative, preflight, credentials) so a
  regression to "reflect Origin" is caught in CI.

---

## 7. Files in this pattern

- [`cors.ts`](./cors.ts) — TypeScript / Node. A framework-agnostic allowlist core
  plus thin adapters for **Express**, **Fastify**, and **Next.js** (App Router
  route handlers / middleware).
- [`cors.py`](./cors.py) — Python / **FastAPI**. A hardened, exact-match CORS
  middleware (and notes on why the stock `CORSMiddleware` regex/`*` paths are easy
  to misuse), driven from environment configuration.
- [`meta.json`](./meta.json) — machine-readable metadata for this pattern.

Both implementations read the allowlist from environment variables, match origins
by exact equality, fail closed on no match, never reflect arbitrary origins, and
never pair `*` with credentials.

---

## 8. OWASP & references

- [OWASP Top 10 (2021) – A05: Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Top 10 (2021) – A01: Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
  (CORS is *not* a substitute for server-side authorization)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP Cheat Sheet Series — HTML5 Security / CORS guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing)
- [OWASP Testing Guide — Testing Cross Origin Resource Sharing (WSTG-CLNT-07)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing)
- [MDN — Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [W3C / WHATWG Fetch — CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)

> This pattern hardens CORS to best practice. It does not make your API
> "unhackable." Keep your authentication, authorization, CSRF defenses, rate
> limiting, logging, and the program work from the repo disclaimer in place
> alongside it.
