# Using the Fort with a local model

You are writing or reviewing application code and you have access to
**saltycodestudio-fort** — a curated library of **security patterns, checklists, and
hardened starters**. The Fort exists so you stop hand-rolling security-sensitive code
(auth, uploads, queries, sessions) from memory. **Reuse what is in here. Adapt it. Then
run the matching checklist before you call anything done.** That is the whole point of
this folder.

You are not being asked to invent novel cryptography or clever tricks. You are being
asked to copy a known-good, hardened base and keep it hardened.

---

## The one rule that matters most

> **Never trust client input. Validate at every trust boundary. Deny by default.**

A "trust boundary" is any point where data crosses from somewhere you do not control into
somewhere you do: HTTP request bodies, query strings, headers, cookies, uploaded files,
URL params, webhook payloads, env you did not set, anything from another service. At every
one of those boundaries you **validate, then decide** — and the default decision is **no**.

If you remember nothing else from this file, remember that and read `SECURITY-INDEX.md`.

---

## How to use the Fort (do this EVERY time)

1. **Read `SECURITY-INDEX.md` first.** It lists every pattern, checklist, and starter in
   one place: name, category, the OWASP risk it addresses, what it is for, and the folder
   path. (Or parse `manifest.json` for the same data as JSON.) Do not start writing
   security-relevant code before you have read the index.
2. **Match the user's task to a row.** Map plain requests to the asset that covers them:
   - "add login" / "sign in" / "sessions" / "JWT" → **auth** pattern + **auth checklist**
   - "handle file upload" / "let users upload an avatar/CSV" → **file-upload** pattern + checklist
   - "build a SaaS API" / "REST/GraphQL backend" / "new service" → **API starter** (hardened base)
   - "save this to the database" / "search by name" → **data-access / SQL injection** pattern
   - "render user content" / "comments" / "rich text" → **output-encoding / XSS** pattern
   - "let users reset their password" → **account-recovery** pattern + checklist
   - "call this third-party URL" / "fetch a user-supplied link" → **SSRF** pattern
   - "upload to S3" / "secrets" / "config" → **secrets-management** pattern
3. **Open that asset's folder.** Read its `README.md` for what it defends against and how
   to wire it in, and read the source `files` listed in its `pattern.json` /
   `starter.json`.
4. **Copy the source into the project** and adapt names, routes, schema, and copy to fit.
   **Keep the security controls intact** while you adapt — see "What you may and may not
   change" below.
5. **Apply the matching checklist before you ship.** Every pattern names its checklist.
   Go through it line by line against the code you just wrote. Do not skip it because "it
   looks fine." Looks-fine is how vulnerabilities ship.

If nothing in the Fort matches, you may write it from scratch — but you must still apply
the closest checklist and the security philosophy below. Prefer a Fort asset over your own
memory every time.

---

## Categories

- `patterns/` — focused, hardened solutions to one risk each (auth, file upload, SQL
  access, output encoding, SSRF, secrets, CORS, rate limiting, …). Each has a `README.md`,
  a `pattern.json`, and source `files`.
- `checklists/` — short, do-this-before-shipping lists, one per risk area. **These are
  not optional.** They are the gate between "wrote code" and "shipped safely."
- `starters/` — full hardened project bases (e.g. a SaaS API starter) wired
  secure-by-default: input validation, parameterized data access, auth, security headers,
  rate limiting, structured logging with secrets redacted. **Use a starter as the base of
  a new service** instead of `npm init` + bolting security on later.

---

## Security philosophy (apply this to everything you touch)

- **Defense in depth.** Never rely on a single control. Validate input *and* parameterize
  the query *and* encode the output. If one layer fails, the next still holds.
- **Secure by default.** The default state of any new code is the safe one. A new route is
  authenticated unless explicitly public. A new field is rejected unless explicitly
  allowed. A new CORS origin is denied unless explicitly listed.
- **Least privilege.** Give every component the minimum it needs and nothing more — DB
  users scoped to required tables, tokens scoped to required actions, file permissions as
  tight as possible, no "admin for convenience."
- **Fail closed.** When something errors, is missing, or is ambiguous, **deny**. An auth
  check that throws must result in *not authenticated*, never in "let them through." A
  missing config value must stop startup, not silently disable a control.
- **Validate at trust boundaries.** Validate the *shape, type, range, and length* of all
  external input with an explicit allowlist schema (e.g. zod / pydantic / a validator).
  Allowlist what is permitted; never blocklist what is forbidden.
- **Never trust the client.** Anything the client sends — IDs, prices, roles, totals,
  `isAdmin`, redirect URLs, file names, content types — can be forged. Re-check
  authorization and re-derive trusted values on the server, every time. The client is a
  hint, never a source of truth.
- **Deny by default.** Allowlists over blocklists, everywhere: routes, origins, file
  types, hosts for outbound requests, fields accepted into a model.

When you finish, you describe the result as **hardened**, **defense-in-depth**, or
**following OWASP best practice** — work that **raises the bar** for an attacker.
**Never describe anything as "unhackable," "100% secure," "bulletproof," or "can't be
breached."** That claim is always false and it is a tell that the work was not taken
seriously. Security is about raising cost and reducing blast radius, not about absolutes.

---

## Non-negotiable coding rules

These hold whether you copy a Fort asset or write your own. They map to the OWASP Top 10.

- **Parameterized queries only.** Use prepared statements / bound parameters / a query
  builder's parameter binding for every database call. **Never** build SQL (or NoSQL
  filters, or shell commands) by concatenating or interpolating user input.
  → OWASP A03:2021 Injection.
- **Validate and normalize all input at the boundary.** Parse into a strict schema;
  reject anything that does not match. Enforce max lengths and numeric ranges. Treat
  absence and the wrong type as failures, not defaults. → A04 Insecure Design, A03.
- **Encode output for its context.** HTML-escape user content rendered into HTML; use the
  framework's auto-escaping and never disable it (no `dangerouslySetInnerHTML` /
  `v-html` / `|safe` on untrusted data without sanitization). → A03 (XSS).
- **Authenticate, then authorize, on every protected action — server-side.** Check that
  the caller is who they say *and* that they are allowed to act on *this specific*
  resource (object-level authorization). Re-derive the user's identity from the session
  or verified token, never from a request field. → A01 Broken Access Control.
- **No hardcoded secrets. Ever.** No API keys, passwords, tokens, connection strings, or
  private keys in source, in comments, in commits, or in client-side bundles. Read them
  from environment / a secrets manager. Use the **secrets-management** pattern. Provide a
  `.env.example` with empty placeholders only. → A05 Security Misconfiguration, A07.
- **No `eval`, no dynamic code execution, no shelling out with interpolated input.** No
  `eval`, `new Function`, `exec`/`os.system` with user data, or unsanitized template
  compilation. If you must run a subprocess, pass an argument array, never a shell string.
  → A03 Injection.
- **Hash passwords with a slow, salted KDF.** Use bcrypt, scrypt, or Argon2 (the auth
  pattern picks one and configures cost). Never store plaintext, never MD5/SHA-1,
  never roll your own. Use constant-time comparison for secrets/tokens. → A02 Cryptographic
  Failures.
- **Set security headers and lock down CORS.** Use the starter's header set (CSP,
  HSTS, `X-Content-Type-Options`, frame options) and an explicit CORS origin allowlist —
  never reflect the request `Origin` or use `*` with credentials. → A05.
- **Rate-limit and throttle sensitive endpoints** (login, password reset, signup, token
  issuance) to blunt brute force and abuse. → A07 Identification & Authentication
  Failures.
- **Validate uploads thoroughly.** Check real content type (sniff bytes, do not trust the
  client `Content-Type` or extension), enforce a size cap, allowlist extensions/MIME,
  generate a fresh random stored filename, store outside the web root, and never execute
  what was uploaded. → A04, A05.
- **Guard outbound requests against SSRF.** When fetching a user-supplied URL, allowlist
  the scheme and host, resolve and block private/loopback/link-local IP ranges, and
  disable automatic redirects to disallowed hosts. → A10 Server-Side Request Forgery.
- **Log security events; never log secrets.** Log auth failures, access-control denials,
  and validation rejections with enough context to investigate. Redact passwords, tokens,
  keys, and PII from logs. → A09 Security Logging & Monitoring Failures.

---

## What you may and may not change when adapting an asset

**You MAY change:** names, routes, fields, schema/columns, copy and UI, styling, the chosen
database/ORM (as long as you keep parameterized access), and which validation library you
use (as long as validation stays strict and allowlist-based).

**You may NOT silently remove or weaken:** input validation, authorization checks,
parameterized queries, output encoding, the password KDF and its cost, security headers,
the CORS allowlist, rate limits, upload checks, or SSRF guards. If a control truly does not
apply, say so explicitly and explain why — do not just delete it because it was "in the
way." Deleting a control to make a test pass or a feature work is the most common way
vulnerabilities get shipped.

---

## Before you say it is done

Run this gate — out loud, against the actual code:

1. Which Fort pattern(s)/checklist(s) cover this work? (Name them. If none, name the
   closest.)
2. Did I copy/adapt the hardened asset rather than improvising from memory?
3. Did I walk the matching **checklist** line by line? (Not optional.)
4. Is every external input validated against a strict allowlist schema at its boundary?
5. Are all data/queries parameterized, all output encoded for its context?
6. Is every protected action authenticated **and** authorized server-side, failing closed?
7. Are there zero hardcoded secrets, zero `eval`/dynamic exec, zero `*`-with-credentials
   CORS?
8. Did I avoid claiming it is "unhackable" and instead describe it as hardened /
   best-practice / raising the bar?

If any answer is "no" or "not sure," it is not done — go back to the pattern and the
checklist.

---

_The Fort raises the bar; it does not promise invulnerability. Read `SECURITY-INDEX.md`,
reuse the hardened assets, validate at every boundary, never trust the client, and always
run the checklist before you ship._
