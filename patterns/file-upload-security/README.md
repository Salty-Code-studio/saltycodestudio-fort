# Pattern: Secure File Uploads

> Part of **saltycodestudio-fort**. Read the repo
> [`PRINCIPLES.md`](../../PRINCIPLES.md) first — this pattern is one application
> of *defense-in-depth*, *secure-by-default*, *least privilege*, *fail-closed*,
> *validate at trust boundaries*, *never trust client input*, and *deny by
> default*.
>
> **No control here makes you "unhackable."** File upload is one of the highest-
> risk features a web app can expose: it accepts attacker-controlled *bytes* and
> often a *filename*, then stores and frequently serves them back. The controls
> below stack so that the failure of any one is caught by the next, and they
> raise the cost of attack substantially. They are necessary, not sufficient.
> Keep auditing, scanning, and pentesting.

---

## The threat

A file upload endpoint hands an attacker a way to put their bytes onto your
infrastructure and, often, to get those bytes served back to other users. The
filename, the declared content type, and the file contents are **all
attacker-controlled** and all forgeable (PRINCIPLES §1.6). The classic failures:

- **Remote code execution via uploaded executable.** An attacker uploads
  `shell.php`, `evil.jsp`, `cmd.aspx`, or a `.config`/`.htaccess` file into a
  directory the web server will *execute*. Requesting the file later runs the
  attacker's code on your server. This is the single most dangerous outcome.
- **Trusting the extension or the `Content-Type` header.** Both are set by the
  client. `invoice.pdf` can be a PHP script; `Content-Type: image/png` can wrap
  arbitrary bytes. Validating *only* these is no validation at all.
- **Double extensions and parser confusion.** `photo.png.php`, `photo.php;.png`,
  `photo.php%00.png` (null-byte), trailing dots/spaces, and case tricks
  (`.PHP`, `.pHp`) bypass naive extension checks while still being executed by
  permissive servers.
- **Path traversal in the filename.** A filename of `../../../etc/cron.d/x` or
  `..\..\web.config` escapes the intended directory and overwrites sensitive
  files (STRIDE *Tampering* / *Elevation of Privilege*).
- **Content-sniffing / polyglot files.** A file that is a valid GIF *and* valid
  HTML/JS ("GIFAR"/polyglot) gets sniffed as HTML by a browser and executes as
  stored XSS when served from your origin.
- **Stored XSS via SVG and HTML.** SVG is XML that can carry `<script>` and
  event handlers. Serving an uploaded SVG inline on your origin runs script in
  your users' sessions.
- **Decompression / "zip bomb" and image-bomb DoS.** A tiny archive or a
  small image with enormous declared dimensions expands to exhaust disk, memory,
  or CPU (STRIDE *Denial of Service*; OWASP A04 Insecure Design).
- **Malware distribution.** Your storage becomes a host for malware delivered to
  other users or systems; AV scanning is the control that catches known-bad.
- **IDOR on download.** Predictable URLs (`/uploads/1001.pdf`) or missing
  authorization on retrieval let one user read another's files (OWASP A01).
- **SSRF via fetch-from-URL uploads.** "Import from URL" features that fetch a
  user-supplied URL server-side are SSRF vectors — see the
  [`ssrf-prevention`](../ssrf-prevention/) pattern.

This maps primarily to **OWASP Top 10 A04:2021 – Insecure Design** and
**A05:2021 – Security Misconfiguration**, with paths into **A03 Injection**
(stored XSS), **A01 Broken Access Control** (IDOR on download), and **A08 –
Software and Data Integrity Failures**.

## Why it matters

The blast radius is among the worst in the catalog:

- **Server-side code execution** — full compromise of the host, pivot into the
  network, credential theft (STRIDE *Elevation of Privilege*).
- **Stored XSS served from your own origin** — session theft, account takeover,
  worming through every user who views the file (STRIDE *Tampering* /
  *Information Disclosure*).
- **Data destruction / overwrite** via path traversal (STRIDE *Tampering*).
- **Denial of service** via disk/CPU/memory exhaustion (STRIDE *Denial of
  Service*).
- **Cross-tenant data disclosure** via IDOR on the download path.

It is cheap to probe (automated scanners hammer upload forms constantly) and the
worst outcomes are catastrophic, so the controls must be layered and on by
default.

---

## The secure approach (defense-in-depth)

No single layer is trusted. Stack these so the failure of one is caught by the
next. The implementations in `file-upload-security.ts` and
`file-upload-security.py` apply all of them.

1. **Validate type by *content*, not by extension or `Content-Type`.** Read the
   leading bytes (magic numbers) and verify they match an **allow-list** of
   permitted types. Cross-check the declared extension/MIME against the detected
   type and reject on mismatch. Extension and client `Content-Type` are hints,
   never authority. (PRINCIPLES §6, §7.)
2. **Enforce hard size limits — and enforce them at the boundary, while
   streaming.** Cap the request body and the per-file size at the framework
   *and* the proxy/load-balancer. Reject early so a giant upload never lands on
   disk. Also cap counts (files per request) and, for images, decoded
   dimensions/pixels to defeat image bombs. (STRIDE DoS; PRINCIPLES §1 DoS.)
3. **Store *outside* the web root, or in object storage — never where the server
   can execute.** The upload directory must not be served by the application
   server and must not be in any path the runtime will interpret as code.
   Prefer a dedicated object store (S3/GCS/Azure Blob) so uploaded bytes never
   touch an execution context at all. (PRINCIPLES §5 least privilege.)
4. **Generate a random, server-side storage name; never reuse the client
   filename.** Use a UUID/random token as the stored key. Keep the original
   filename only as *metadata* (sanitized) for display. This kills path
   traversal, double-extension tricks, and predictable-URL IDOR in one move.
5. **Antivirus / malware scan before the file is usable.** Scan with an AV
   engine (e.g. ClamAV) out-of-band and mark the object *quarantined* until it
   passes. Fail closed: unscanned or failed files are never served. (PRINCIPLES
   §4 fail-closed.)
6. **Serve downloads through authorization + signed, expiring URLs — never a
   public, guessable path.** Authorize every retrieval against the requesting
   principal (object-level authz; defeats IDOR). Hand out short-lived signed
   URLs (e.g. S3 presigned GET) instead of permanent public links. Set
   `Content-Disposition: attachment`, a correct `Content-Type`, and
   `X-Content-Type-Options: nosniff` so the browser downloads rather than
   renders. Serve user content from an **isolated origin/domain** so any script
   that does slip through cannot touch your app's cookies/session.
7. **Never execute uploaded content.** Disable script execution in the storage
   location (no PHP/CGI handlers, no `.htaccess` override, `X-Content-Type-
   Options: nosniff`, a restrictive CSP — see [`secure-headers-csp`](../secure-headers-csp/)).
   Treat SVG/HTML as dangerous: either disallow them or sanitize and serve as
   `attachment` from the isolated origin.
8. **Fail closed and validate at the boundary.** Any error in detection,
   scanning, or storage rejects the upload with a generic message. Validation
   runs server-side, before storage — the client's checks are UX only. (PRINCIPLES
   §4, §5.)

---

## DO / DON'T

### DO

- **DO** determine file type from the **content** (magic bytes) and check it
  against an allow-list of permitted types.
- **DO** cross-check the declared extension and `Content-Type` against the
  detected type, and reject on any mismatch.
- **DO** enforce a maximum file size and request size at the framework *and* the
  reverse proxy; reject oversized uploads while streaming, before they hit disk.
- **DO** cap image dimensions/pixel count and archive expansion to stop
  decompression/image bombs.
- **DO** store files outside the web root or in object storage that cannot
  execute code.
- **DO** assign a random server-generated storage key (UUID); keep the original
  name only as sanitized metadata.
- **DO** AV-scan uploads and keep them quarantined (not servable) until they
  pass.
- **DO** authorize every download against the requesting user and serve via
  short-lived **signed URLs**.
- **DO** send `Content-Disposition: attachment`, the correct `Content-Type`, and
  `X-Content-Type-Options: nosniff`; serve user content from an isolated origin.

### DON'T

- **DON'T** trust the file extension or the client-supplied `Content-Type` to
  decide what a file is. Both are attacker-controlled.
- **DON'T** use the client's filename as (any part of) the storage path. Path
  traversal, double extensions, and null bytes live here.
- **DON'T** store uploads in a directory the web/app server will execute
  (`/var/www/html/uploads`, a Next.js `public/` folder, etc.).
- **DON'T** serve uploads inline from your application's origin — especially SVG
  or HTML. Use an isolated origin + `attachment`.
- **DON'T** hand out permanent, public, or sequential download URLs. Authorize,
  then sign with an expiry.
- **DON'T** rely on a blocklist of "bad" extensions. Allow-list the few you
  permit instead (deny by default).
- **DON'T** skip the size cap "because the proxy handles it." Enforce it in the
  app too (defense-in-depth); enforce it while streaming, not after buffering.
- **DON'T** mark a file servable before the AV scan completes. Fail closed.

---

## Common mistakes

- **"I check the extension / `Content-Type`, so it's safe."** Both come from the
  client. A `.png` can be a PHP shell; `image/png` can wrap anything. Detect by
  content and cross-check.
- **Keeping the original filename.** `../../`, `photo.php;.png`, `x.php%00.jpg`,
  trailing dots, and Unicode tricks all ride in on the filename. Generate a
  random key; never build a path from input.
- **Uploads under the web root.** The most common path to RCE. The folder that
  receives uploads must never be executable or directly served.
- **Serving SVG/HTML inline from your origin.** SVG is scriptable XML; this is
  stored XSS with your domain's cookies in scope. Sanitize, force `attachment`,
  and use an isolated origin.
- **Content sniffing left on.** Without `X-Content-Type-Options: nosniff`,
  browsers may sniff a polyglot as HTML and execute it. Always set it.
- **Validating only at the boundary's edge, then buffering the whole file.** A
  multi-GB upload exhausts memory before your "size check" runs. Cap and reject
  *while streaming*.
- **Predictable or public download URLs.** `/uploads/1002.pdf` is an IDOR.
  Authorize per object and use signed, expiring URLs.
- **AV scan that doesn't gate serving.** If a failed/unscanned file can still be
  downloaded, the scan bought nothing. Quarantine until clean (fail closed).
- **Forgetting the proxy limit.** The framework limit doesn't help if the proxy
  buffers a 5 GB body first. Set `client_max_body_size` / equivalents too.

---

## How to verify

- Try to upload a renamed script: `shell.php` saved as `shell.png`, and a real
  `.php` with `Content-Type: image/png`. Assert both are **rejected** by content
  detection — not stored, not executed.
- Try path traversal filenames (`../../etc/passwd`, `..\\web.config`,
  `a.php%00.png`, `a.php;.png`, `a.PhP`). Assert the stored key is a random UUID
  and no traversal occurs.
- Upload an oversized file and a tiny "image bomb"; assert both are rejected
  while streaming, before exhausting disk/memory.
- Upload an SVG/HTML file; assert it's rejected or served only as `attachment`
  from the isolated origin with `nosniff`.
- Request a file you don't own by ID; assert authorization denies it (no IDOR).
- Confirm download URLs are signed and expire; confirm an expired URL is denied.
- Confirm the storage location cannot execute code (no PHP/CGI handler; object
  store has no execution context).
- Confirm AV scanning gates serving: a file flagged by ClamAV / failing the scan
  is never downloadable.
- Run SAST and a DAST pass against the upload endpoint in CI.

---

## References (OWASP)

- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP Top 10 A04:2021 – Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- [OWASP Top 10 A05:2021 – Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Top 10 A01:2021 – Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) (IDOR on download)
- [OWASP Top 10 A08:2021 – Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide – Testing Upload of Malicious Files](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files)
- [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) (decompression/image bombs)
- [OWASP ASVS – V12 File and Resource Requirements](https://owasp.org/www-project-application-security-verification-standard/)

---

## Files in this pattern

- [`file-upload-security.ts`](./file-upload-security.ts) — TypeScript (Node).
  Content-based type detection against an allow-list (magic-byte check with
  optional `file-type`), streaming size/count limits, random UUID storage keys,
  storage outside the web root and to S3 object storage, AV-scan gating
  (ClamAV), authorized download with short-lived **signed URLs**, and hardened
  response headers (`nosniff`, `attachment`). Handlers drop into Express /
  Fastify / Next.js.
- [`file-upload-security.py`](./file-upload-security.py) — Python (FastAPI).
  The same controls: streaming size cap, magic-byte content detection against an
  allow-list with extension/MIME cross-check, random UUID storage keys, storage
  outside the web root and to S3 (`boto3`) object storage, ClamAV scan gating,
  authorized signed-URL downloads, and hardened headers.
