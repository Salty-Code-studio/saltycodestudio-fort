# Pattern: Allow-list input validation at trust boundaries

> **No system is unhackable.** This pattern does not make your system
> invulnerable — it *raises the bar*. Validating and constraining every input at
> the boundary defeats the cheap, automated, high-volume attacks and forces the
> rest to be expensive and noisy. Frame the result as **hardened / best-practice**,
> never as *secure / done*. It is one layer of the larger program in the
> [root README](../../README.md) and [`PRINCIPLES.md`](../../PRINCIPLES.md).

This pattern follows the toolkit doctrine: **defense-in-depth, secure-by-default,
least privilege, fail-closed, validate at trust boundaries, never trust client
input, deny by default.**

- **Slug:** `input-validation`
- **Category:** input-handling
- **Stacks:** `node-ts` (Express / Fastify / Next.js) and `python` (FastAPI)
- **Reference code:** [`input-validation.ts`](./input-validation.ts),
  [`input-validation.py`](./input-validation.py)

---

## The threat

Almost every serious vulnerability class begins the same way: the application
*believed* something about a piece of input that the attacker controlled. The
input was the wrong type, the wrong shape, too large, contained fields you never
expected, or carried a payload meant for a downstream interpreter.

Input validation is **not** the same as output encoding or parameterized queries
— those defend specific *sinks* (HTML, SQL, shell). Validation defends the
*source*: it is the first, broad filter that rejects malformed and hostile input
before it can reach any sink, and it is where you enforce your business rules and
resource limits. The two work together (defense-in-depth); neither replaces the
other.

Concrete attacks that weak boundary validation enables:

- **Injection (OWASP [A03:2021](https://owasp.org/Top10/A03_2021-Injection/)).**
  Unvalidated strings flow into SQL, NoSQL, OS commands, LDAP, template engines,
  or log lines. Validation is the first layer; parameterization / encoding at the
  sink is the second.
- **Mass assignment / over-posting.** A client sends
  `{ "email": "...", "role": "admin", "isVerified": true }` and the app spreads
  the whole body into a DB record. The fix is an allow-list schema that simply
  *drops* unknown fields — see the
  [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html).
- **Type confusion & coercion abuse.** `?limit=99999999999`, `id=[]`,
  `quantity="-1"`, `"true"` vs `true`, NoSQL operator injection like
  `{ "password": { "$ne": null } }`. Loose, "helpful" coercion turns hostile
  input into a valid-looking value.
- **Prototype pollution.** JSON containing `__proto__` / `constructor` /
  `prototype` keys merged into objects in JS runtimes.
- **Resource exhaustion / DoS.** A 50 MB JSON body, a 10 000-element array, a
  10 MB string, or deep nesting that blows the stack — accepted because no size
  or depth limit was set. Limits are a security control, not a nicety.
- **Insecure design (OWASP [A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/)).**
  Validation scattered across handlers, inconsistent, easy to forget on the next
  endpoint. Centralizing it at the boundary is a design control.

## Why it matters

The boundary is the cheapest and most reliable place to stop bad input. Reject it
once, at the edge, and every layer behind it gets to assume it is working with
well-formed, in-range, expected data. Skip it, and every downstream component
inherits the obligation to defend itself against the same hostile input — and one
of them will forget.

This maps directly to **OWASP ASVS V5 (Validation, Sanitization and Encoding)**
and the
[OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html).

---

## The secure approach

Use a **schema validator** as the single source of truth at every trust boundary:
[**zod**](https://zod.dev) for TypeScript, [**pydantic**](https://docs.pydantic.dev)
for Python. Define the *exact* shape, type, and constraints of what you accept,
parse the raw input through it, and work only with the typed, validated result.

1. **Allow-list, never denylist.** Declare exactly what is permitted (which
   fields, which types, which ranges, which enum values). Everything else is
   rejected or stripped *by default*. You cannot enumerate every bad input;
   enumerate the small set of good ones. (deny-by-default)
2. **Validate at the trust boundary, on the server.** The moment data crosses
   from less-trusted to more-trusted (client→server, service→service,
   queue→worker, webhook→handler), parse it. Client-side validation is UX, not a
   control — **re-validate on the server, always.** (validate-at-trust-boundaries,
   never-trust-client-input)
3. **Parse, don't merely check.** Run input *through* the schema and use the
   schema's typed output downstream. A boolean "is this valid?" check is easy to
   forget to act on; a parse that *returns the validated value* makes the
   validated path the only path. ("Parse, don't validate.")
4. **Strip unknown fields by default.** Bodies are parsed in *strict / strip*
   mode so unexpected keys never reach your models. This kills mass assignment at
   the boundary. (secure-by-default)
5. **Constrain types and coercion explicitly.** No silent, lossy coercion. Where
   transport forces strings (query params, headers), coerce *deliberately and
   safely* with bounds (e.g. an integer `1..100`, not "whatever parses").
6. **Enforce size and shape limits.** Max body size, max string length, max array
   length, bounded numbers, and a cap on nesting depth — set them everywhere as
   anti-DoS controls. (defense-in-depth)
7. **Fail closed.** On any validation error, **reject** with `400`/`422` and a
   safe, generic message; do not "best-effort" partial data through, and do not
   echo internals or raw values back to the client. (fail-closed)
8. **Normalize before you trust.** Trim, Unicode-normalize (NFC), and lowercase
   where appropriate (e.g. emails) *as part of* validation, so downstream
   comparisons and uniqueness checks are consistent.

> Validation reduces the attack surface; it does **not** make a value safe for
> every sink. You still parameterize SQL ([`parameterized-data-access`](../parameterized-data-access/)),
> encode on output ([`output-encoding`](../output-encoding/)), and harden uploads
> ([`file-upload`](../file-upload/)). Defense-in-depth.

---

## DO

- **DO** define a schema (zod / pydantic) for every inbound payload — body, query,
  params, headers you read, and webhook payloads.
- **DO** allow-list fields, types, enums, and ranges; reject or strip everything
  else by default.
- **DO** parse at the boundary and pass the *typed, validated* object downstream —
  never the raw request object.
- **DO** set explicit limits: max body size (at the framework/proxy), max string
  length, max array length, numeric min/max, and nesting depth.
- **DO** coerce query/path strings to their real types *intentionally* and with
  bounds (e.g. integer `1..100`, ISO date, enum).
- **DO** normalize (trim, NFC, lowercase emails) inside the schema so downstream
  code sees canonical values.
- **DO** fail closed: return `400`/`422` with a generic message and validation
  metadata that does not leak internals or the raw rejected value.
- **DO** centralize validation in one place (middleware / dependency / route
  wrapper) so it is impossible to forget on a new endpoint.
- **DO** re-validate on the server even when the client already validated.

## DON'T

- **DON'T** denylist "bad" characters/words and hope you caught them all. You
  won't. ([Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html))
- **DON'T** spread `req.body` / `**payload` straight into a DB record or model
  (mass assignment).
- **DON'T** trust `Content-Type`, `Content-Length`, client-supplied IDs, tenant
  IDs, prices, roles, or JWT claims without server-side validation/authorization.
- **DON'T** rely on TypeScript types or function signatures as runtime validation
  — types are erased at runtime; `JSON.parse` returns `any`.
- **DON'T** use loose/implicit coercion (`Number(x)`, truthy `"false"`,
  pydantic's lax mode) where it can turn hostile input into a "valid" value.
- **DON'T** echo the raw invalid input or stack traces back to the client.
- **DON'T** leave validation only on the client.
- **DON'T** call this "unhackable." It is hardened. Pair it with the rest of the
  program.

---

## Common mistakes

- **Validating only the body, not query/params/headers.** `?limit=`, `:id`, and
  read headers are input too. The reference code validates all of them.
- **`strip` vs `strict` confusion (zod).** `.strip()` (the default with
  `z.object`) silently drops unknown keys — good for ignoring extras safely.
  `.strict()` *rejects* a payload that has unknown keys — good when an unexpected
  key signals an attack/bug. Choose deliberately; both kill mass assignment. Never
  use `.passthrough()` on a trust boundary.
- **`model_config` not set in pydantic.** Without `extra="forbid"`, unknown fields
  are silently ignored — acceptable, but `forbid` is stricter and surfaces bugs.
  Without it being set at all on older configs, behavior can surprise you. Be
  explicit.
- **Coercing without bounds.** `z.coerce.number()` / pydantic int will happily
  accept `999999999999`. Always pair coercion with `.int().min().max()`.
- **No body-size limit.** Frameworks default to generous limits. Set an explicit,
  small `limit` on the JSON parser and at the reverse proxy — the parser shouldn't
  be the only gate.
- **Trusting `error.message` to the client.** Return *which fields* failed and a
  generic reason; never the raw value or internal paths.
- **Prototype pollution via merge.** Validating then `Object.assign`-ing the raw
  body anyway. Use the parsed result, and reject `__proto__`/`constructor` keys
  (strict mode + not merging raw input handles this).
- **One-off `if (!x) throw` checks.** They drift and get forgotten. Centralize.

---

## How to verify

- Send a payload with an extra field (`"role":"admin"`) → it is stripped or
  rejected, never persisted.
- Send wrong types (`"quantity":"-1"`, `"limit":"abc"`, `"id":[]`) → `400`/`422`.
- Send an oversized body / huge array / very long string → rejected by limits,
  not OOM.
- Send `{"__proto__":{"admin":true}}` → rejected/stripped; no pollution.
- Confirm the handler only ever touches the *parsed* object, not `req.body` /
  raw `payload`.
- Confirm error responses contain no raw input or stack traces.

---

## OWASP references

- [A03:2021 — Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [A04:2021 — Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- [A08:2021 — Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/)
- [OWASP ASVS — V5: Validation, Sanitization and Encoding](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)

## Related patterns

- [`parameterized-data-access`](../parameterized-data-access/) — defend the SQL sink.
- [`output-encoding`](../output-encoding/) — defend the output sink (XSS, etc.).
- [`injection-prevention`](../injection-prevention/) — the sink-side companion.
- [`file-upload`](../file-upload/) — validation specialized for uploads.
- [`secure-headers-csp`](../secure-headers-csp/) — limits & headers at the edge.
