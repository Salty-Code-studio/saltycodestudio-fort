# Pattern: Injection Prevention (SQL / NoSQL)

> Part of **saltycodestudio-fort**. Read the repo
> [`PRINCIPLES.md`](../../PRINCIPLES.md) first — this pattern is one application
> of *defense-in-depth*, *validate at trust boundaries*, *never trust client
> input*, and *least privilege*.
>
> **No control here makes you "unhackable."** Parameterized queries are the
> single most effective control against injection, and combined with input
> typing and a least-privilege DB account they raise the bar dramatically. They
> are necessary, not sufficient. Keep auditing, scanning, and pentesting.

---

## The threat

**Injection** happens when untrusted input is interpreted as *code* (or query
structure) instead of *data*. With databases, the classic case is **SQL
injection**: an attacker crafts input that breaks out of the value position and
alters the meaning of the query.

The root cause is always the same mistake: **building a query by concatenating
or interpolating untrusted input into the query string.** The interpreter cannot
tell which characters the developer meant as structure and which arrived from an
attacker, so it executes all of them.

```text
# A login query built by string concatenation (NEVER do this):
"SELECT * FROM users WHERE email = '" + email + "' AND password = '" + pw + "'"

# Attacker supplies email:  ' OR '1'='1' --
# Resulting query:
SELECT * FROM users WHERE email = '' OR '1'='1' --' AND password = '...'
#                                  ^^^^^^^^^^^^^  always true   ^^ rest commented out
# => authentication bypassed; the WHERE no longer constrains anything.
```

The same class of flaw exists beyond SQL:

- **NoSQL injection** (MongoDB et al.): a JSON body like
  `{"email": {"$gt": ""}}` turns an equality check into an operator query, or
  `$where` / `$function` lets an attacker smuggle in JavaScript that the engine
  evaluates server-side.
- **ORM injection**: ORMs are *not* automatically safe. Raw-query escape hatches
  (`sequelize.query`, `knex.raw`, `db.execute(text(...))`), `LIKE` patterns,
  dynamic `ORDER BY` columns, and string-built `WHERE` clauses all reintroduce
  the concatenation bug if you let untrusted input flow into them.

This is **OWASP Top 10 A03:2021 – Injection**, consistently one of the most
prevalent and impactful web-application weakness categories.

## Why it matters

A single injectable query is rarely "just" a bug. Depending on the database
account's privileges and the query context, it can lead to:

- **Authentication bypass** (the example above).
- **Mass data exfiltration** — dumping entire tables, including credentials and
  PII (confidentiality / STRIDE *Information Disclosure*).
- **Data tampering or destruction** — `UPDATE`/`DELETE` with a forged predicate,
  or stacked queries dropping tables (integrity / STRIDE *Tampering*).
- **Privilege escalation and lateral movement** — reading other tenants' rows,
  or, with an over-privileged DB account, executing administrative functions,
  reading files, or running OS commands (STRIDE *Elevation of Privilege*).

It is cheap to exploit (automated tooling probes for it constantly) and cheap to
prevent (the safe API is usually *less* code than the unsafe one).

---

## The secure approach (defense-in-depth)

No single layer is trusted. Stack these so the failure of one is caught by the
next:

1. **Parameterized queries / prepared statements — always.** The query *text*
   (structure) is sent to the database separately from the *parameters* (data).
   The data can never change the parsed query structure. This is the primary
   control and it is non-negotiable. See the
   [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html).
2. **Use the ORM/driver's safe API, and treat raw escape hatches as a red flag.**
   Builder methods (`where({ email })`) parameterize for you. If you must drop to
   raw SQL, it *still* must be parameterized — never interpolate.
3. **Input typing and allow-list validation at the trust boundary.** Parse and
   coerce input to the expected type (number, UUID, enum) *before* it reaches the
   data layer. A field typed as a number can never carry a SQL payload. This also
   shuts down NoSQL operator injection: reject objects where you expect a string.
4. **Allow-list anything that cannot be a bound parameter.** Identifiers — table
   names, column names, `ORDER BY` targets, sort direction — *cannot* be
   parameterized. They must be validated against a fixed allow-list of known-good
   values, never taken from input verbatim.
5. **Least-privilege database account.** The application connects as a role that
   can do exactly what the app needs and nothing more — no `DROP`, no `DELETE` on
   tables it only reads, no superuser, no file access. If injection ever does
   land, the blast radius is bounded by the grant. (PRINCIPLES §5.)
6. **Fail closed.** Validation errors reject the request with a generic message
   *before* any query runs. Never log the raw payload echo back to the client;
   never leak DB error text. (PRINCIPLES §6.)

---

## DO / DON'T

### DO

- **DO** use bound parameters / prepared statements for every query that touches
  untrusted input — `$1`, `?`, or named placeholders, depending on the driver.
- **DO** let the ORM build queries from typed objects (`where({ id })`); pass
  values as parameters even in raw queries.
- **DO** parse and validate input to a concrete type at the boundary (Zod,
  Pydantic, etc.) and reject anything that isn't the expected shape.
- **DO** allow-list identifiers (columns, sort fields, directions) against a
  fixed map of permitted values.
- **DO** connect with a least-privilege DB user, scoped per service.
- **DO** set query timeouts and result-size limits to blunt DoS via expensive
  injected queries.

### DON'T

- **DON'T** concatenate or string-interpolate untrusted input into a query —
  ever. No template literals, no `+`, no f-strings, no `%`/`.format()` building
  SQL. (Repo code standard; PRINCIPLES §10.)
- **DON'T** assume an ORM makes you safe. Raw escape hatches and dynamic
  identifiers bypass its protections.
- **DON'T** pass a request body object straight into a NoSQL query — an attacker
  can substitute query operators (`$gt`, `$where`, `$ne`) for a scalar.
- **DON'T** use Mongo `$where`, `$function`, `mapReduce`, or any server-side
  JavaScript evaluation on input — that is code injection, not just query
  injection.
- **DON'T** "sanitize by escaping quotes" as your primary defense. Blocklists
  and manual escaping are brittle and routinely bypassed; parameterize instead.
- **DON'T** return raw database error messages to clients (information
  disclosure / aids the attacker's probing).
- **DON'T** run the app as a DB superuser or schema owner.

---

## Common mistakes

- **"The ORM handles it."** It handles the *generated* queries. The moment you
  call `.raw()` / `query(text)` / `$queryRawUnsafe` with interpolated input, you
  are back to concatenation. Audit every raw call.
- **Parameterizing values but interpolating identifiers.** `ORDER BY ${col}` and
  `FROM ${table}` are injection points that placeholders cannot fix. Allow-list
  them.
- **`LIKE` with unescaped wildcards.** Parameterizing the value is correct for
  *injection*, but user-supplied `%`/`_` still affect matching; escape wildcards
  for predictable behavior, and keep the value bound.
- **Trusting input because the front end validated it.** The client is
  attacker-controlled (PRINCIPLES §1.6). Re-validate on the server.
- **NoSQL: expecting a string, receiving an object.** `User.find({ email })`
  where `email = { "$ne": null }` returns *everything*. Coerce/validate the type
  first.
- **Over-privileged DB credentials.** Parameterization fails open far less often
  than authz does; if it *does* fail, least privilege is what keeps a leak from
  becoming a catastrophe.
- **Leaking DB errors.** `ERROR: column "x" does not exist` tells an attacker
  your schema. Return generic errors; log details server-side only.

---

## How to verify

- Grep the codebase for query string-building: `+ ` near `SELECT`/`INSERT`,
  template literals inside query calls, `query(f"..."`, `.format(`, `% (`,
  `raw(`, `$queryRawUnsafe`, `$where`, `$function`. Each hit is a review item.
- Confirm every data-layer call passes untrusted input as a *parameter*, not as
  part of the query text.
- Confirm dynamic identifiers (sort columns/direction) are allow-listed.
- Confirm the runtime DB account is not a superuser and lacks DDL/`DELETE` it
  doesn't need (`\du` / `SHOW GRANTS`).
- Add negative tests: feed `' OR '1'='1' --`, `{"$gt":""}`, `1; DROP TABLE` and
  assert they are treated as literal data or rejected — not executed.
- Run SAST/`semgrep` injection rules and a DAST pass in CI (repo disclaimer).

---

## References (OWASP)

- [OWASP Top 10 A03:2021 – Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Testing Guide – Testing for NoSQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection)
- [OWASP ASVS – V5 Validation, Sanitization and Encoding](https://owasp.org/www-project-application-security-verification-standard/)

---

## Files in this pattern

- [`injection-prevention.ts`](./injection-prevention.ts) — TypeScript (Node).
  Parameterized SQL with `node-postgres` (`pg`), safe ORM use with Prisma,
  allow-listed identifiers, Zod input typing, and hardened MongoDB usage.
  Drop the handlers into Express / Fastify / Next.js route handlers.
- [`injection-prevention.py`](./injection-prevention.py) — Python (FastAPI).
  Parameterized SQL with `psycopg` (v3) and SQLAlchemy Core/`text()` bind
  params, allow-listed identifiers, Pydantic input typing, and hardened
  PyMongo usage.
