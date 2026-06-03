/**
 * injection-prevention.ts
 * saltycodestudio-fort — pattern: injection-prevention
 *
 * Hardened SQL / NoSQL access for Node + TypeScript. Drop these helpers and
 * handlers into Express, Fastify, or Next.js route handlers.
 *
 * Philosophy (see ../../PRINCIPLES.md):
 *   - Validate at trust boundaries; never trust client input.
 *   - Parameterized queries ONLY — data is sent separately from query text,
 *     so input can never alter the parsed query structure.
 *   - Allow-list (deny by default) anything that cannot be a bound parameter
 *     (table/column names, sort direction).
 *   - Least privilege on the DB account, fail closed on bad input.
 *   - Defense-in-depth: input typing + parameterization + least-privilege DB.
 *
 * This raises the bar against OWASP A03:2021 (Injection). It does NOT make the
 * system "unhackable." Pair with code review, SAST/DAST, dependency scanning,
 * and pentesting.
 *
 * Dependencies (install what you use):
 *   npm i pg zod @prisma/client mongodb
 *   npm i -D @types/pg
 *
 * Config comes from the environment — never hardcode credentials.
 * Use a least-privilege role, e.g. DATABASE_URL=postgres://app_ro:***@host/db
 */

import { Pool } from "pg";
import { z } from "zod";

// -----------------------------------------------------------------------------
// 0. Connection — from env, never hardcoded. Bound timeouts blunt DoS via
//    expensive (possibly injected) queries. Use a LEAST-PRIVILEGE DB role:
//    the app account should not own the schema and should lack DDL/DELETE it
//    does not need. (PRINCIPLES §5.)
// -----------------------------------------------------------------------------

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  // Fail closed: refuse to start without explicit configuration.
  throw new Error("DATABASE_URL is not set");
}

const pool = new Pool({
  connectionString,
  max: 10,
  // Cap how long any single statement may run, server-side. An injected
  // heavy query cannot tie up a connection indefinitely.
  statement_timeout: 5_000, // ms
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

// =============================================================================
// 1. PARAMETERIZED SQL — THE PRIMARY CONTROL
//    The query TEXT uses placeholders ($1, $2, ...). Values travel in a
//    separate array. The driver/database never parses the values as SQL, so
//    `' OR '1'='1' --` is treated as a literal string, not as query structure.
// =============================================================================

const EmailSchema = z.string().trim().toLowerCase().email().max(320);

/**
 * Look up a user by email — safely.
 *
 * SAFE: the email is passed as a bound parameter ($1). Even input like
 *   anything' OR '1'='1
 * is stored and compared as a literal value; it cannot change the query.
 */
export async function findUserByEmail(rawEmail: unknown) {
  // Validate + coerce at the trust boundary. Reject anything that isn't a
  // well-formed email BEFORE it reaches the data layer (fail closed).
  const email = EmailSchema.parse(rawEmail);

  const result = await pool.query(
    "SELECT id, email, display_name, created_at FROM users WHERE email = $1 LIMIT 1",
    [email], // <-- parameter, not concatenation
  );
  return result.rows[0] ?? null;
}

/**
 * COUNTER-EXAMPLE — DO NOT SHIP. Shown only so the unsafe shape is
 * recognizable in review. This is exactly the bug this pattern prevents.
 *
 *   // ❌ NEVER: string interpolation puts attacker input into the query text.
 *   const sql = `SELECT * FROM users WHERE email = '${rawEmail}'`;
 *   await pool.query(sql);
 *   // Input  anything' OR '1'='1' --  bypasses the WHERE entirely.
 *
 * If you ever find this shape (template literals, `+`, .replace-escaping)
 * inside a query call, treat it as a defect.
 */

/**
 * Multi-value INSERT, parameterized. Note every value is a placeholder.
 */
export async function createUser(input: unknown) {
  const data = z
    .object({
      email: EmailSchema,
      displayName: z.string().trim().min(1).max(80),
    })
    .parse(input);

  const result = await pool.query(
    `INSERT INTO users (email, display_name)
     VALUES ($1, $2)
     RETURNING id, email, display_name, created_at`,
    [data.email, data.displayName],
  );
  return result.rows[0];
}

// =============================================================================
// 2. ALLOW-LIST IDENTIFIERS (deny by default)
//    Table/column names and sort direction CANNOT be bound parameters — they
//    are part of the query structure. So they must be validated against a
//    fixed allow-list of known-good values. Never interpolate raw input here.
// =============================================================================

// The ONLY columns a client may sort by, mapped to real, trusted SQL identifiers.
// Anything not in this map is rejected — deny by default.
const USER_SORT_COLUMNS = {
  created_at: "created_at",
  email: "email",
  display_name: "display_name",
} as const;
type UserSortKey = keyof typeof USER_SORT_COLUMNS;

const ListUsersQuerySchema = z.object({
  // .catch() makes the default fail-closed if input is unexpected.
  sortBy: z.enum(["created_at", "email", "display_name"]).catch("created_at"),
  direction: z.enum(["ASC", "DESC"]).catch("DESC"),
  // Clamp pagination so injection-via-LIMIT and resource exhaustion are bounded.
  limit: z.coerce.number().int().min(1).max(100).catch(20),
  offset: z.coerce.number().int().min(0).max(100_000).catch(0),
});

export async function listUsers(rawQuery: unknown) {
  const q = ListUsersQuerySchema.parse(rawQuery);

  // Resolve the validated key to a trusted identifier via the allow-list.
  // `column` and `direction` are now constants we chose, NOT user strings.
  const column: string = USER_SORT_COLUMNS[q.sortBy as UserSortKey];
  const direction: "ASC" | "DESC" = q.direction;

  // The identifier and direction are safe constants; LIMIT/OFFSET are bound.
  const sql = `
    SELECT id, email, display_name, created_at
    FROM users
    ORDER BY ${column} ${direction}
    LIMIT $1 OFFSET $2
  `;
  const result = await pool.query(sql, [q.limit, q.offset]);
  return result.rows;
}

// =============================================================================
// 3. SAFE `LIKE` SEARCH
//    Parameterize the value (defeats injection) AND escape LIKE wildcards so
//    user-supplied % and _ don't change matching semantics.
// =============================================================================

function escapeLikePattern(input: string): string {
  // Escape the LIKE metacharacters; we declare ESCAPE '\' in the query.
  return input.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

export async function searchUsersByName(rawTerm: unknown) {
  const term = z.string().trim().min(1).max(80).parse(rawTerm);
  const pattern = `%${escapeLikePattern(term)}%`;

  const result = await pool.query(
    `SELECT id, email, display_name
     FROM users
     WHERE display_name ILIKE $1 ESCAPE '\\'
     LIMIT 50`,
    [pattern], // value is bound; wildcards are escaped
  );
  return result.rows;
}

// =============================================================================
// 4. SAFE ORM USE — Prisma
//    ORMs parameterize the queries THEY generate. They do NOT protect you if
//    you reach for a raw escape hatch with interpolated input.
// =============================================================================

// import { PrismaClient } from "@prisma/client";
// const prisma = new PrismaClient();

/**
 * SAFE: the builder API binds values for you.
 *
 *   await prisma.user.findUnique({ where: { email } });
 *   await prisma.user.findMany({
 *     where: { displayName: { contains: term } }, // bound, no raw SQL
 *     orderBy: { createdAt: "desc" },
 *     take: 20,
 *   });
 *
 * SAFE raw query — use the TAGGED-TEMPLATE form ($queryRaw), which sends a
 * prepared statement with bound parameters. The ${term} below is a PARAMETER,
 * not string interpolation, because Prisma intercepts the template:
 *
 *   await prisma.$queryRaw`SELECT id FROM users WHERE email = ${email}`;
 *
 * ❌ UNSAFE — DO NOT USE: $queryRawUnsafe / $executeRawUnsafe with a built
 *    string. This concatenates input into the query text:
 *
 *   await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`);
 *
 * If you must use $queryRawUnsafe, pass values as positional parameters:
 *
 *   await prisma.$queryRawUnsafe(
 *     "SELECT * FROM users WHERE email = $1", email,
 *   );
 */

// =============================================================================
// 5. NoSQL — MongoDB hardening
//    NoSQL injection abuses the fact that a JSON body can substitute QUERY
//    OPERATORS ($gt, $ne, $where) where the app expected a scalar. Defenses:
//      (a) Type the input — reject objects where you expect a string/number.
//      (b) Never enable server-side JS ($where / $function / mapReduce) on
//          input — that is code injection.
// =============================================================================

// import { MongoClient } from "mongodb";
// const mongo = new MongoClient(process.env.MONGO_URL!);
// const usersColl = mongo.db("app").collection("users");

/**
 * Input typing is the core NoSQL defense. z.string() rejects
 *   { "$ne": null }  /  { "$gt": "" }
 * because those are objects, not strings — so an attacker cannot turn an
 * equality check into an operator query that matches every document.
 */
const MongoLoginSchema = z.object({
  email: EmailSchema, // must be a string; objects are rejected
  // Never query on the password here — verify a hash separately. Shown to make
  // the typing boundary explicit.
});

export async function findMongoUserByEmail(
  // usersColl: import("mongodb").Collection,
  usersColl: { findOne: (filter: Record<string, unknown>) => Promise<unknown> },
  rawBody: unknown,
) {
  // Validation guarantees `email` is a primitive string. If a client sends
  // { "email": { "$gt": "" } } this throws and we fail closed.
  const { email } = MongoLoginSchema.parse(rawBody);

  // The filter value is a validated scalar; operator injection is not possible.
  return usersColl.findOne({ email });

  // ❌ NEVER: forwarding the raw body as a filter trusts client-controlled
  //    operators:   usersColl.findOne(rawBody)
  // ❌ NEVER: $where / $function with input — that evaluates attacker JS:
  //    usersColl.find({ $where: `this.email === '${email}'` })
}

// =============================================================================
// 6. EXAMPLE WIRING — Express handler (Fastify/Next route handlers mirror this)
//    Validation throws ZodError on bad input; we map it to a generic 400 and
//    NEVER leak DB error text to the client (information disclosure).
// =============================================================================

/**
 * import type { Request, Response } from "express";
 *
 * export async function listUsersHandler(req: Request, res: Response) {
 *   try {
 *     const users = await listUsers(req.query);
 *     return res.json({ users });
 *   } catch (err) {
 *     if (err instanceof z.ZodError) {
 *       // Generic, non-leaky message. Details stay server-side.
 *       return res.status(400).json({ error: "Invalid request parameters" });
 *     }
 *     // Log internally (without echoing payloads/secrets), respond generically.
 *     req.log?.error?.(err);
 *     return res.status(500).json({ error: "Internal server error" });
 *   }
 * }
 *
 * Next.js (app router):
 *   export async function GET(request: Request) {
 *     const url = new URL(request.url);
 *     const users = await listUsers(Object.fromEntries(url.searchParams));
 *     return Response.json({ users });
 *   }
 */

export { pool };
