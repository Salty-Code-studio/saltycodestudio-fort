/**
 * Pattern: Allow-list input validation at trust boundaries (node-ts)
 * Toolkit: saltycodestudio-fort  ·  Slug: input-validation
 *
 * Doctrine: defense-in-depth, secure-by-default, least privilege, fail-closed,
 * validate at trust boundaries, never trust client input, deny by default.
 *
 * What this file is: a runnable-in-context reference for validating untrusted
 * input with zod at the HTTP boundary, with framework adapters for Express,
 * Fastify, and Next.js (App Router route handlers). It is illustrative — read,
 * understand, adapt. It is NOT "unhackable"; it raises the bar. Pair it with
 * parameterized data access and output encoding (see the README's related
 * patterns). Maps to OWASP A03/A04, ASVS V5.
 *
 * Dependencies (peer):
 *   npm i zod
 *   // framework adapters use types from express / fastify / next as available;
 *   // each adapter is self-contained so unused ones can be deleted.
 *
 * Why zod (not hand-rolled checks or TS types):
 *   - TypeScript types are erased at runtime. `JSON.parse` returns `any`. Only a
 *     runtime parse actually constrains hostile input.
 *   - zod is "parse, don't validate": it RETURNS the typed, validated value, so
 *     the validated path becomes the only path you can use downstream.
 */

import { z, ZodError, type ZodTypeAny } from "zod";

/* ─────────────────────────────────────────────────────────────────────────
 * 1) Reusable, bounded primitives (allow-list building blocks)
 *
 * Every primitive sets an EXPLICIT upper bound. Unbounded strings/arrays/numbers
 * are a denial-of-service vector (OWASP A04 Insecure Design). Bounds are a
 * security control, not a nicety.
 * ──────────────────────────────────────────────────────────────────────── */

/** Hard caps applied across schemas. Tune per endpoint; never leave unbounded. */
export const LIMITS = {
  SHORT_STR: 200, // names, titles, single-line fields
  TEXT: 5_000, // free-text bodies (comments, descriptions)
  ARRAY_MAX: 100, // max elements in any client-supplied list
  PAGE_SIZE_MAX: 100, // max rows a client may request per page
} as const;

/**
 * A bounded, trimmed, Unicode-normalized (NFC) string.
 * Normalizing as part of validation means downstream comparisons/uniqueness
 * checks see canonical values (e.g. visually identical strings compare equal).
 */
const boundedString = (max: number, min = 1) =>
  z
    .string()
    .transform((s) => s.normalize("NFC").trim())
    .pipe(z.string().min(min).max(max));

/** Email: lowercase + trim + NFC, then format-validate. Normalize before trust. */
export const Email = z
  .string()
  .max(254) // RFC 5321 practical maximum; bound BEFORE expensive checks
  .transform((s) => s.normalize("NFC").trim().toLowerCase())
  .pipe(z.string().email());

/**
 * A safe integer in a closed range, coerced from a string when needed.
 * Query/path params arrive as strings; we coerce DELIBERATELY and with bounds.
 * Unbounded coercion (`z.coerce.number()` alone) would accept 9_999_999_999.
 */
export const boundedInt = (minVal: number, maxVal: number) =>
  z.coerce // coerce: query strings -> number, intentionally
    .number()
    .int()
    .min(minVal)
    .max(maxVal);

/**
 * Strict UUID. Prefer typed IDs over free strings so an attacker cannot smuggle
 * operators/paths through an "id" field. (Authorization — "does this user own
 * this object?" — is a SEPARATE control; see the `authorization` pattern.)
 */
export const Uuid = z.string().uuid();

/* ─────────────────────────────────────────────────────────────────────────
 * 2) Example endpoint schemas (allow-list, strip/strict, size-limited)
 *
 * `.strict()` REJECTS unknown keys (an unexpected key signals a bug/attack).
 * The default `z.object` STRIPS unknown keys. Both kill mass assignment because
 * client-controlled fields like `role`/`isAdmin` never reach your model.
 * NEVER use `.passthrough()` on a trust boundary.
 * ──────────────────────────────────────────────────────────────────────── */

/** Body for creating a user. Note what is ABSENT: no `role`, no `isVerified`. */
export const CreateUserBody = z
  .object({
    email: Email,
    displayName: boundedString(LIMITS.SHORT_STR),
    // enum = allow-list of exactly the permitted values; anything else -> reject
    locale: z.enum(["en", "nl", "pap"]).default("en"),
  })
  .strict(); // reject unknown keys (e.g. an injected "role":"admin")
export type CreateUserBody = z.infer<typeof CreateUserBody>;

/** Body for creating an order line. Quantity is a bounded positive integer. */
export const CreateOrderBody = z
  .object({
    productId: Uuid,
    quantity: z.number().int().min(1).max(1_000), // reject "-1", 0, 1e9, "abc"
    note: boundedString(LIMITS.TEXT).optional(),
    tags: z.array(boundedString(40)).max(LIMITS.ARRAY_MAX).default([]),
  })
  .strict();
export type CreateOrderBody = z.infer<typeof CreateOrderBody>;

/** Pagination query. Strings in, bounded numbers out. Caps page size (anti-DoS). */
export const ListQuery = z
  .object({
    page: boundedInt(1, 10_000).default(1),
    pageSize: boundedInt(1, LIMITS.PAGE_SIZE_MAX).default(20),
    sort: z.enum(["createdAt", "-createdAt", "name", "-name"]).default("-createdAt"),
  })
  .strict();
export type ListQuery = z.infer<typeof ListQuery>;

/** Route params. IDs are validated, never trusted as-is. */
export const IdParam = z.object({ id: Uuid }).strict();
export type IdParam = z.infer<typeof IdParam>;

/* ─────────────────────────────────────────────────────────────────────────
 * 3) Fail-closed parse helper + safe error shaping
 *
 * - On success: return the typed value (parse, don't validate).
 * - On failure: throw a typed error carrying ONLY field paths + codes — never
 *   the raw rejected value or a stack trace. We do not leak internals.
 * ──────────────────────────────────────────────────────────────────────── */

export class ValidationError extends Error {
  public readonly status = 400;
  /** Safe, client-facing issues: { path, code, message } — no raw input echoed. */
  public readonly issues: Array<{ path: string; code: string; message: string }>;
  constructor(err: ZodError) {
    super("Invalid input");
    this.name = "ValidationError";
    this.issues = err.issues.map((i) => ({
      path: i.path.join("."),
      code: i.code,
      // zod messages describe the constraint ("Expected number, received string"),
      // not the offending value — safe to surface.
      message: i.message,
    }));
  }
}

/**
 * Parse `data` through `schema`, failing closed. Returns the typed result or
 * throws ValidationError. Use the RETURN value downstream — never the raw input.
 */
export function parseOrThrow<S extends ZodTypeAny>(schema: S, data: unknown): z.infer<S> {
  const result = schema.safeParse(data);
  if (!result.success) throw new ValidationError(result.error);
  return result.data;
}

/* ─────────────────────────────────────────────────────────────────────────
 * 4) Express adapter
 *
 * - Body size limit is set on the JSON parser (defense-in-depth — also set it at
 *   the reverse proxy; the parser must not be the only gate).
 * - A single middleware factory validates body/query/params so it is impossible
 *   to forget validation on a new route (centralized = secure-by-default).
 * ──────────────────────────────────────────────────────────────────────── */

// --- Express usage (pseudo-wired; types kept loose to avoid a hard dep) ---
//
// import express, { type Request, type Response, type NextFunction } from "express";
// const app = express();
//
// // Explicit, SMALL body-size limit. Reject oversized payloads before parsing.
// app.use(express.json({ limit: "100kb" }));
//
// app.post(
//   "/users",
//   validate({ body: CreateUserBody }),
//   (req: Request, res: Response) => {
//     // SAFE: req.validated.body is typed & validated. NEVER touch req.body here.
//     const input = (req as ValidatedRequest).validated.body as CreateUserBody;
//     // ... pass `input` to your service. DB access must be parameterized.
//     res.status(201).json({ ok: true });
//   },
// );
//
// // Centralized fail-closed error handler.
// app.use((err: unknown, _req, res: Response, next: NextFunction) => {
//   if (err instanceof ValidationError) {
//     return res.status(err.status).json({ error: "validation_failed", issues: err.issues });
//   }
//   next(err);
// });

/** Minimal structural types so this file compiles without importing express. */
type ReqLike = { body?: unknown; query?: unknown; params?: unknown };
type ValidatedRequest = ReqLike & {
  validated: { body?: unknown; query?: unknown; params?: unknown };
};

export interface ValidateSchemas {
  body?: ZodTypeAny;
  query?: ZodTypeAny;
  params?: ZodTypeAny;
}

/**
 * Express middleware factory. Validates whichever parts are supplied, attaches
 * the typed results to `req.validated`, and fails closed via `next(err)`.
 */
export function validate(schemas: ValidateSchemas) {
  return (req: ReqLike, _res: unknown, next: (err?: unknown) => void): void => {
    try {
      const validated: ValidatedRequest["validated"] = {};
      if (schemas.body) validated.body = parseOrThrow(schemas.body, req.body);
      if (schemas.query) validated.query = parseOrThrow(schemas.query, req.query);
      if (schemas.params) validated.params = parseOrThrow(schemas.params, req.params);
      (req as ValidatedRequest).validated = validated;
      next();
    } catch (err) {
      next(err); // fail closed: error path denies; never falls through to handler
    }
  };
}

/* ─────────────────────────────────────────────────────────────────────────
 * 5) Fastify adapter
 *
 * Fastify supports JSON Schema natively; with `fastify-type-provider-zod` you can
 * register zod schemas directly. Here we show the dependency-free approach: a
 * preHandler + an explicit bodyLimit (anti-DoS).
 * ──────────────────────────────────────────────────────────────────────── */

// import Fastify from "fastify";
// const fastify = Fastify({
//   bodyLimit: 100 * 1024, // 100 KB hard cap before the body is even read fully
// });
//
// fastify.post("/orders", {
//   preHandler: async (req, reply) => {
//     try {
//       // Attach typed result to the request for the handler to use.
//       (req as any).validatedBody = parseOrThrow(CreateOrderBody, req.body);
//     } catch (err) {
//       if (err instanceof ValidationError) {
//         return reply.status(err.status).send({ error: "validation_failed", issues: err.issues });
//       }
//       throw err; // unknown error -> let Fastify's error handler deny (fail closed)
//     }
//   },
//   handler: async (req, reply) => {
//     const input = (req as any).validatedBody as CreateOrderBody; // typed & safe
//     return reply.status(201).send({ ok: true });
//   },
// });

/* ─────────────────────────────────────────────────────────────────────────
 * 6) Next.js App Router adapter (route handler / Server Action)
 *
 * Server components/actions run on the server — the trust boundary. Validate the
 * request body here regardless of any client-side checks (never trust client).
 * ──────────────────────────────────────────────────────────────────────── */

/**
 * Drop-in for `app/api/users/route.ts`:
 *
 *   import { NextResponse } from "next/server";
 *   import { CreateUserBody, parseOrThrow, ValidationError } from "...";
 *
 *   export async function POST(req: Request) {
 *     return handleCreateUser(req);
 *   }
 */
export async function handleCreateUser(req: Request): Promise<Response> {
  // 1) Bound the body BEFORE parsing JSON: reject oversized payloads (anti-DoS).
  //    Trust neither Content-Length (spoofable) nor the runtime's default limit.
  const MAX_BYTES = 100 * 1024; // 100 KB
  const raw = await readJsonBounded(req, MAX_BYTES);
  if (raw === TOO_LARGE) {
    return jsonResponse(413, { error: "payload_too_large", maxBytes: MAX_BYTES });
  }
  if (raw === BAD_JSON) {
    return jsonResponse(400, { error: "invalid_json" });
  }

  // 2) Allow-list parse. Fail closed on any error.
  try {
    const input: CreateUserBody = parseOrThrow(CreateUserBody, raw);
    // 3) Use ONLY the validated `input` downstream. DB writes must be
    //    parameterized; authorization is enforced separately.
    void input;
    return jsonResponse(201, { ok: true });
  } catch (err) {
    if (err instanceof ValidationError) {
      return jsonResponse(err.status, { error: "validation_failed", issues: err.issues });
    }
    // Unknown error: deny, log server-side (omitted here), never leak details.
    return jsonResponse(500, { error: "internal_error" });
  }
}

/** Sentinels so callers can branch without exceptions for expected outcomes. */
const TOO_LARGE = Symbol("too_large");
const BAD_JSON = Symbol("bad_json");

/**
 * Read a request body as JSON, enforcing a hard byte cap by streaming. We never
 * buffer more than MAX_BYTES, so a hostile huge body cannot exhaust memory even
 * if Content-Length lies. (Web Streams API — available in Next.js / edge / Node.)
 */
async function readJsonBounded(
  req: Request,
  maxBytes: number,
): Promise<unknown | typeof TOO_LARGE | typeof BAD_JSON> {
  if (!req.body) return BAD_JSON;
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  // Fail closed on overrun: stop reading and reject, do not keep buffering.
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return TOO_LARGE;
      }
      chunks.push(value);
    }
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(concat(chunks));
    return JSON.parse(text);
  } catch {
    return BAD_JSON;
  }
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const len = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

/* ─────────────────────────────────────────────────────────────────────────
 * 7) Note on prototype pollution
 *
 * `.strict()` rejects unknown keys, and we ALWAYS use the parsed object (never
 * merge the raw body into another object). That combination denies the classic
 * `{"__proto__": {...}}` / `{"constructor": {...}}` pollution path at the
 * boundary. If you must merge objects elsewhere, use a null-prototype target and
 * skip `__proto__`/`prototype`/`constructor` keys.
 * ──────────────────────────────────────────────────────────────────────── */

export { z };
