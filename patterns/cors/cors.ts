/**
 * cors.ts — Hardened CORS for Node/TypeScript (Express, Fastify, Next.js).
 *
 * Part of saltycodestudio-fort. See ./README.md for the full threat model.
 *
 * Security philosophy (see ../../PRINCIPLES.md):
 *   - Deny by default: no allowlist match => no CORS allow headers => the
 *     browser's Same-Origin Policy blocks the cross-origin read. Fail closed.
 *   - Least privilege: only the exact origins, methods, and headers you need.
 *   - Never trust client input: the request `Origin` header is attacker-
 *     controllable. We only ever use it to LOOK UP an entry in our own allowlist;
 *     we never reflect it back to construct the response value. The value we send
 *     is the matched entry FROM OUR LIST.
 *   - Validate at the trust boundary (Internet -> app).
 *
 * What this does NOT do (by design):
 *   - It is not authentication, authorization, CSRF protection, or rate limiting.
 *     CORS is a *browser* policy enforced by the browser; non-browser clients
 *     (curl, server-to-server) ignore it entirely. Keep authn/authz on every
 *     request regardless. (OWASP A01:2021 — Broken Access Control.)
 *
 * Reference: OWASP A05:2021 Security Misconfiguration; OWASP API Security Top 10;
 * WHATWG Fetch CORS protocol; MDN CORS.
 *
 * No external dependencies are required. Express/Fastify/Next types are only used
 * for the adapters; the core (`evaluateCors`) is framework-agnostic and testable.
 */

/* ============================================================================
 * 1. Configuration
 * ========================================================================== */

export interface CorsConfig {
  /**
   * Exact, full origins to allow: `scheme://host[:port]`, no path, no trailing
   * slash. Compared by EXACT string equality — never substring/suffix/regex.
   * Example: "https://app.example.com", "https://admin.example.com".
   */
  allowedOrigins: ReadonlySet<string>;

  /** HTTP methods this API supports cross-origin. Least privilege — list only what you use. */
  allowedMethods: readonly string[];

  /**
   * Request headers a cross-origin client may send. Named explicitly; never "*".
   * (When credentials are enabled, "*" is not even honored by browsers, so naming
   * headers is both safer and required.)
   */
  allowedHeaders: readonly string[];

  /** Response headers JS on the calling page may read. Optional; default none. */
  exposedHeaders?: readonly string[];

  /**
   * Whether cross-origin requests may include credentials (cookies, HTTP auth,
   * client certs). Enable ONLY when genuinely needed. When true we send a single
   * concrete origin — NEVER "*". Default false (least privilege).
   */
  allowCredentials: boolean;

  /** Seconds a browser may cache the preflight result. Keep modest so policy changes propagate. */
  maxAgeSeconds: number;
}

/** A small, structural view of an incoming request — keeps the core framework-agnostic. */
export interface CorsRequestView {
  method: string;
  /** The raw `Origin` request header, or null/undefined if absent. */
  origin: string | null | undefined;
  /** The `Access-Control-Request-Headers` preflight header, if present (informational only). */
  requestHeaders?: string | null;
}

/** The decision the core produces; adapters apply it to their framework's response. */
export interface CorsDecision {
  /** True if the request `Origin` exactly matched an allowlisted origin. */
  originAllowed: boolean;
  /** True if this is a CORS preflight (OPTIONS + Origin + Access-Control-Request-Method). */
  isPreflight: boolean;
  /** Headers to set on the response. Only safe values; never a reflected arbitrary origin. */
  headers: Record<string, string>;
  /** Suggested status for a preflight response (204). Undefined for non-preflight. */
  preflightStatus?: number;
}

/**
 * Build a CorsConfig from environment variables. Driving the allowlist from config
 * (not code) keeps prod/staging/dev distinct and keeps localhost out of production.
 *
 * Env:
 *   CORS_ALLOWED_ORIGINS   comma-separated exact origins (required for cross-origin use)
 *   CORS_ALLOWED_METHODS   comma-separated; default "GET,POST,PUT,PATCH,DELETE,OPTIONS"
 *   CORS_ALLOWED_HEADERS   comma-separated; default "Content-Type,Authorization"
 *   CORS_EXPOSED_HEADERS   comma-separated; default none
 *   CORS_ALLOW_CREDENTIALS "true" to enable; default false
 *   CORS_MAX_AGE_SECONDS   integer; default 600
 *
 * No secrets are involved here — origins are not secrets — but we still source them
 * from config so they are deploy-specific and reviewable.
 */
export function corsConfigFromEnv(env: NodeJS.ProcessEnv = process.env): CorsConfig {
  const parseList = (raw: string | undefined): string[] =>
    (raw ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  const rawOrigins = parseList(env.CORS_ALLOWED_ORIGINS);

  // Validate each configured origin is a well-formed absolute origin with no path.
  // Misconfigured entries (trailing slash, path, "*", "null") are rejected loudly
  // at startup rather than silently widening the policy. Fail closed.
  const allowedOrigins = new Set<string>();
  for (const o of rawOrigins) {
    const normalized = normalizeConfiguredOrigin(o);
    if (normalized) allowedOrigins.add(normalized);
    else
      throw new Error(
        `Invalid CORS origin in CORS_ALLOWED_ORIGINS: ${JSON.stringify(o)}. ` +
          `Expected an exact origin like "https://app.example.com" (scheme://host[:port], no path, no "*", no "null").`,
      );
  }

  const allowCredentials = (env.CORS_ALLOW_CREDENTIALS ?? "").toLowerCase() === "true";

  // Hard invariant: credentials must never be combined with a wildcard policy.
  // We never emit "*" anyway, but if someone misconfigures an empty allowlist with
  // credentials enabled, surface it now rather than at request time.
  if (allowCredentials && allowedOrigins.size === 0) {
    throw new Error(
      "CORS_ALLOW_CREDENTIALS=true requires a non-empty CORS_ALLOWED_ORIGINS allowlist. " +
        "Credentialed CORS must name concrete origins; '*' with credentials is forbidden.",
    );
  }

  const methods = parseList(env.CORS_ALLOWED_METHODS);
  const headers = parseList(env.CORS_ALLOWED_HEADERS);

  return {
    allowedOrigins,
    allowedMethods: methods.length ? methods : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: headers.length ? headers : ["Content-Type", "Authorization"],
    exposedHeaders: parseList(env.CORS_EXPOSED_HEADERS),
    allowCredentials,
    maxAgeSeconds: clampInt(env.CORS_MAX_AGE_SECONDS, 600, 0, 86_400),
  };
}

/**
 * Validate/normalize a CONFIGURED origin string (from our own config, not the request).
 * Returns the canonical origin (scheme://host[:port]) or null if invalid.
 * Rejects "*", "null", paths, trailing slashes, and non-http(s) schemes.
 */
function normalizeConfiguredOrigin(value: string): string | null {
  if (value === "*" || value.toLowerCase() === "null") return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  // An origin has no path/query/hash. The browser sends exactly `scheme://host[:port]`.
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "") return null;
  return url.origin; // URL.origin is the canonical scheme://host[:port], lowercased host.
}

function clampInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number.parseInt(raw ?? "", 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

/* ============================================================================
 * 2. Framework-agnostic core — the security decision lives here.
 * ========================================================================== */

/**
 * Evaluate CORS for a request and return the headers/decision to apply.
 *
 * The ONLY place an origin string is trusted is the exact-equality lookup against
 * `config.allowedOrigins`. The value written to `Access-Control-Allow-Origin` is
 * the request origin ONLY AFTER it has been confirmed to be a member of our own
 * allowlist — i.e. we are echoing a value we already vouch for, not reflecting
 * arbitrary input.
 */
export function evaluateCors(req: CorsRequestView, config: CorsConfig): CorsDecision {
  const headers: Record<string, string> = {};

  // `Origin` is client-controlled. Treat as untrusted. Absent Origin => same-origin
  // or non-CORS request; emit no allow headers (nothing to allow). Deny by default.
  const origin = typeof req.origin === "string" ? req.origin : null;

  // Exact-equality membership test. No endsWith/startsWith/includes/regex.
  // Explicitly never match the literal "null" (sandboxed/opaque origins).
  const originAllowed =
    origin !== null && origin.toLowerCase() !== "null" && config.allowedOrigins.has(origin);

  const isPreflight =
    req.method.toUpperCase() === "OPTIONS" &&
    origin !== null &&
    // A real preflight always carries Access-Control-Request-Method; we infer it
    // from the presence of the request-headers signal or the method header at the
    // adapter layer. Adapters that have the header set it; here we treat OPTIONS +
    // allowed origin as preflight-eligible.
    true;

  if (!originAllowed) {
    // Fail closed: no Access-Control-Allow-Origin at all. The browser SOP blocks
    // the cross-origin read. We still let the underlying request run for non-browser
    // clients — CORS is not access control — but we expose nothing cross-origin.
    return {
      originAllowed: false,
      isPreflight: req.method.toUpperCase() === "OPTIONS" && origin !== null,
      headers,
      preflightStatus: req.method.toUpperCase() === "OPTIONS" ? 204 : undefined,
    };
  }

  // Safe to echo: `origin` is a confirmed member of our allowlist.
  headers["Access-Control-Allow-Origin"] = origin as string;

  // Because the allow-origin value depends on the request's Origin, caches MUST
  // vary on it, or a shared cache could serve origin A's policy to origin B.
  headers["Vary"] = "Origin";

  if (config.allowCredentials) {
    // Only ever set with a single concrete origin (set above) — NEVER with "*".
    headers["Access-Control-Allow-Credentials"] = "true";
  }

  if (config.exposedHeaders && config.exposedHeaders.length > 0) {
    headers["Access-Control-Expose-Headers"] = config.exposedHeaders.join(", ");
  }

  if (isPreflight) {
    // Preflight response: advertise exactly the methods and headers we support.
    headers["Access-Control-Allow-Methods"] = config.allowedMethods.join(", ");
    headers["Access-Control-Allow-Headers"] = config.allowedHeaders.join(", ");
    headers["Access-Control-Max-Age"] = String(config.maxAgeSeconds);
    return { originAllowed: true, isPreflight: true, headers, preflightStatus: 204 };
  }

  return { originAllowed: true, isPreflight: false, headers };
}

/* ============================================================================
 * 3. Express adapter
 * ========================================================================== */
/*
 * Usage:
 *   import express from "express";
 *   import { corsConfigFromEnv, expressCors } from "./cors";
 *
 *   const app = express();
 *   app.use(expressCors(corsConfigFromEnv())); // first, before routes
 *
 * Types are declared structurally so this file compiles without @types/express.
 */
interface ExpressReqLike {
  method: string;
  headers: Record<string, string | string[] | undefined>;
}
interface ExpressResLike {
  setHeader(name: string, value: string): void;
  status(code: number): ExpressResLike;
  end(): void;
}
type ExpressNext = (err?: unknown) => void;

export function expressCors(config: CorsConfig) {
  return function corsMiddleware(req: ExpressReqLike, res: ExpressResLike, next: ExpressNext): void {
    const headerVal = (h: string | string[] | undefined): string | null =>
      Array.isArray(h) ? (h[0] ?? null) : (h ?? null);

    const decision = evaluateCors(
      {
        method: req.method,
        origin: headerVal(req.headers["origin"]),
        requestHeaders: headerVal(req.headers["access-control-request-headers"]),
      },
      config,
    );

    for (const [name, value] of Object.entries(decision.headers)) {
      res.setHeader(name, value);
    }

    // Short-circuit preflight: never falls through to route handlers or auth.
    // Browsers send preflight without credentials and expect a header-bearing 2xx.
    if (req.method.toUpperCase() === "OPTIONS") {
      res.status(decision.preflightStatus ?? 204).end();
      return;
    }

    next();
  };
}

/* ============================================================================
 * 4. Fastify adapter (onRequest hook)
 * ========================================================================== */
/*
 * Usage:
 *   import Fastify from "fastify";
 *   import { corsConfigFromEnv, registerFastifyCors } from "./cors";
 *
 *   const app = Fastify();
 *   registerFastifyCors(app, corsConfigFromEnv());
 */
interface FastifyReqLike {
  method: string;
  headers: Record<string, string | string[] | undefined>;
}
interface FastifyReplyLike {
  header(name: string, value: string): FastifyReplyLike;
  code(statusCode: number): FastifyReplyLike;
  send(payload?: unknown): FastifyReplyLike;
}
interface FastifyInstanceLike {
  addHook(
    name: "onRequest",
    hook: (req: FastifyReqLike, reply: FastifyReplyLike, done: (err?: unknown) => void) => void,
  ): void;
}

export function registerFastifyCors(app: FastifyInstanceLike, config: CorsConfig): void {
  app.addHook("onRequest", (req, reply, done) => {
    const headerVal = (h: string | string[] | undefined): string | null =>
      Array.isArray(h) ? (h[0] ?? null) : (h ?? null);

    const decision = evaluateCors(
      {
        method: req.method,
        origin: headerVal(req.headers["origin"]),
        requestHeaders: headerVal(req.headers["access-control-request-headers"]),
      },
      config,
    );

    for (const [name, value] of Object.entries(decision.headers)) {
      reply.header(name, value);
    }

    if (req.method.toUpperCase() === "OPTIONS") {
      // End the preflight here; do not continue to route/auth handlers.
      reply.code(decision.preflightStatus ?? 204).send();
      return; // do NOT call done(): the reply is already sent.
    }

    done();
  });
}

/* ============================================================================
 * 5. Next.js adapter (App Router)
 * ========================================================================== */
/*
 * Two ways to use this in Next.js (App Router). Both rely on the Web `Request`/
 * `Response` (Fetch) API, so no Next-specific types are needed here.
 *
 * (a) Per-route handler — wrap your handler and also export OPTIONS:
 *
 *     // app/api/items/route.ts
 *     import { corsConfigFromEnv, withNextCors, preflightResponse } from "@/lib/cors";
 *     const cors = corsConfigFromEnv();
 *     export const OPTIONS = (req: Request) => preflightResponse(req, cors);
 *     export const GET = withNextCors(cors, async (_req) =>
 *       Response.json({ items: [] }),
 *     );
 *
 * (b) Middleware (edge) — apply headers globally:
 *
 *     // middleware.ts
 *     import { corsConfigFromEnv, applyNextCorsToMiddleware } from "@/lib/cors";
 *     const cors = corsConfigFromEnv();
 *     export function middleware(req: Request) {
 *       const pre = applyNextCorsToMiddleware(req, cors);
 *       if (pre) return pre; // short-circuit preflight
 *       // ...your middleware...; remember to also copy CORS headers onto the
 *       // forwarded NextResponse if you handle the request there.
 *     }
 */

function decisionFromWebRequest(req: Request, config: CorsConfig): CorsDecision {
  return evaluateCors(
    {
      method: req.method,
      origin: req.headers.get("origin"),
      requestHeaders: req.headers.get("access-control-request-headers"),
    },
    config,
  );
}

/** Build a preflight `Response` (204 + CORS headers) for a Next.js `OPTIONS` export. */
export function preflightResponse(req: Request, config: CorsConfig): Response {
  const decision = decisionFromWebRequest(req, config);
  return new Response(null, {
    status: decision.preflightStatus ?? 204,
    headers: new Headers(decision.headers),
  });
}

/** Wrap a Next.js App Router route handler so the response carries CORS headers. */
export function withNextCors<TCtx = unknown>(
  config: CorsConfig,
  handler: (req: Request, ctx: TCtx) => Promise<Response> | Response,
): (req: Request, ctx: TCtx) => Promise<Response> {
  return async (req: Request, ctx: TCtx): Promise<Response> => {
    const decision = decisionFromWebRequest(req, config);

    // Handle preflight here so it never reaches business logic / auth.
    if (req.method.toUpperCase() === "OPTIONS") {
      return new Response(null, {
        status: decision.preflightStatus ?? 204,
        headers: new Headers(decision.headers),
      });
    }

    const res = await handler(req, ctx);
    // Copy CORS headers onto the real response (only safe, allowlist-derived values).
    for (const [name, value] of Object.entries(decision.headers)) {
      res.headers.set(name, value);
    }
    return res;
  };
}

/**
 * For use inside a Next.js `middleware.ts`. Returns a preflight Response to
 * short-circuit, or null to continue. When continuing, you are responsible for
 * copying the CORS headers onto your forwarded response (see usage note above);
 * `evaluateCors` is exported so you can re-derive them.
 */
export function applyNextCorsToMiddleware(req: Request, config: CorsConfig): Response | null {
  if (req.method.toUpperCase() === "OPTIONS") {
    return preflightResponse(req, config);
  }
  return null;
}
