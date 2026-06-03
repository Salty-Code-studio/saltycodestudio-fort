/**
 * csrf-protection.ts — Hardened CSRF defense for cookie-based auth (node-ts).
 *
 * Usable in Express, Fastify (via a thin adapter), and Next.js route handlers.
 * Implements OWASP-recommended controls, layered (defense-in-depth):
 *
 *   Layer 1  SameSite + Secure + HttpOnly cookie attributes (browser-enforced)
 *   Layer 2  Signed double-submit token  (HMAC-bound; stateless)  OR
 *            Synchronizer token           (server-stored; stateful)
 *   Layer 3  Origin / Referer allowlist verification (fail-closed)
 *
 * Security philosophy applied here:
 *   - secure-by-default: cookies default to HttpOnly+Secure+SameSite=Lax, __Host- prefix.
 *   - never trust client input: every token is verified server-side, constant-time.
 *   - fail-closed: missing/malformed token or disallowed Origin => reject.
 *   - least privilege: GET/HEAD/OPTIONS are treated as safe and require no token.
 *   - no secrets in code: the HMAC secret is read from the environment.
 *
 * Ref: OWASP CSRF Prevention Cheat Sheet
 *      https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
 *
 * Standard library only (Node's `crypto`). No third-party deps required.
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/**
 * The HMAC secret used to sign double-submit tokens. NEVER hardcode this.
 * Load from a secrets manager / environment. Fail-closed at startup if absent.
 */
function getCsrfSecret(): Buffer {
  const secret = process.env.CSRF_SECRET;
  if (!secret || secret.length < 32) {
    // fail-closed: refuse to start with a weak/absent secret.
    throw new Error(
      "CSRF_SECRET env var is required and must be >= 32 chars. " +
        "Generate one with: node -e \"console.log(require('crypto').randomBytes(32).toString('base64url'))\""
    );
  }
  return Buffer.from(secret, "utf8");
}

/**
 * Trusted origins allowed to make state-changing requests.
 * Deny-by-default: anything not in this allowlist is rejected.
 * Drive this from config/env in real deployments.
 */
const ALLOWED_ORIGINS: ReadonlySet<string> = new Set(
  (process.env.CSRF_ALLOWED_ORIGINS ?? "https://app.example.com")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean)
);

/** HTTP methods that are read-only / "safe" and never require a CSRF token. */
const SAFE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * Cookie name. The `__Host-` prefix is a browser-enforced lock: the cookie is
 * only accepted if it is Secure, has Path=/, and has NO Domain attribute — which
 * prevents a sibling subdomain from overwriting it (closes the double-submit
 * cookie-injection gap). OWASP-recommended for CSRF cookies.
 */
const CSRF_COOKIE_NAME = "__Host-csrf";

/** Header the client echoes the token back in (double-submit). */
export const CSRF_HEADER_NAME = "x-csrf-token";

/** Token lifetime in seconds (the signed token carries its own expiry). */
const TOKEN_TTL_SECONDS = 60 * 60 * 8; // 8h

// ---------------------------------------------------------------------------
// Constant-time helpers
// ---------------------------------------------------------------------------

/**
 * Constant-time string comparison. Avoids timing side channels that could let
 * an attacker discover a token byte-by-byte. (OWASP: compare tokens safely.)
 */
function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  // timingSafeEqual throws on length mismatch; length itself is not secret here,
  // but we still avoid an early-return branch by padding to equal length.
  if (ab.length !== bb.length) {
    // Compare against itself to spend ~equal time, then return false.
    timingSafeEqual(ab, ab);
    return false;
  }
  return timingSafeEqual(ab, bb);
}

// ---------------------------------------------------------------------------
// Signed double-submit token (stateless)
// ---------------------------------------------------------------------------

/**
 * Token format:  <random>.<expiryEpochSeconds>.<base64url(HMAC(secret, "<random>.<expiry>.<sessionId>"))>
 *
 * Binding the HMAC to the session id is what hardens the double-submit pattern:
 * a cookie-injecting attacker who does not know the victim's session id (and the
 * server secret) cannot forge a valid token. (OWASP: signed double-submit.)
 */
function sign(payload: string): string {
  return createHmac("sha256", getCsrfSecret()).update(payload).digest("base64url");
}

/**
 * Mint a fresh CSRF token bound to the given session id.
 * @param sessionId stable, server-known session identifier (NOT the raw cookie).
 */
export function issueCsrfToken(sessionId: string): string {
  if (!sessionId) throw new Error("issueCsrfToken: sessionId is required");
  const random = randomBytes(32).toString("base64url"); // 256 bits of entropy
  const expiry = Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS;
  const payload = `${random}.${expiry}.${sessionId}`;
  const mac = sign(payload);
  return `${random}.${expiry}.${mac}`;
}

/**
 * Verify a CSRF token against the session it must be bound to.
 * Fail-closed on every error path. Returns a boolean; never throws on bad input.
 */
export function verifyCsrfToken(token: string | undefined | null, sessionId: string): boolean {
  if (!token || !sessionId) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [random, expiryStr, mac] = parts;

  const expiry = Number.parseInt(expiryStr, 10);
  if (!Number.isFinite(expiry)) return false;
  if (Math.floor(Date.now() / 1000) > expiry) return false; // expired => reject

  // Recompute the MAC over the canonical payload (incl. session binding) and
  // compare in constant time. Never trust the MAC the client sent verbatim.
  const expectedMac = sign(`${random}.${expiry}.${sessionId}`);
  return constantTimeEqual(mac, expectedMac);
}

// ---------------------------------------------------------------------------
// Secure cookie helpers
// ---------------------------------------------------------------------------

export interface CsrfCookieOptions {
  /** Override SameSite. Default "Lax" (OWASP baseline). Use "Strict" if UX allows. */
  sameSite?: "Lax" | "Strict";
}

/**
 * Build a hardened Set-Cookie header value for the CSRF token cookie.
 * Note: this cookie is intentionally NOT HttpOnly when used in the double-submit
 * model, because the SPA must read it to echo it back in the header. The auth/
 * session cookie, by contrast, MUST remain HttpOnly (see buildSessionCookie).
 *
 * `__Host-` prefix forces Secure + Path=/ + no Domain (browser-enforced).
 */
export function buildCsrfSetCookie(token: string, opts: CsrfCookieOptions = {}): string {
  const sameSite = opts.sameSite ?? "Lax";
  return [
    `${CSRF_COOKIE_NAME}=${token}`,
    "Path=/",
    "Secure", // HTTPS-only; required by __Host- prefix
    `SameSite=${sameSite}`,
    `Max-Age=${TOKEN_TTL_SECONDS}`,
    // deliberately NOT HttpOnly: client JS reads it for the double-submit header.
  ].join("; ");
}

/**
 * Reference: how the *auth/session* cookie should be set. This is the cookie that
 * carries ambient authority — it MUST be HttpOnly + Secure + SameSite, which is
 * CSRF Layer 1. Shown for completeness; your auth/session library sets this.
 */
export function buildSessionSetCookie(name: string, value: string): string {
  return [
    `__Host-${name}=${value}`,
    "Path=/",
    "Secure",
    "HttpOnly", // not readable by JS — mitigates token theft via XSS
    "SameSite=Lax", // Layer 1: withhold on cross-site POST/subresource requests
    `Max-Age=${TOKEN_TTL_SECONDS}`,
  ].join("; ");
}

// ---------------------------------------------------------------------------
// Origin / Referer verification (Layer 3)
// ---------------------------------------------------------------------------

/**
 * Verify the request origin against the allowlist. Returns true only if the
 * Origin (or, as fallback, the Referer's origin) is explicitly trusted.
 *
 * Policy (fail-closed): if neither header is present on a state-changing request,
 * we reject. The browser sets Origin on CORS/POST requests and it cannot be
 * spoofed by page JS cross-site. (OWASP: verifying origin with standard headers.)
 */
export function isAllowedOrigin(origin?: string | null, referer?: string | null): boolean {
  const candidate = origin ?? originOf(referer);
  if (!candidate) return false; // fail-closed: no verifiable origin
  return ALLOWED_ORIGINS.has(candidate);
}

function originOf(url?: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Framework-agnostic core guard
// ---------------------------------------------------------------------------

export interface CsrfRequestView {
  method: string;
  /** Token from the request (header preferred, then body field). */
  submittedToken: string | null;
  /** Token value from the double-submit cookie (must match submittedToken). */
  cookieToken: string | null;
  /** Server-known session id the token must be bound to. */
  sessionId: string | null;
  origin: string | null;
  referer: string | null;
}

export type CsrfResult =
  | { ok: true }
  | { ok: false; status: 403; reason: string };

/**
 * The single source of truth for "is this state-changing request CSRF-safe?".
 * All adapters (Express/Fastify/Next) funnel into this. Deny-by-default.
 */
export function checkCsrf(req: CsrfRequestView): CsrfResult {
  // Least privilege: safe (read-only) methods need no CSRF token.
  if (SAFE_METHODS.has(req.method.toUpperCase())) return { ok: true };

  // Layer 3: Origin/Referer must be on the allowlist (cheap, fail-closed).
  if (!isAllowedOrigin(req.origin, req.referer)) {
    return { ok: false, status: 403, reason: "origin_not_allowed" };
  }

  // Require a session to bind the token to. No session => no cookie auth =>
  // reject here for safety (a bearer-only route should not reach this guard).
  if (!req.sessionId) {
    return { ok: false, status: 403, reason: "no_session" };
  }

  // Layer 2a: double-submit — the cookie value and the submitted value must match.
  if (
    !req.cookieToken ||
    !req.submittedToken ||
    !constantTimeEqual(req.cookieToken, req.submittedToken)
  ) {
    return { ok: false, status: 403, reason: "csrf_token_mismatch" };
  }

  // Layer 2b: the submitted token must be a valid, unexpired, session-bound HMAC.
  if (!verifyCsrfToken(req.submittedToken, req.sessionId)) {
    return { ok: false, status: 403, reason: "csrf_token_invalid" };
  }

  return { ok: true };
}

// ---------------------------------------------------------------------------
// Express adapter
// ---------------------------------------------------------------------------
//
//   import express from "express";
//   import cookieParser from "cookie-parser";
//   app.use(cookieParser());
//   app.use(expressCsrf(req => req.session?.id ?? null));
//
//   // To hand a token to the client (e.g. on login / page render):
//   const token = issueCsrfToken(req.session.id);
//   res.setHeader("Set-Cookie", buildCsrfSetCookie(token));
//   res.json({ csrfToken: token });
//
// Types are kept loose (Record) so this file has no hard dependency on Express.

export function expressCsrf(getSessionId: (req: any) => string | null) {
  return function (req: any, res: any, next: (err?: unknown) => void): void {
    const result = checkCsrf({
      method: req.method,
      submittedToken:
        firstHeader(req.headers?.[CSRF_HEADER_NAME]) ?? req.body?.csrfToken ?? null,
      cookieToken: req.cookies?.[CSRF_COOKIE_NAME] ?? null,
      sessionId: getSessionId(req),
      origin: firstHeader(req.headers?.origin),
      referer: firstHeader(req.headers?.referer),
    });

    if (result.ok) return next();
    // fail-closed: do not leak which check failed beyond a stable reason code.
    res.status(result.status).json({ error: "csrf_validation_failed", reason: result.reason });
  };
}

// ---------------------------------------------------------------------------
// Fastify adapter (preHandler hook)
// ---------------------------------------------------------------------------
//
//   import Fastify from "fastify";
//   import cookie from "@fastify/cookie";
//   const app = Fastify();
//   await app.register(cookie);
//   app.addHook("preHandler", fastifyCsrf(req => req.session?.id ?? null));

export function fastifyCsrf(getSessionId: (req: any) => string | null) {
  return async function (req: any, reply: any): Promise<void> {
    const result = checkCsrf({
      method: req.method,
      submittedToken:
        firstHeader(req.headers?.[CSRF_HEADER_NAME]) ?? req.body?.csrfToken ?? null,
      cookieToken: req.cookies?.[CSRF_COOKIE_NAME] ?? null,
      sessionId: getSessionId(req),
      origin: firstHeader(req.headers?.origin),
      referer: firstHeader(req.headers?.referer),
    });
    if (!result.ok) {
      // throwing/early-replying short-circuits the route handler (deny-by-default).
      reply.code(result.status).send({ error: "csrf_validation_failed", reason: result.reason });
    }
  };
}

// ---------------------------------------------------------------------------
// Next.js (App Router) Route Handler / Middleware adapter
// ---------------------------------------------------------------------------
//
//   // app/api/transfer/route.ts
//   import { nextCsrfCheck } from "@/lib/csrf-protection";
//   export async function POST(request: Request) {
//     const sessionId = await getSessionIdFromRequest(request); // your auth lib
//     const denied = await nextCsrfCheck(request, sessionId);
//     if (denied) return denied;             // 403 Response, fail-closed
//     // ...proceed with the mutation...
//   }

export async function nextCsrfCheck(
  request: Request,
  sessionId: string | null
): Promise<Response | null> {
  // Parse the double-submit cookie from the standard Cookie header.
  const cookieToken = readCookie(request.headers.get("cookie"), CSRF_COOKIE_NAME);

  // Prefer the header; fall back to a form/body field if you accept those.
  let submittedToken = request.headers.get(CSRF_HEADER_NAME);
  if (!submittedToken && request.headers.get("content-type")?.includes("application/json")) {
    try {
      // Clone so the route handler can still read the body.
      const body = (await request.clone().json()) as { csrfToken?: string };
      submittedToken = body?.csrfToken ?? null;
    } catch {
      submittedToken = null;
    }
  }

  const result = checkCsrf({
    method: request.method,
    submittedToken,
    cookieToken,
    sessionId,
    origin: request.headers.get("origin"),
    referer: request.headers.get("referer"),
  });

  if (result.ok) return null;
  return new Response(
    JSON.stringify({ error: "csrf_validation_failed", reason: result.reason }),
    { status: result.status, headers: { "content-type": "application/json" } }
  );
}

// ---------------------------------------------------------------------------
// Small parsing utilities (no third-party cookie parser needed for Next adapter)
// ---------------------------------------------------------------------------

function firstHeader(v: unknown): string | null {
  if (Array.isArray(v)) return v.length ? String(v[0]) : null;
  return v == null ? null : String(v);
}

function readCookie(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) return decodeURIComponent(part.slice(eq + 1).trim());
  }
  return null;
}

// ---------------------------------------------------------------------------
// Synchronizer Token Pattern (stateful alternative) — reference implementation
// ---------------------------------------------------------------------------
//
// If you prefer server-side storage over the signed double-submit model, store
// the minted token in your session store and compare on submit. This is the
// strongest OWASP pattern but requires shared session state.

export interface SessionTokenStore {
  /** Persist token for a session (e.g. Redis HSET, DB row). */
  save(sessionId: string, token: string, ttlSeconds: number): Promise<void>;
  /** Load the stored token for a session, or null. */
  load(sessionId: string): Promise<string | null>;
}

export async function issueSynchronizerToken(
  sessionId: string,
  store: SessionTokenStore
): Promise<string> {
  if (!sessionId) throw new Error("issueSynchronizerToken: sessionId required");
  const token = randomBytes(32).toString("base64url");
  await store.save(sessionId, token, TOKEN_TTL_SECONDS);
  return token;
}

export async function verifySynchronizerToken(
  submittedToken: string | null,
  sessionId: string | null,
  store: SessionTokenStore
): Promise<boolean> {
  if (!submittedToken || !sessionId) return false; // fail-closed
  const stored = await store.load(sessionId);
  if (!stored) return false;
  return constantTimeEqual(submittedToken, stored); // constant-time compare
}
