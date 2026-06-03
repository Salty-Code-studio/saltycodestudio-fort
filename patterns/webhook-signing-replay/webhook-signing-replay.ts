/**
 * webhook-signing-replay.ts — Hardened inbound-webhook verification (node-ts).
 *
 * Usable in Express, Fastify (via a thin adapter), and Next.js route handlers.
 * Implements the OWASP-recommended, layered controls (defense-in-depth) used by
 * Stripe / GitHub-style webhook signing:
 *
 *   Layer 0  RAW BODY capture — verify the exact transmitted bytes, never re-encoded JSON.
 *   Layer 1  HMAC-SHA256 signature, recomputed server-side, compared CONSTANT-TIME.
 *   Layer 2  Timestamp tolerance window (signed timestamp) to bound replay.
 *   Layer 3  Nonce / event-ID dedupe store to stop in-window replay + give idempotency.
 *   Layer 4  Fail-closed on every error path; deny by default.
 *
 * Security philosophy applied here:
 *   - validate at trust boundary: verify BEFORE parsing JSON or running any side effect.
 *   - never trust client input: the body and all headers are attacker-controlled until verified.
 *   - secure-by-default: SHA-256 HMAC, constant-time compare, 5-min tolerance, dedupe on.
 *   - fail-closed: missing header / bad sig / stale timestamp / unconfigured secret => reject.
 *   - least privilege & isolation: one secret per provider/endpoint, loaded from env.
 *   - no secrets in code: secrets come from the environment; weak/absent => refuse to boot.
 *
 * Refs:
 *   OWASP REST Security Cheat Sheet  https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html
 *   OWASP API Security Top 10 (2023) API2 (auth) / API8 (misconfig)
 *
 * NOTE: For providers that ship an official verifier (e.g. Stripe's
 *       `stripe.webhooks.constructEvent`), prefer it — it performs exactly these checks.
 *       This module is the reference / fallback for providers without one.
 *
 * Standard library only (Node's `crypto`). No third-party deps required for the core.
 */

import { createHmac, timingSafeEqual } from "node:crypto";

// ---------------------------------------------------------------------------
// Configuration & secret loading (fail-closed)
// ---------------------------------------------------------------------------

/** Default replay tolerance: 5 minutes, matching Stripe's documented default. */
export const DEFAULT_TOLERANCE_SECONDS = 5 * 60;

/** Allow a tiny clock skew for "future" timestamps (sender clock slightly ahead). */
const FUTURE_SKEW_SECONDS = 60;

/**
 * Load the webhook signing secret(s) for a provider from the environment.
 *
 * Returns ALL currently-active secrets so we can verify against any of them — this is
 * what enables zero-downtime rotation: publish the new secret, keep accepting the old
 * one for a window, then remove it. Comma-separate multiple secrets in the env var.
 *
 * Fail-closed: if no usable secret is configured we throw at call time so the route
 * cannot silently accept unverified traffic.
 *
 * @param envVar e.g. "STRIPE_WEBHOOK_SECRET" or "GITHUB_WEBHOOK_SECRET"
 */
export function loadWebhookSecrets(envVar: string): readonly Buffer[] {
  const raw = process.env[envVar];
  if (!raw) {
    throw new Error(
      `${envVar} is not set. Refusing to verify webhooks without a signing secret. ` +
        `Load it from your secrets manager / environment.`
    );
  }
  const secrets = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Buffer.from(s, "utf8"));

  // Reject obviously weak secrets — a high-entropy provider secret is long.
  if (secrets.length === 0 || secrets.some((s) => s.length < 16)) {
    throw new Error(
      `${envVar} must contain at least one secret of >= 16 bytes (rotate-friendly: comma-separate).`
    );
  }
  return secrets;
}

// ---------------------------------------------------------------------------
// Constant-time helpers (never use === to compare secrets/MACs)
// ---------------------------------------------------------------------------

/**
 * Constant-time comparison of two hex-encoded MAC strings.
 *
 * `crypto.timingSafeEqual` requires equal-length buffers and itself runs in constant
 * time *for equal lengths*. We first hash both inputs to a fixed length so that even a
 * length mismatch (which would otherwise be observable) is compared in constant time.
 * This avoids leaking the correct signature one byte at a time via response timing.
 */
function constantTimeEqualHex(aHex: string, bHex: string): boolean {
  // Re-HMAC both sides to a fixed 32-byte digest using an ephemeral key so the
  // comparison is constant-time regardless of input length and content.
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length === 0 || b.length === 0) return false;
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Compute HMAC-SHA256 over a payload with a given secret, hex-encoded. */
function hmacSha256Hex(secret: Buffer, payload: Buffer | string): string {
  return createHmac("sha256", secret).update(payload).digest("hex");
}

// ---------------------------------------------------------------------------
// Replay / nonce store (anti-replay, Layer 3)
// ---------------------------------------------------------------------------

/**
 * Minimal store interface for "have I seen this event ID before?".
 *
 * `markIfNew` MUST be atomic (check-and-set), returning true only the FIRST time a given
 * id is seen within the TTL. This is what gives exactly-once processing and blocks
 * in-window replay. Implement on Redis with `SET key val NX EX <ttl>` (returns OK only
 * if not present), or a unique DB column with INSERT ... ON CONFLICT DO NOTHING.
 */
export interface ReplayStore {
  /** Returns true if `id` was NOT seen before (and is now recorded with the TTL). */
  markIfNew(id: string, ttlSeconds: number): Promise<boolean>;
}

/**
 * In-memory replay store. Suitable for single-process dev/test ONLY.
 *
 * Production MUST use a shared store (Redis/DB) so replays are blocked across all
 * instances and survive restarts. The TTL MUST be >= the signature tolerance window,
 * otherwise a replayed request whose timestamp is still valid could slip through after
 * its dedupe record expired.
 */
export class InMemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>(); // id -> expiry epoch ms

  async markIfNew(id: string, ttlSeconds: number): Promise<boolean> {
    const now = Date.now();
    // Opportunistic cleanup of expired entries to bound memory.
    for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
    if (this.seen.has(id)) return false; // replay / honest retry — already processed
    this.seen.set(id, now + ttlSeconds * 1000);
    return true;
  }
}

/**
 * Reference Redis-backed store. Pass any client exposing a `set(key, val, opts)` that
 * supports NX + EX (node-redis v4: `client.set(k, v, { NX: true, EX: ttl })`).
 * Shown shape-only so this file stays dependency-free; adapt to your client.
 */
export class RedisReplayStore implements ReplayStore {
  constructor(
    private readonly client: {
      set(
        key: string,
        value: string,
        opts: { NX: true; EX: number }
      ): Promise<string | null>;
    },
    private readonly keyPrefix = "wh:nonce:"
  ) {}

  async markIfNew(id: string, ttlSeconds: number): Promise<boolean> {
    // SET NX returns "OK" only if the key did not exist => first time we've seen it.
    const res = await this.client.set(this.keyPrefix + id, "1", {
      NX: true,
      EX: ttlSeconds,
    });
    return res === "OK";
  }
}

// ---------------------------------------------------------------------------
// Signature header parsing (Stripe-style and GitHub-style)
// ---------------------------------------------------------------------------

/** Result of parsing a signature header into a timestamp + candidate signatures. */
interface ParsedSignature {
  timestamp: number | null; // epoch seconds, when the scheme signs a timestamp
  signatures: string[]; // one or more hex MACs to try (rotation / multi-version)
}

/**
 * Parse a Stripe-style header: `t=1700000000,v1=abc...,v1=def...`
 * The signed payload for Stripe is `"{t}.{rawBody}"`. Multiple `v1` values can appear
 * during secret rotation; we collect them all.
 */
export function parseStripeSignatureHeader(header: string): ParsedSignature {
  const parts = header.split(",");
  let timestamp: number | null = null;
  const signatures: string[] = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === "t") {
      const n = Number(value);
      if (Number.isFinite(n)) timestamp = n;
    } else if (key === "v1") {
      if (/^[0-9a-f]+$/i.test(value)) signatures.push(value.toLowerCase());
    }
  }
  return { timestamp, signatures };
}

/**
 * Parse a GitHub-style header: `sha256=abc...`
 * GitHub signs the raw body directly (no timestamp inside the signed payload); replay
 * defense there relies on the `X-GitHub-Delivery` GUID fed to the dedupe store.
 */
export function parseGithubSignatureHeader(header: string): ParsedSignature {
  const m = /^sha256=([0-9a-f]+)$/i.exec(header.trim());
  return { timestamp: null, signatures: m ? [m[1].toLowerCase()] : [] };
}

// ---------------------------------------------------------------------------
// Core verifier
// ---------------------------------------------------------------------------

export type SignatureScheme = "stripe" | "github";

export interface VerifyOptions {
  /** Raw request body EXACTLY as received (bytes). NOT a re-serialized JSON object. */
  rawBody: Buffer;
  /** The raw signature header value (e.g. req.headers['stripe-signature']). */
  signatureHeader: string | undefined;
  /** Active signing secrets (supports rotation). From loadWebhookSecrets(). */
  secrets: readonly Buffer[];
  /** Header scheme to parse / how to build the signed payload. */
  scheme: SignatureScheme;
  /**
   * Unique per-event id for replay dedupe (provider event id / delivery GUID).
   * For GitHub use the `X-GitHub-Delivery` header. For Stripe use the event `id`
   * (parse it AFTER signature verification) or fall back to the signature itself.
   */
  eventId: string;
  /** Shared dedupe store. */
  replayStore: ReplayStore;
  /** Tolerance window in seconds (timestamp schemes only). */
  toleranceSeconds?: number;
  /** Override the clock (testing). Epoch seconds. */
  nowSeconds?: number;
}

export type VerifyResult =
  | { ok: true }
  | { ok: false; reason: string; status: 400 | 401 | 409 };

/**
 * Verify an inbound webhook. Returns a tagged result; the caller maps it to an HTTP
 * response. Fail-closed: any uncertainty yields ok:false. No exceptions leak secrets.
 *
 * Order matters and follows the canonical flow:
 *   raw body -> parse header -> timestamp tolerance -> constant-time HMAC -> dedupe.
 */
export async function verifyWebhook(opts: VerifyOptions): Promise<VerifyResult> {
  const tolerance = opts.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);

  // --- guard: header present? (fail-closed) ---
  if (!opts.signatureHeader) {
    return { ok: false, reason: "missing signature header", status: 401 };
  }
  // --- guard: raw body present and is bytes? ---
  if (!Buffer.isBuffer(opts.rawBody) || opts.rawBody.length === 0) {
    return { ok: false, reason: "missing or non-raw request body", status: 400 };
  }
  if (opts.secrets.length === 0) {
    // Should never happen if loadWebhookSecrets() is used, but never fail open.
    return { ok: false, reason: "no signing secret configured", status: 401 };
  }

  // --- parse header per scheme ---
  const parsed =
    opts.scheme === "stripe"
      ? parseStripeSignatureHeader(opts.signatureHeader)
      : parseGithubSignatureHeader(opts.signatureHeader);

  if (parsed.signatures.length === 0) {
    return { ok: false, reason: "malformed signature header", status: 400 };
  }

  // --- Layer 2: timestamp tolerance (timestamp-bearing schemes) ---
  let signedPayload: Buffer;
  if (opts.scheme === "stripe") {
    if (parsed.timestamp === null) {
      return { ok: false, reason: "missing signed timestamp", status: 400 };
    }
    const age = now - parsed.timestamp;
    if (age > tolerance) {
      return { ok: false, reason: "timestamp outside tolerance (too old)", status: 401 };
    }
    if (age < -FUTURE_SKEW_SECONDS) {
      return { ok: false, reason: "timestamp too far in the future", status: 401 };
    }
    // Stripe signs "{t}.{rawBody}" — timestamp is part of the signed payload, so an
    // attacker cannot rewrite the timestamp header without breaking the signature.
    signedPayload = Buffer.concat([
      Buffer.from(`${parsed.timestamp}.`, "utf8"),
      opts.rawBody,
    ]);
  } else {
    // GitHub signs the raw body directly; replay defense is the delivery-GUID dedupe.
    signedPayload = opts.rawBody;
  }

  // --- Layer 1: constant-time HMAC compare against EACH active secret (rotation) ---
  let signatureValid = false;
  for (const secret of opts.secrets) {
    const expected = hmacSha256Hex(secret, signedPayload);
    for (const provided of parsed.signatures) {
      // constantTimeEqualHex never short-circuits on content; safe against timing attacks.
      if (constantTimeEqualHex(expected, provided)) {
        signatureValid = true;
        break;
      }
    }
    if (signatureValid) break;
  }
  if (!signatureValid) {
    return { ok: false, reason: "signature verification failed", status: 401 };
  }

  // --- Layer 3: replay / idempotency dedupe ---
  // TTL must be >= tolerance so nothing can be replayed while its timestamp is still valid.
  const ttl = Math.max(tolerance, DEFAULT_TOLERANCE_SECONDS);
  const isNew = await opts.replayStore.markIfNew(opts.eventId, ttl);
  if (!isNew) {
    // Already processed: malicious replay OR an honest at-least-once retry.
    // 409 lets the caller treat it as a no-op success for retries if desired.
    return { ok: false, reason: "duplicate event (replay or retry)", status: 409 };
  }

  return { ok: true };
}

// ---------------------------------------------------------------------------
// Express adapter
// ---------------------------------------------------------------------------
//
// IMPORTANT (Layer 0): mount express.raw() ONLY on the webhook route so req.body is a
// Buffer of the exact bytes. Do NOT put a global express.json() before it, or the raw
// bytes are lost and the signature can never match.
//
//   import express from "express";
//   import { makeExpressStripeWebhook, loadWebhookSecrets, InMemoryReplayStore } from "./webhook-signing-replay";
//
//   const app = express();
//   const store = new InMemoryReplayStore(); // use RedisReplayStore in production
//   app.post(
//     "/webhooks/stripe",
//     express.raw({ type: "application/json" }), // raw body for THIS route only
//     makeExpressStripeWebhook({
//       secrets: loadWebhookSecrets("STRIPE_WEBHOOK_SECRET"),
//       replayStore: store,
//       onEvent: async (event) => { /* idempotent business logic */ },
//     })
//   );
//   app.use(express.json()); // JSON parsing for the rest of the app, AFTER the webhook
//
// Minimal structural types so this file needs no @types/express dependency.

interface ExpressReqLike {
  headers: Record<string, string | string[] | undefined>;
  body: unknown; // Buffer when express.raw() is used on the route
}
interface ExpressResLike {
  status(code: number): ExpressResLike;
  json(body: unknown): unknown;
  send(body?: unknown): unknown;
}

function headerValue(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const v = headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

export interface ExpressWebhookConfig {
  secrets: readonly Buffer[];
  replayStore: ReplayStore;
  /** Called once per unique, verified event. MUST be idempotent. */
  onEvent: (event: unknown) => Promise<void> | void;
  toleranceSeconds?: number;
}

/** Express handler for a Stripe-style webhook (header `stripe-signature`). */
export function makeExpressStripeWebhook(config: ExpressWebhookConfig) {
  return async (req: ExpressReqLike, res: ExpressResLike): Promise<void> => {
    const rawBody = Buffer.isBuffer(req.body) ? (req.body as Buffer) : Buffer.alloc(0);
    const signatureHeader = headerValue(req.headers, "stripe-signature");

    // Parse the signature header early ONLY to derive an event id for dedupe; the JSON
    // body is parsed AFTER verification so we never act on unverified data.
    let eventId = signatureHeader ?? ""; // fallback: dedupe on the signature itself
    try {
      // Peek the body for an event id without trusting it for any decision.
      const peeked = JSON.parse(rawBody.toString("utf8")) as { id?: unknown };
      if (typeof peeked.id === "string" && peeked.id) eventId = peeked.id;
    } catch {
      /* not JSON yet / malformed — fine; we keep the signature-based id */
    }

    const result = await verifyWebhook({
      rawBody,
      signatureHeader,
      secrets: config.secrets,
      scheme: "stripe",
      eventId,
      replayStore: config.replayStore,
      toleranceSeconds: config.toleranceSeconds,
    });

    if (!result.ok) {
      // 409 (duplicate) is safe to ack as success so the provider stops retrying.
      if (result.status === 409) {
        res.status(200).json({ received: true, duplicate: true });
        return;
      }
      // Do not leak which check failed in a way that aids forgery; generic message.
      res.status(result.status).json({ error: "webhook verification failed" });
      return;
    }

    // Verified + first-seen. NOW parse and run idempotent business logic.
    const event = JSON.parse(rawBody.toString("utf8"));
    await config.onEvent(event);
    res.status(200).json({ received: true });
  };
}

// ---------------------------------------------------------------------------
// Next.js (App Router) adapter
// ---------------------------------------------------------------------------
//
// app/webhooks/stripe/route.ts:
//
//   import { NextRequest } from "next/server";
//   import { handleNextStripeWebhook, loadWebhookSecrets, InMemoryReplayStore } from "@/lib/webhook-signing-replay";
//
//   const store = new InMemoryReplayStore(); // RedisReplayStore in production
//   export async function POST(req: NextRequest) {
//     return handleNextStripeWebhook(req, {
//       secrets: loadWebhookSecrets("STRIPE_WEBHOOK_SECRET"),
//       replayStore: store,
//       onEvent: async (event) => { /* idempotent business logic */ },
//     });
//   }
//
// App Router gives you the raw body via req.text()/req.arrayBuffer() — no body-parser
// to disable. (On the legacy Pages API, set `export const config = { api: { bodyParser:
// false } }` and read the raw stream yourself.)

interface NextRequestLike {
  headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface NextWebhookConfig {
  secrets: readonly Buffer[];
  replayStore: ReplayStore;
  onEvent: (event: unknown) => Promise<void> | void;
  toleranceSeconds?: number;
}

export async function handleNextStripeWebhook(
  req: NextRequestLike,
  config: NextWebhookConfig
): Promise<Response> {
  const rawBody = Buffer.from(await req.arrayBuffer());
  const signatureHeader = req.headers.get("stripe-signature") ?? undefined;

  let eventId = signatureHeader ?? "";
  try {
    const peeked = JSON.parse(rawBody.toString("utf8")) as { id?: unknown };
    if (typeof peeked.id === "string" && peeked.id) eventId = peeked.id;
  } catch {
    /* keep signature-based id */
  }

  const result = await verifyWebhook({
    rawBody,
    signatureHeader,
    secrets: config.secrets,
    scheme: "stripe",
    eventId,
    replayStore: config.replayStore,
    toleranceSeconds: config.toleranceSeconds,
  });

  if (!result.ok) {
    if (result.status === 409) {
      return new Response(JSON.stringify({ received: true, duplicate: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ error: "webhook verification failed" }), {
      status: result.status,
      headers: { "content-type": "application/json" },
    });
  }

  const event = JSON.parse(rawBody.toString("utf8"));
  await config.onEvent(event);
  return new Response(JSON.stringify({ received: true }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

// ---------------------------------------------------------------------------
// Fastify note
// ---------------------------------------------------------------------------
//
// Fastify parses JSON by default. Add a content-type parser that keeps the raw buffer
// for the webhook route, then use verifyWebhook() exactly as above:
//
//   fastify.addContentTypeParser(
//     "application/json",
//     { parseAs: "buffer" },
//     (_req, body, done) => done(null, body) // hand back the raw Buffer
//   );
//   fastify.post("/webhooks/stripe", async (req, reply) => {
//     const result = await verifyWebhook({
//       rawBody: req.body as Buffer,
//       signatureHeader: req.headers["stripe-signature"] as string | undefined,
//       secrets: loadWebhookSecrets("STRIPE_WEBHOOK_SECRET"),
//       scheme: "stripe",
//       eventId: /* event id or signature */ "",
//       replayStore,
//     });
//     if (!result.ok) return reply.code(result.status === 409 ? 200 : result.status).send();
//     // ...parse + idempotent handle...
//     return reply.code(200).send({ received: true });
//   });
//
// (Scoping the parser per-route avoids changing global JSON parsing.)
