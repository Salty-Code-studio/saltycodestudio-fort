/**
 * authn-session.ts
 * ----------------------------------------------------------------------------
 * Hardened server-side session management for Node.js (TypeScript).
 * Usable in Express, Fastify, or Next.js (custom server / route handlers).
 *
 * Security philosophy applied here:
 *   - Defense-in-depth: cookie flags + server-side store + timeouts + rotation.
 *   - Secure-by-default: cookies are Secure/HttpOnly/SameSite; store fails closed.
 *   - Least privilege: the cookie holds ONLY an opaque random ID, never identity
 *     or roles. All authority lives server-side and is re-checked each request.
 *   - Fail-closed: any store error, parse error, or ambiguous state => no session.
 *   - Validate at trust boundaries: every inbound cookie is treated as hostile.
 *   - Never trust client input: the client cannot set timeouts, roles, or IDs.
 *
 * Threats addressed (see README.md for the full write-up + OWASP refs):
 *   - Session hijacking via theft of a guessable/long-lived token
 *     -> 256-bit CSPRNG IDs, HttpOnly + Secure + SameSite, short idle timeout.
 *   - Session fixation (OWASP) -> ID is rotated on every privilege change,
 *     especially at login; a pre-auth ID can never become an authenticated one.
 *   - XSS-based token exfiltration -> HttpOnly (JS cannot read the cookie).
 *   - CSRF -> SameSite=Lax/Strict as a baseline (pair with anti-CSRF tokens
 *     for state-changing requests; see README).
 *   - Indefinite sessions -> absolute + idle timeouts enforced server-side.
 *
 * This is a hardened, best-practice baseline that raises the bar for attackers.
 * It is not a guarantee of invulnerability; pair with TLS, CSP, rate limiting,
 * MFA, and monitoring.
 *
 * No external dependencies required for the core logic. The store interface is
 * pluggable; a production deployment SHOULD back it with Redis/Postgres/etc.
 */

import { randomBytes, timingSafeEqual, createHash } from "node:crypto";

// ----------------------------------------------------------------------------
// Configuration (secure-by-default). Override via constructor, never via client.
// ----------------------------------------------------------------------------

export interface SessionConfig {
  /** Cookie name. Use a "__Host-" prefix to bind to host + force Secure/Path=/. */
  cookieName: string;
  /** Absolute lifetime: session is destroyed this long after creation. */
  absoluteTimeoutMs: number;
  /** Idle lifetime: session is destroyed this long after the last activity. */
  idleTimeoutMs: number;
  /** SameSite policy. "lax" is a safe default; "strict" for high-value apps. */
  sameSite: "lax" | "strict" | "none";
  /** Mark cookie Secure (HTTPS-only). MUST be true in production. */
  secure: boolean;
  /** Cookie path. Keep narrow; "/" only if required by the app. */
  path: string;
}

/**
 * Conservative defaults. 30-minute idle, 8-hour absolute cap.
 * `__Host-` prefix requires Secure, Path=/, and no Domain attribute — the
 * browser then refuses to accept a cookie that violates those, which blocks a
 * class of cookie-injection / subdomain-forcing attacks.
 */
export const DEFAULT_SESSION_CONFIG: SessionConfig = {
  cookieName: "__Host-sid",
  absoluteTimeoutMs: 8 * 60 * 60 * 1000, // 8 hours
  idleTimeoutMs: 30 * 60 * 1000, // 30 minutes
  sameSite: "lax",
  secure: true, // fail-closed: never ship Secure=false to production
  path: "/",
};

// ----------------------------------------------------------------------------
// Session record. Stored SERVER-SIDE only. The client never sees these fields.
// ----------------------------------------------------------------------------

export interface SessionRecord {
  /** Opaque user identifier, or null for anonymous/pre-auth sessions. */
  userId: string | null;
  /** Coarse privilege level; bumped on login/elevation to trigger rotation. */
  privilegeLevel: number;
  /** Epoch ms when the session was first created (drives absolute timeout). */
  createdAt: number;
  /** Epoch ms of last activity (drives idle timeout). */
  lastSeenAt: number;
  /**
   * Optional binding fingerprint (e.g. hash of a stable client attribute).
   * Used as a soft signal, NOT a hard auth factor (IPs/UA legitimately change).
   */
  bindingHash?: string;
  /** Application-defined data. Keep minimal; least privilege. */
  data: Record<string, unknown>;
}

/**
 * Pluggable server-side store. The session ID is the key. Implementations MUST:
 *   - persist a per-record TTL so abandoned sessions expire even if the app
 *     never revisits them (defense-in-depth against unbounded growth),
 *   - be atomic enough that destroy() truly removes the record (fail-closed).
 */
export interface SessionStore {
  get(id: string): Promise<SessionRecord | null>;
  set(id: string, record: SessionRecord, ttlMs: number): Promise<void>;
  destroy(id: string): Promise<void>;
}

/**
 * Reference in-memory store. FOR DEVELOPMENT/TESTS ONLY.
 * It is not shared across processes and loses state on restart. In production
 * use Redis (with TTL) or a database table with an indexed expiry column.
 */
export class InMemorySessionStore implements SessionStore {
  private readonly map = new Map<string, { record: SessionRecord; expiresAt: number }>();

  async get(id: string): Promise<SessionRecord | null> {
    const entry = this.map.get(id);
    if (!entry) return null;
    // Fail-closed: treat any expired entry as absent and clean it up.
    if (Date.now() >= entry.expiresAt) {
      this.map.delete(id);
      return null;
    }
    return entry.record;
  }

  async set(id: string, record: SessionRecord, ttlMs: number): Promise<void> {
    this.map.set(id, { record, expiresAt: Date.now() + ttlMs });
  }

  async destroy(id: string): Promise<void> {
    this.map.delete(id);
  }
}

// ----------------------------------------------------------------------------
// ID generation + lookup hashing
// ----------------------------------------------------------------------------

/**
 * Generate a cryptographically strong, unguessable session ID.
 * 32 bytes = 256 bits of entropy — far beyond OWASP's 64-bit minimum, leaving
 * brute-force/guessing infeasible. base64url keeps it cookie-safe.
 */
function generateSessionId(): string {
  return randomBytes(32).toString("base64url");
}

/**
 * Hash the ID before using it as the store key. If the store (e.g. a Redis
 * dump or DB backup) is exposed, raw session IDs are not — an attacker cannot
 * replay keys lifted from the store. The cookie still carries the raw ID; the
 * server hashes on every lookup. SHA-256 is fine here because the input already
 * has 256 bits of entropy (no need for a slow KDF).
 */
function storeKey(rawId: string): string {
  return createHash("sha256").update(rawId).digest("base64url");
}

/** Constant-time compare to avoid leaking match position via timing. */
function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

// ----------------------------------------------------------------------------
// Cookie serialization. Framework-agnostic: returns a Set-Cookie string and a
// parser for an inbound Cookie header so this works in Express, Fastify, and
// Next.js route handlers alike.
// ----------------------------------------------------------------------------

export function serializeSessionCookie(id: string, cfg: SessionConfig): string {
  const parts = [
    `${cfg.cookieName}=${id}`,
    `Path=${cfg.path}`,
    "HttpOnly", // JS cannot read it -> mitigates XSS token theft
    `SameSite=${cap(cfg.sameSite)}`, // CSRF baseline
    // No Max-Age/Expires => a "session cookie": the browser drops it on close.
    // Server-side timeouts are the authoritative control regardless.
  ];
  if (cfg.secure) parts.push("Secure"); // HTTPS only; required for __Host-/SameSite=None
  return parts.join("; ");
}

/** Set-Cookie that immediately and unambiguously clears the session cookie. */
export function clearSessionCookie(cfg: SessionConfig): string {
  const parts = [
    `${cfg.cookieName}=`,
    `Path=${cfg.path}`,
    "HttpOnly",
    `SameSite=${cap(cfg.sameSite)}`,
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ];
  if (cfg.secure) parts.push("Secure");
  return parts.join("; ");
}

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/**
 * Parse a single cookie value out of a raw Cookie header. Treats input as
 * hostile: bounded, no eval, returns null on anything malformed.
 */
export function readSessionCookie(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader || cookieHeader.length > 8192) return null; // bound input
  for (const pair of cookieHeader.split(";")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const k = pair.slice(0, eq).trim();
    if (k !== name) continue;
    const v = pair.slice(eq + 1).trim();
    // Session IDs are base64url; reject anything outside that alphabet.
    if (!/^[A-Za-z0-9_-]{1,512}$/.test(v)) return null;
    return v;
  }
  return null;
}

// ----------------------------------------------------------------------------
// SessionManager: the core API.
// ----------------------------------------------------------------------------

export interface ResolvedSession {
  /** Raw session ID currently associated with this request. */
  id: string;
  record: SessionRecord;
}

export class SessionManager {
  constructor(
    private readonly store: SessionStore,
    private readonly cfg: SessionConfig = DEFAULT_SESSION_CONFIG,
  ) {
    // Fail-closed sanity checks at construction, not at request time.
    if (cfg.idleTimeoutMs <= 0 || cfg.absoluteTimeoutMs <= 0) {
      throw new Error("Session timeouts must be positive.");
    }
    if (cfg.sameSite === "none" && !cfg.secure) {
      throw new Error("SameSite=None requires Secure cookies.");
    }
    if (cfg.cookieName.startsWith("__Host-")) {
      // Browsers reject __Host- cookies that aren't Secure + Path=/ + no Domain.
      if (!cfg.secure || cfg.path !== "/") {
        throw new Error("__Host- cookie prefix requires Secure and Path=/.");
      }
    }
  }

  /**
   * Validate an inbound request's session. Returns the live record or null.
   * Enforces BOTH timeouts and slides the idle window on success.
   *
   * Anything ambiguous -> null (fail-closed). Caller treats null as "no auth".
   */
  async resolve(cookieHeader: string | undefined): Promise<ResolvedSession | null> {
    const rawId = readSessionCookie(cookieHeader, this.cfg.cookieName);
    if (!rawId) return null;

    const key = storeKey(rawId);
    let record: SessionRecord | null;
    try {
      record = await this.store.get(key);
    } catch {
      // Store unreachable/erroring -> deny by default rather than guess.
      return null;
    }
    if (!record) return null;

    const now = Date.now();

    // Absolute timeout: hard cap on total lifetime regardless of activity.
    if (now - record.createdAt >= this.cfg.absoluteTimeoutMs) {
      await this.safeDestroy(key);
      return null;
    }
    // Idle timeout: destroyed after a quiet period.
    if (now - record.lastSeenAt >= this.cfg.idleTimeoutMs) {
      await this.safeDestroy(key);
      return null;
    }

    // Slide the idle window. Persist with a TTL equal to the time remaining
    // until the absolute cap, so the store auto-expires the record too.
    record.lastSeenAt = now;
    const ttl = this.remainingTtl(record, now);
    try {
      await this.store.set(key, record, ttl);
    } catch {
      return null; // can't persist activity -> fail closed
    }

    return { id: rawId, record };
  }

  /**
   * Create a fresh anonymous (pre-auth) session, e.g. to hold a CSRF token or
   * a shopping cart before login. Returns the raw ID + the Set-Cookie value.
   */
  async createAnonymous(
    init: Partial<Pick<SessionRecord, "data" | "bindingHash">> = {},
  ): Promise<{ id: string; setCookie: string; record: SessionRecord }> {
    return this.issue({
      userId: null,
      privilegeLevel: 0,
      data: init.data ?? {},
      bindingHash: init.bindingHash,
    });
  }

  /**
   * Authenticate: bind a user to a session AND rotate the ID.
   *
   * SESSION FIXATION PREVENTION (OWASP ASVS): we never "upgrade" an existing
   * pre-auth ID to an authenticated one. The old record is destroyed and a
   * brand-new ID is minted. So even if an attacker planted a known pre-auth
   * cookie in the victim's browser, that ID dies the instant the victim logs in
   * and cannot be used to ride the authenticated session.
   *
   * Call this AFTER credentials (and MFA, if any) have been verified upstream.
   */
  async login(
    oldCookieHeader: string | undefined,
    userId: string,
    opts: { privilegeLevel?: number; data?: Record<string, unknown>; bindingHash?: string } = {},
  ): Promise<{ id: string; setCookie: string; record: SessionRecord }> {
    // Destroy any prior session ID carried by the client (fixation defense).
    const oldRaw = readSessionCookie(oldCookieHeader, this.cfg.cookieName);
    if (oldRaw) await this.safeDestroy(storeKey(oldRaw));

    return this.issue({
      userId,
      privilegeLevel: opts.privilegeLevel ?? 1,
      data: opts.data ?? {},
      bindingHash: opts.bindingHash,
    });
  }

  /**
   * Rotate the session ID while preserving the (updated) record. Use on ANY
   * privilege change: step-up auth, role grant, switching to an admin context,
   * "remember me" -> full session, etc. Rotating the identifier ensures a token
   * captured at a lower privilege cannot be replayed at the higher one.
   */
  async rotate(
    currentRawId: string,
    mutate: (r: SessionRecord) => SessionRecord = (r) => r,
  ): Promise<{ id: string; setCookie: string; record: SessionRecord } | null> {
    const oldKey = storeKey(currentRawId);
    let record: SessionRecord | null;
    try {
      record = await this.store.get(oldKey);
    } catch {
      return null;
    }
    if (!record) return null;

    const updated = mutate({ ...record });
    await this.safeDestroy(oldKey); // old ID must not survive the rotation
    return this.issue(updated, record.createdAt); // keep original createdAt
  }

  /** Explicit logout: destroy server-side state and clear the cookie. */
  async logout(currentRawId: string | null): Promise<{ setCookie: string }> {
    if (currentRawId) await this.safeDestroy(storeKey(currentRawId));
    return { setCookie: clearSessionCookie(this.cfg) };
  }

  /** Convenience: read the raw cookie value from a header. */
  getCookieValue(cookieHeader: string | undefined): string | null {
    return readSessionCookie(cookieHeader, this.cfg.cookieName);
  }

  // -- internals ------------------------------------------------------------

  private async issue(
    base: Omit<SessionRecord, "createdAt" | "lastSeenAt">,
    createdAt?: number,
  ): Promise<{ id: string; setCookie: string; record: SessionRecord }> {
    const now = Date.now();
    const rawId = generateSessionId();
    const record: SessionRecord = {
      ...base,
      createdAt: createdAt ?? now,
      lastSeenAt: now,
    };
    const ttl = this.remainingTtl(record, now);
    // If we're issuing with a preserved createdAt, guard against a record that
    // is already past its absolute cap (fail-closed: refuse to mint it).
    if (ttl <= 0) {
      throw new Error("Refusing to issue a session past its absolute timeout.");
    }
    await this.store.set(storeKey(rawId), record, ttl);
    return { id: rawId, setCookie: serializeSessionCookie(rawId, this.cfg), record };
  }

  /** Store TTL = min(idle window, remaining absolute lifetime). */
  private remainingTtl(record: SessionRecord, now: number): number {
    const absRemaining = record.createdAt + this.cfg.absoluteTimeoutMs - now;
    return Math.max(0, Math.min(this.cfg.idleTimeoutMs, absRemaining));
  }

  private async safeDestroy(key: string): Promise<void> {
    try {
      await this.store.destroy(key);
    } catch {
      // Swallow: a failed destroy must not crash the request path, but the
      // store-side TTL guarantees the record still expires (defense-in-depth).
    }
  }

  /** Expose config (read-only) for cookie helpers in framework glue code. */
  get config(): Readonly<SessionConfig> {
    return this.cfg;
  }

  /** Re-exported for callers that need constant-time ID checks. */
  static constantTimeEquals = safeEqual;
}

// ----------------------------------------------------------------------------
// Framework glue examples (illustrative — adapt to your stack).
// ----------------------------------------------------------------------------

/**
 * Express middleware: attaches `req.session` if a valid one exists, else leaves
 * it null. Routes then enforce their own authorization (deny by default).
 *
 *   const mgr = new SessionManager(new InMemorySessionStore());
 *   app.use(makeExpressMiddleware(mgr));
 *
 *   app.post("/login", async (req, res) => {
 *     // ... verify credentials + MFA FIRST ...
 *     const { setCookie } = await mgr.login(req.headers.cookie, user.id, {
 *       privilegeLevel: 1,
 *     });
 *     res.setHeader("Set-Cookie", setCookie);
 *     res.json({ ok: true });
 *   });
 *
 *   app.get("/admin", requireAuth, async (req, res) => { ... });
 */
export function makeExpressMiddleware(mgr: SessionManager) {
  return async function sessionMiddleware(req: any, res: any, next: any) {
    try {
      const resolved = await mgr.resolve(req.headers?.cookie);
      req.session = resolved?.record ?? null;
      req.sessionId = resolved?.id ?? null;
    } catch {
      req.session = null;
      req.sessionId = null;
    }
    next();
  };
}

/** Deny-by-default guard: rejects unauthenticated requests. */
export function requireAuth(req: any, res: any, next: any) {
  if (!req.session || !req.session.userId) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  next();
}

/** Authorization guard: requires a minimum privilege level (least privilege). */
export function requirePrivilege(min: number) {
  return function (req: any, res: any, next: any) {
    if (!req.session || (req.session.privilegeLevel ?? 0) < min) {
      res.status(403).json({ error: "Insufficient privileges." });
      return;
    }
    next();
  };
}
