/**
 * sessions.ts — optional server-side sessions (alternative to stateless JWT)
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * Some apps prefer opaque, server-side sessions over JWTs: instantly revocable,
 * nothing sensitive in the client, trivially "log out everywhere." This module
 * is the OPTION described in architecture.md §1 and patterns/authn-session.
 *
 * Controls:
 *   - Session ID is a high-entropy CSPRNG value; the cookie carries only the ID,
 *     all state lives server-side (least privilege on the client).
 *   - Stored as a HASH (HMAC) — a session-store dump does not yield live IDs.
 *   - ROTATE the session ID on privilege change (login, MFA step-up) to defeat
 *     session fixation. (OWASP Session Management Cheat Sheet)
 *   - IDLE timeout + ABSOLUTE timeout, both enforced server-side, fail-closed.
 *   - Cookie is `__Host-` prefixed: HttpOnly, Secure, SameSite, Host-only, Path=/.
 *   - Cookie sessions REQUIRE CSRF defense (see patterns/csrf-protection).
 *
 * Refs: OWASP A07:2021, OWASP Session Management Cheat Sheet, ASVS V3.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const IDLE_TIMEOUT_SECONDS = 30 * 60; // 30 min of inactivity
const ABSOLUTE_TIMEOUT_SECONDS = 12 * 60 * 60; // 12 h hard cap
const SESSION_COOKIE = '__Host-session';

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

export interface SessionRecord {
  sessionIdHash: string; // HMAC of the opaque id — never the plaintext
  userId: string;
  createdAt: number; // for absolute timeout
  lastSeenAt: number; // for idle timeout
  // Bind the session to a coarse client fingerprint as defense-in-depth. These
  // are NOT trusted as the sole control (they are spoofable) — they raise the
  // cost of a stolen-cookie replay from another context.
  uaHash: string | null;
}

export interface SessionStore {
  save(rec: SessionRecord): Promise<void>;
  findByHash(sessionIdHash: string): Promise<SessionRecord | null>;
  touch(sessionIdHash: string, lastSeenAt: number): Promise<void>;
  delete(sessionIdHash: string): Promise<void>;
  deleteAllForUser(userId: string): Promise<void>; // "log out everywhere"
}

function hashSessionId(id: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(id, 'utf8').digest('hex');
}

function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

function uaFingerprint(userAgent: string | undefined, pepper: Buffer): string | null {
  if (!userAgent) return null;
  return createHmac('sha256', pepper).update(userAgent, 'utf8').digest('hex');
}

/**
 * Create a brand-new session (call at successful login / after MFA). Returns the
 * plaintext session id to set in the cookie — stored only as a hash. ROTATE by
 * creating a new session and deleting the old one on any privilege change.
 */
export async function createSession(
  store: SessionStore,
  pepper: Buffer,
  userId: string,
  userAgent: string | undefined,
): Promise<{ sessionId: string }> {
  const sessionId = randomBytes(32).toString('base64url'); // 256-bit opaque id
  const now = nowSeconds();
  await store.save({
    sessionIdHash: hashSessionId(sessionId, pepper),
    userId,
    createdAt: now,
    lastSeenAt: now,
    uaHash: uaFingerprint(userAgent, pepper),
  });
  return { sessionId };
}

export interface ResolvedSession {
  userId: string;
}

/**
 * Resolve a session from the cookie value. FAIL-CLOSED: returns null on any
 * problem (unknown, expired idle/absolute, fingerprint mismatch). Touches
 * lastSeenAt on success (sliding idle window).
 */
export async function resolveSession(
  store: SessionStore,
  pepper: Buffer,
  presentedId: string | undefined,
  userAgent: string | undefined,
): Promise<ResolvedSession | null> {
  if (!presentedId) return null;
  const hash = hashSessionId(presentedId, pepper);
  const rec = await store.findByHash(hash);
  if (!rec) return null;
  if (!constantTimeEqual(rec.sessionIdHash, hash)) return null;

  const now = nowSeconds();
  if (now - rec.createdAt >= ABSOLUTE_TIMEOUT_SECONDS) {
    await store.delete(hash); // absolute cap reached -> kill it
    return null;
  }
  if (now - rec.lastSeenAt >= IDLE_TIMEOUT_SECONDS) {
    await store.delete(hash); // idled out -> kill it
    return null;
  }
  // Defense-in-depth (NOT sole control): coarse UA binding.
  const ua = uaFingerprint(userAgent, pepper);
  if (rec.uaHash && ua && rec.uaHash !== ua) {
    await store.delete(hash); // context changed -> be conservative, re-auth
    return null;
  }

  await store.touch(hash, now);
  return { userId: rec.userId };
}

/** Destroy ONE session (logout). */
export async function destroySession(
  store: SessionStore,
  pepper: Buffer,
  presentedId: string | undefined,
): Promise<void> {
  if (!presentedId) return;
  await store.delete(hashSessionId(presentedId, pepper));
}

/** Secure-by-default Set-Cookie for the session id. */
export function sessionSetCookie(sessionId: string): string {
  return [
    `${SESSION_COOKIE}=${sessionId}`,
    `Max-Age=${ABSOLUTE_TIMEOUT_SECONDS}`,
    'Path=/',
    'HttpOnly', // not readable by JS -> XSS cannot exfiltrate it
    'Secure', // HTTPS only ( __Host- requires this)
    'SameSite=Lax', // mitigates CSRF on top-level nav; pair with a CSRF token
  ].join('; ');
}

export function sessionClearCookie(): string {
  return `${SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax`;
}

export const SESSION_COOKIE_NAME = SESSION_COOKIE;
