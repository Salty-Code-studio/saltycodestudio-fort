/**
 * Server-side session store for the cookie-auth path.
 *
 * The session id is a high-entropy random value (NOT a JWT) — sessions live
 * server-side so they can be invalidated instantly (logout / "log out all
 * devices"). The cookie holds only the opaque id.
 *
 * This in-memory implementation is for the starter. In production, back this
 * with Redis (with TTL) so sessions survive restarts and scale across
 * processes. Swap the Map operations for Redis SET/GET/DEL with EXPIRE.
 *
 * OWASP Session Management: random session IDs, server-side state, idle +
 * absolute timeout, regeneration on privilege change.
 */
import { randomBytes } from 'node:crypto';

export interface SessionData {
  userId: string;
  createdAt: number; // epoch ms (absolute timeout anchor)
  lastSeen: number; // epoch ms (idle timeout anchor)
}

// 128 bits of entropy, url-safe.
const SESSION_ID_BYTES = 32; // 256 bits

const ABSOLUTE_TTL_MS = 1000 * 60 * 60 * 12; // 12h hard cap
const IDLE_TTL_MS = 1000 * 60 * 60; // 1h of inactivity

const store = new Map<string, SessionData>();

function newSessionId(): string {
  return randomBytes(SESSION_ID_BYTES).toString('base64url');
}

export function createSession(userId: string): { id: string; maxAgeMs: number } {
  const id = newSessionId();
  const now = Date.now();
  store.set(id, { userId, createdAt: now, lastSeen: now });
  return { id, maxAgeMs: ABSOLUTE_TTL_MS };
}

/**
 * Validate and slide the session. Returns the userId if valid, else null.
 * Enforces both idle and absolute timeouts (fail-closed on expiry).
 */
export function touchSession(id: string): string | null {
  const s = store.get(id);
  if (!s) return null;
  const now = Date.now();
  if (now - s.createdAt > ABSOLUTE_TTL_MS || now - s.lastSeen > IDLE_TTL_MS) {
    store.delete(id);
    return null;
  }
  s.lastSeen = now;
  return s.userId;
}

export function destroySession(id: string): void {
  store.delete(id);
}

/** Invalidate every session for a user (e.g. on password change). */
export function destroyUserSessions(userId: string): void {
  for (const [id, s] of store) {
    if (s.userId === userId) store.delete(id);
  }
}

export const sessionTtlMs = ABSOLUTE_TTL_MS;
