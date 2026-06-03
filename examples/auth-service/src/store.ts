/**
 * store.ts — pluggable persistence for auth-service (TypeScript / node-ts)
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * This is a SMALL interface plus an in-memory reference implementation FOR
 * READABILITY AND TESTS ONLY. In production:
 *   - users / opaque-token records  -> Postgres, accessed with PARAMETERIZED
 *     queries only (patterns/injection-prevention). NEVER build SQL by string.
 *   - access-token jti denylist     -> Redis with native TTL.
 *   - rate-limit + session state     -> Redis (see patterns/rate-limiting,
 *     patterns/authn-session).
 *
 * CRITICAL CONCURRENCY NOTE: `consumeSingleUseToken` and `rotateRefreshAtomic`
 * MUST be a single atomic compare-and-set (e.g. Postgres
 * `UPDATE ... WHERE consumed_at IS NULL RETURNING *`, or a Redis Lua script).
 * Otherwise two parallel requests could both "consume" one token. The interface
 * is shaped so that swap is mechanical.
 */

/** A locally-provisioned user. Roles are assigned SERVER-SIDE, never by client. */
export interface UserRecord {
  id: string;
  email: string; // normalized (lowercased, trimmed)
  passwordHash: string | null; // null for OAuth-only accounts
  emailVerified: boolean;
  tokenVersion: number; // bump => all access tokens invalid (revocation)
  roles: string[]; // server-controlled
  mfaTotpSecret: string | null; // encrypted at rest (see patterns/encryption-data-protection)
  recoveryCodeHashes: string[]; // hashed, single-use
  failedLoginCount: number;
  lockedUntil: number | null; // epoch seconds; account-security lockout
}

/** Purposes a single-use opaque token can serve. Binding a token to ONE purpose
 *  prevents cross-protocol reuse (a reset token must not work as a magic link). */
export type TokenPurpose = 'refresh' | 'reset' | 'magic_link' | 'email_verify';

/** Stored single-use token. We persist ONLY the hash, never the plaintext. */
export interface OpaqueTokenRecord {
  tokenHash: string; // HMAC-SHA256(pepper, token) — never the plaintext
  purpose: TokenPurpose;
  userId: string;
  familyId: string | null; // refresh lineage (null for non-refresh)
  consumedAt: number | null; // single-use marker (atomic CAS sets this)
  createdAt: number;
  expiresAt: number;
}

/** Server-side state for the OAuth Authorization-Code+PKCE flow. */
export interface OAuthFlowRecord {
  stateHash: string; // HMAC of the `state` param — single-use, anti-CSRF
  codeVerifier: string; // PKCE verifier (sent only to the token endpoint)
  nonce: string; // OIDC replay guard, echoed in the ID token
  provider: string;
  redirectUri: string; // exact URI we sent; re-checked at callback
  consumedAt: number | null;
  expiresAt: number;
}

export interface AuthStore {
  // --- users ---
  findUserByEmail(email: string): Promise<UserRecord | null>;
  findUserById(id: string): Promise<UserRecord | null>;
  createUser(user: UserRecord): Promise<void>;
  updateUser(id: string, patch: Partial<UserRecord>): Promise<void>;
  bumpTokenVersion(userId: string): Promise<number>;

  // --- opaque single-use tokens (refresh/reset/magic-link/verify) ---
  saveToken(rec: OpaqueTokenRecord): Promise<void>;
  findTokenByHash(tokenHash: string): Promise<OpaqueTokenRecord | null>;
  /** ATOMIC single-use consume: marks consumed iff not already; returns the
   *  record only if THIS call won the race, else null. */
  consumeSingleUseToken(tokenHash: string, now: number): Promise<OpaqueTokenRecord | null>;
  /** Revoke an entire refresh family (logout / reuse-detected / password change). */
  revokeRefreshFamily(familyId: string): Promise<void>;

  // --- access-token jti denylist (single-token / single-session logout) ---
  denyJti(jti: string, ttlSeconds: number): Promise<void>;
  isJtiDenied(jti: string): Promise<boolean>;

  // --- OAuth flow state ---
  saveOAuthFlow(rec: OAuthFlowRecord): Promise<void>;
  consumeOAuthFlow(stateHash: string, now: number): Promise<OAuthFlowRecord | null>;
}

/* ===========================================================================
 * IN-MEMORY REFERENCE IMPLEMENTATION — NOT FOR PRODUCTION.
 * ======================================================================== */

export class InMemoryAuthStore implements AuthStore {
  private usersById = new Map<string, UserRecord>();
  private usersByEmail = new Map<string, string>(); // email -> id
  private tokens = new Map<string, OpaqueTokenRecord>(); // tokenHash -> rec
  private deniedJti = new Map<string, number>(); // jti -> expiresAt
  private oauthFlows = new Map<string, OAuthFlowRecord>(); // stateHash -> rec

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const id = this.usersByEmail.get(email);
    return id ? (this.usersById.get(id) ?? null) : null;
  }
  async findUserById(id: string): Promise<UserRecord | null> {
    return this.usersById.get(id) ?? null;
  }
  async createUser(user: UserRecord): Promise<void> {
    if (this.usersByEmail.has(user.email)) {
      // Caller must handle this WITHOUT leaking existence to the client.
      throw new Error('user exists');
    }
    this.usersById.set(user.id, { ...user });
    this.usersByEmail.set(user.email, user.id);
  }
  async updateUser(id: string, patch: Partial<UserRecord>): Promise<void> {
    const u = this.usersById.get(id);
    if (u) this.usersById.set(id, { ...u, ...patch });
  }
  async bumpTokenVersion(userId: string): Promise<number> {
    const u = this.usersById.get(userId);
    if (!u) throw new Error('no user');
    u.tokenVersion += 1;
    return u.tokenVersion;
  }

  async saveToken(rec: OpaqueTokenRecord): Promise<void> {
    this.tokens.set(rec.tokenHash, { ...rec });
  }
  async findTokenByHash(tokenHash: string): Promise<OpaqueTokenRecord | null> {
    return this.tokens.get(tokenHash) ?? null;
  }
  async consumeSingleUseToken(tokenHash: string, now: number): Promise<OpaqueTokenRecord | null> {
    // Reference single-thread CAS. In Postgres this is one UPDATE ... RETURNING.
    const rec = this.tokens.get(tokenHash);
    if (!rec) return null;
    if (rec.consumedAt !== null) return null; // already used
    if (now >= rec.expiresAt) return null; // expired
    rec.consumedAt = now;
    return { ...rec };
  }
  async revokeRefreshFamily(familyId: string): Promise<void> {
    for (const [hash, rec] of this.tokens) {
      if (rec.familyId === familyId) this.tokens.delete(hash);
    }
  }

  async denyJti(jti: string, ttlSeconds: number): Promise<void> {
    this.deniedJti.set(jti, Math.floor(Date.now() / 1000) + ttlSeconds);
  }
  async isJtiDenied(jti: string): Promise<boolean> {
    const exp = this.deniedJti.get(jti);
    if (exp === undefined) return false;
    if (Math.floor(Date.now() / 1000) >= exp) {
      this.deniedJti.delete(jti);
      return false;
    }
    return true;
  }

  async saveOAuthFlow(rec: OAuthFlowRecord): Promise<void> {
    this.oauthFlows.set(rec.stateHash, { ...rec });
  }
  async consumeOAuthFlow(stateHash: string, now: number): Promise<OAuthFlowRecord | null> {
    const rec = this.oauthFlows.get(stateHash);
    if (!rec) return null;
    if (rec.consumedAt !== null) return null;
    if (now >= rec.expiresAt) return null;
    rec.consumedAt = now;
    return { ...rec };
  }
}
