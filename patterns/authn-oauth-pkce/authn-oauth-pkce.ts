/**
 * authn-oauth-pkce.ts
 * ------------------------------------------------------------------------------
 * Secure OAuth 2.0 / OpenID Connect **Authorization Code flow WITH PKCE**.
 *
 * Framework-agnostic TypeScript core for Node. The exported `OAuthClient` does
 * the security-critical work (PKCE, state, nonce, exact ID-token validation,
 * fail-closed callback handling) and is driven by tiny adapters so it slots into
 * Express, Fastify, or a Next.js Route Handler without change. Thin examples for
 * each are at the bottom.
 *
 * Security posture (see ../../PRINCIPLES.md and this folder's README.md):
 *   - Authorization Code + PKCE (S256) for ALL clients   (RFC 7636, RFC 9700)
 *   - `state` bound to the server-side session           (CSRF / login-CSRF)
 *   - `nonce` bound + validated in the ID token          (OIDC replay defense)
 *   - Full ID-token validation: signature via JWKS, iss, aud, exp, nonce,
 *     pinned algorithm                                    (OIDC Core 3.1.3.7)
 *   - Server-side code exchange; secrets from env only; least-privilege scopes
 *   - Fail closed on every error path                     (deny by default)
 *
 * This is HARDENED best practice, not a guarantee. No auth flow is unhackable.
 *
 * Dependencies (vetted, maintained):
 *   npm i jose
 * `jose` provides JWKS fetching/caching with `kid` rotation and strict,
 * algorithm-pinned JWT verification (`jwtVerify`). Do NOT hand-roll JWT
 * verification or base64-decode tokens to "read" claims.
 *
 * Node >= 18 (global `fetch`, `crypto.webcrypto`). Uses only the standard
 * `node:crypto` for CSPRNG + constant-time compare.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  createRemoteJWKSet,
  jwtVerify,
  type JWTPayload,
  type JWTVerifyGetKey,
} from "jose";

/* ----------------------------------------------------------------------------
 * Configuration (all secrets come from the environment / a secrets manager).
 * Never hardcode client secrets. Never commit a real .env.
 * -------------------------------------------------------------------------- */

export interface OIDCDiscovery {
  /** The exact issuer string; the ID token's `iss` MUST equal this. */
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  /** Optional: revocation/userinfo/end_session endpoints if you use them. */
  revocation_endpoint?: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
}

export interface OAuthClientConfig {
  discovery: OIDCDiscovery;
  /** OAuth client_id (not secret, but env-driven for parity). */
  clientId: string;
  /**
   * Confidential clients only. Public clients (SPA/mobile relying on PKCE)
   * leave this undefined. Read from env / secrets manager, never a literal.
   */
  clientSecret?: string;
  /** EXACT, fully-qualified, pre-registered redirect URI. No wildcards. */
  redirectUri: string;
  /** Least-privilege scopes. `openid` is required for OIDC. */
  scopes: string[];
  /**
   * Algorithms you accept for ID-token signatures. PIN these — never let the
   * token's header choose. `alg: none` is impossible here by construction.
   */
  idTokenSigningAlgs?: string[];
  /** Allowed clock skew (seconds) for exp/iat/nbf. Keep small. */
  clockToleranceSec?: number;
}

/* ----------------------------------------------------------------------------
 * Per-flow secrets that MUST be stored server-side, bound to the user's
 * session, single-use, and short-lived. They are returned to the caller by
 * `beginLogin` so the caller can persist them in *its* session store. They are
 * NEVER sent to or stored in the browser (no cookies, no hidden fields).
 * -------------------------------------------------------------------------- */

export interface PkceFlowState {
  /** High-entropy PKCE secret; proves possession at token exchange. */
  codeVerifier: string;
  /** CSRF binding; must exactly match the `state` returned on callback. */
  state: string;
  /** OIDC replay binding; must equal the ID token's `nonce` claim. */
  nonce: string;
  /** Unix ms when this flow was created; enforce a short TTL on callback. */
  createdAt: number;
}

export interface BeginLoginResult {
  /** Redirect the user-agent here (302). */
  authorizationUrl: string;
  /** Persist this in the server-side session keyed to this browser. */
  flowState: PkceFlowState;
}

export interface VerifiedLogin {
  /** Validated OIDC claims — safe to trust AFTER this returns. */
  claims: JWTPayload & { sub: string; nonce?: string };
  /** Raw tokens — store SERVER-SIDE only; never expose to the browser. */
  tokens: TokenResponse;
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

/* ----------------------------------------------------------------------------
 * Small crypto helpers (CSPRNG + PKCE + constant-time compare).
 * -------------------------------------------------------------------------- */

/** URL-safe base64 without padding (RFC 7636 / RFC 4648 §5). */
function base64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Cryptographically random, URL-safe token. 32 bytes ≈ 256 bits of entropy. */
function randomToken(bytes = 32): string {
  return base64url(randomBytes(bytes));
}

/**
 * RFC 7636 §4.1: code_verifier is 43–128 chars from the unreserved set.
 * 32 random bytes -> 43 base64url chars. Always S256; `plain` is never used.
 */
function createCodeVerifier(): string {
  return randomToken(32);
}

/** RFC 7636 §4.2: code_challenge = BASE64URL(SHA256(ASCII(code_verifier))). */
function deriveCodeChallenge(codeVerifier: string): string {
  return base64url(createHash("sha256").update(codeVerifier, "ascii").digest());
}

/**
 * Constant-time string compare to avoid timing side-channels when matching
 * `state`/`nonce`. Length-prefixes are not secret, so an early length-mismatch
 * return does not leak; the byte comparison itself is constant-time.
 */
function constantTimeEquals(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/* ----------------------------------------------------------------------------
 * The client.
 * -------------------------------------------------------------------------- */

export class OAuthError extends Error {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = "OAuthError";
  }
}

export class OAuthClient {
  private readonly cfg: Required<Pick<OAuthClientConfig,
    "discovery" | "clientId" | "redirectUri" | "scopes" | "idTokenSigningAlgs" | "clockToleranceSec">>
    & Pick<OAuthClientConfig, "clientSecret">;

  /** JWKS resolver: fetches + caches the IdP's keys, honoring `kid` rotation. */
  private readonly jwks: JWTVerifyGetKey;

  /** Flow TTL: a started login must be completed promptly. Fail closed after. */
  private readonly flowTtlMs = 10 * 60 * 1000; // 10 minutes

  constructor(config: OAuthClientConfig) {
    if (!config.clientId) throw new OAuthError("clientId is required");
    if (!/^https:\/\//.test(config.redirectUri)) {
      // TLS-only redirect (localhost http is fine for dev; enforce https in prod).
      if (!/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(config.redirectUri)) {
        throw new OAuthError("redirectUri must be https (or localhost for dev)");
      }
    }
    this.cfg = {
      discovery: config.discovery,
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      redirectUri: config.redirectUri,
      scopes: config.scopes.length ? config.scopes : ["openid"],
      // Pin to asymmetric algs. Never include "none". Never accept HS* from a
      // public JWKS (key-confusion risk).
      idTokenSigningAlgs: config.idTokenSigningAlgs ?? ["RS256", "ES256"],
      clockToleranceSec: config.clockToleranceSec ?? 60,
    };
    this.jwks = createRemoteJWKSet(new URL(this.cfg.discovery.jwks_uri));
  }

  /**
   * STEP 1 — begin login.
   * Generates fresh PKCE/state/nonce, builds the authorize URL, and returns the
   * flow secrets for the caller to store SERVER-SIDE (session), bound to this
   * browser. Returns nothing the browser should keep beyond the redirect.
   */
  beginLogin(extraParams: Record<string, string> = {}): BeginLoginResult {
    const codeVerifier = createCodeVerifier();
    const codeChallenge = deriveCodeChallenge(codeVerifier);
    const state = randomToken(32); // CSRF binding
    const nonce = randomToken(32); // OIDC replay binding

    const url = new URL(this.cfg.discovery.authorization_endpoint);
    const params = url.searchParams;
    params.set("response_type", "code"); // Authorization Code flow ONLY (no implicit)
    params.set("client_id", this.cfg.clientId);
    params.set("redirect_uri", this.cfg.redirectUri); // exact, pre-registered
    params.set("scope", this.cfg.scopes.join(" ")); // least privilege
    params.set("state", state);
    params.set("nonce", nonce);
    params.set("code_challenge", codeChallenge);
    params.set("code_challenge_method", "S256"); // never "plain"
    for (const [k, v] of Object.entries(extraParams)) params.set(k, v);

    return {
      authorizationUrl: url.toString(),
      flowState: { codeVerifier, state, nonce, createdAt: Date.now() },
    };
  }

  /**
   * STEP 2 — handle the callback. FAIL CLOSED on any anomaly.
   *
   * @param callbackParams query params received at the redirect URI
   * @param flowState      the per-flow secrets you stored in STEP 1 for THIS session
   *
   * Throws OAuthError on any failure (the caller treats every throw as "login
   * denied" — never fall through to an authenticated session).
   */
  async handleCallback(
    callbackParams: URLSearchParams | Record<string, string | undefined>,
    flowState: PkceFlowState | undefined,
  ): Promise<VerifiedLogin> {
    const get = (k: string): string | undefined =>
      callbackParams instanceof URLSearchParams
        ? callbackParams.get(k) ?? undefined
        : callbackParams[k];

    // 2a. The IdP signaled an error -> deny.
    const idpError = get("error");
    if (idpError) {
      throw new OAuthError(`IdP returned error: ${idpError}${get("error_description") ? ` (${get("error_description")})` : ""}`);
    }

    // 2b. No started flow / expired flow -> deny (fail closed).
    if (!flowState) throw new OAuthError("no PKCE flow state for this session");
    if (Date.now() - flowState.createdAt > this.flowTtlMs) {
      throw new OAuthError("login flow expired; restart authentication");
    }

    // 2c. CSRF: state MUST be present and match (constant-time).
    const returnedState = get("state");
    if (!returnedState || !constantTimeEquals(returnedState, flowState.state)) {
      throw new OAuthError("state mismatch (possible CSRF) — login denied");
    }

    // 2d. Optional mix-up defense (RFC 9700 §4.4): if the IdP returns `iss`,
    // it MUST match our configured issuer.
    const returnedIss = get("iss");
    if (returnedIss && returnedIss !== this.cfg.discovery.issuer) {
      throw new OAuthError("issuer mismatch on callback (possible IdP mix-up)");
    }

    // 2e. Authorization code present?
    const code = get("code");
    if (!code) throw new OAuthError("missing authorization code");

    // 2f. Exchange code for tokens SERVER-SIDE, presenting the PKCE verifier.
    const tokens = await this.exchangeCode(code, flowState.codeVerifier);

    // 2g. OIDC: require and fully validate the ID token before trusting claims.
    if (!tokens.id_token) {
      throw new OAuthError("no id_token returned (is `openid` in your scopes?)");
    }
    const claims = await this.verifyIdToken(tokens.id_token, flowState.nonce);

    // (Optional but recommended) verify access-token binding via `at_hash` if
    // your IdP issues it; omitted here for brevity. Refer to OIDC Core 3.1.3.6.

    return {
      claims: claims as VerifiedLogin["claims"],
      tokens, // store SERVER-SIDE only
    };
  }

  /**
   * Token exchange (RFC 6749 §4.1.3 + RFC 7636 §4.5). Server-to-server, TLS.
   * Public clients send only the verifier; confidential clients additionally
   * authenticate (here: client_secret_basic). The verifier proves the caller is
   * the same party that started the flow, so a stolen `code` alone is useless.
   */
  private async exchangeCode(code: string, codeVerifier: string): Promise<TokenResponse> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.cfg.redirectUri, // must match the authorize request
      client_id: this.cfg.clientId,
      code_verifier: codeVerifier, // PKCE proof
    });

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };

    // Confidential client: authenticate with client_secret_basic (preferred to
    // putting the secret in the body). Secret comes from env — never a literal.
    if (this.cfg.clientSecret) {
      const basic = Buffer.from(
        `${encodeURIComponent(this.cfg.clientId)}:${encodeURIComponent(this.cfg.clientSecret)}`,
      ).toString("base64");
      headers.Authorization = `Basic ${basic}`;
    }

    let res: Response;
    try {
      res = await fetch(this.cfg.discovery.token_endpoint, {
        method: "POST",
        headers,
        body: body.toString(),
        // Defense-in-depth: cap the time we wait; fail closed on timeout.
        signal: AbortSignal.timeout(10_000),
      });
    } catch (e) {
      throw new OAuthError("token endpoint unreachable", e); // fail closed
    }

    if (!res.ok) {
      // Do not echo the raw IdP body to end users; log server-side instead.
      throw new OAuthError(`token exchange failed: HTTP ${res.status}`);
    }

    const json = (await res.json()) as TokenResponse;
    if (!json.access_token) throw new OAuthError("token response missing access_token");
    return json;
  }

  /**
   * Full ID-token validation (OIDC Core §3.1.3.7). `jwtVerify` checks the
   * signature against the JWKS with the PINNED algorithm list, plus iss/aud/exp.
   * We then explicitly check `nonce` (and `azp` if present). Any failure throws.
   */
  private async verifyIdToken(idToken: string, expectedNonce: string): Promise<JWTPayload> {
    let result;
    try {
      result = await jwtVerify(idToken, this.jwks, {
        issuer: this.cfg.discovery.issuer, // iss must match exactly
        audience: this.cfg.clientId, // aud must contain our client_id
        algorithms: this.cfg.idTokenSigningAlgs, // pinned; rejects alg:none / unexpected
        clockTolerance: this.cfg.clockToleranceSec, // small exp/iat/nbf skew
      });
    } catch (e) {
      throw new OAuthError("ID token verification failed", e); // signature/iss/aud/exp
    }

    const claims = result.payload;

    // Nonce binding: replay defense. Constant-time compare.
    if (typeof claims.nonce !== "string" || !constantTimeEquals(claims.nonce, expectedNonce)) {
      throw new OAuthError("ID token nonce mismatch (possible replay) — login denied");
    }

    // azp (authorized party), when present, must be our client_id.
    if (claims.azp !== undefined && claims.azp !== this.cfg.clientId) {
      throw new OAuthError("ID token azp mismatch");
    }

    if (typeof claims.sub !== "string" || claims.sub.length === 0) {
      throw new OAuthError("ID token missing subject (sub)");
    }

    return claims;
  }
}

/* ----------------------------------------------------------------------------
 * Factory — wires config from the environment. No secrets in code.
 *
 * In production, fetch the discovery document from
 *   `${ISSUER}/.well-known/openid-configuration`
 * once at startup (cache it) instead of hardcoding endpoints.
 * -------------------------------------------------------------------------- */

export function oauthClientFromEnv(): OAuthClient {
  const required = (k: string): string => {
    const v = process.env[k];
    if (!v) throw new OAuthError(`missing required env var: ${k}`);
    return v;
  };

  return new OAuthClient({
    discovery: {
      issuer: required("OIDC_ISSUER"),
      authorization_endpoint: required("OIDC_AUTHORIZATION_ENDPOINT"),
      token_endpoint: required("OIDC_TOKEN_ENDPOINT"),
      jwks_uri: required("OIDC_JWKS_URI"),
    },
    clientId: required("OIDC_CLIENT_ID"),
    clientSecret: process.env.OIDC_CLIENT_SECRET || undefined, // optional (public clients)
    redirectUri: required("OIDC_REDIRECT_URI"),
    scopes: (process.env.OIDC_SCOPES ?? "openid profile email").split(/\s+/).filter(Boolean),
  });
}

/* ============================================================================
 * FRAMEWORK ADAPTERS (illustrative; adapt session storage to your stack).
 *
 * Session requirements (see ../authn-session if present):
 *   - server-side session store (Redis/DB), opaque session id in a cookie
 *   - cookie flags: HttpOnly; Secure; SameSite=Lax; Path=/; `__Host-` prefix
 *   - tokens persisted server-side in the session, NEVER sent to the browser
 * ==========================================================================*/

/* --- Express ---------------------------------------------------------------
import type { Request, Response } from "express";
const oauth = oauthClientFromEnv();

// GET /auth/login
export async function expressLogin(req: Request, res: Response) {
  const { authorizationUrl, flowState } = oauth.beginLogin();
  req.session.oauthFlow = flowState;          // server-side session only
  res.redirect(302, authorizationUrl);
}

// GET /auth/callback
export async function expressCallback(req: Request, res: Response) {
  const flow = req.session.oauthFlow;
  delete req.session.oauthFlow;               // single-use: consume immediately
  try {
    const { claims, tokens } = await oauth.handleCallback(
      new URLSearchParams(req.query as Record<string, string>), flow,
    );
    // Establish YOUR app session. Store tokens server-side, keyed to the session.
    req.session.regenerate(() => {            // rotate session id (fixation defense)
      req.session.user = { sub: claims.sub, email: claims.email };
      req.session.oidcTokens = tokens;        // server-side only
      res.redirect(302, "/");
    });
  } catch {
    res.status(401).send("Login failed");     // fail closed; no internals leaked
  }
}
--------------------------------------------------------------------------- */

/* --- Fastify ---------------------------------------------------------------
const oauth = oauthClientFromEnv();
app.get("/auth/login", async (req, reply) => {
  const { authorizationUrl, flowState } = oauth.beginLogin();
  req.session.oauthFlow = flowState;
  return reply.redirect(authorizationUrl);
});
app.get("/auth/callback", async (req, reply) => {
  const flow = req.session.oauthFlow;
  req.session.oauthFlow = undefined;
  try {
    const { claims, tokens } = await oauth.handleCallback(
      new URLSearchParams(req.query as Record<string, string>), flow,
    );
    req.session.user = { sub: claims.sub };
    req.session.oidcTokens = tokens;
    return reply.redirect("/");
  } catch {
    return reply.code(401).send("Login failed"); // fail closed
  }
});
--------------------------------------------------------------------------- */

/* --- Next.js App Router (Route Handlers) -----------------------------------
// app/auth/login/route.ts
import { cookies } from "next/headers";
const oauth = oauthClientFromEnv();
export async function GET() {
  const { authorizationUrl, flowState } = oauth.beginLogin();
  // Store flowState in your SERVER-SIDE session (iron-session / DB), NOT a
  // client-readable cookie. The example writes only an opaque, hardened cookie.
  await saveFlowToServerSession(flowState); // your impl
  return Response.redirect(authorizationUrl, 302);
}
// app/auth/callback/route.ts
export async function GET(req: Request) {
  const flow = await consumeFlowFromServerSession(); // single-use
  try {
    const { claims, tokens } = await oauth.handleCallback(
      new URL(req.url).searchParams, flow,
    );
    await createAppSession({ sub: claims.sub }, tokens); // tokens server-side
    return Response.redirect("/", 302);
  } catch {
    return new Response("Login failed", { status: 401 }); // fail closed
  }
}
--------------------------------------------------------------------------- */
