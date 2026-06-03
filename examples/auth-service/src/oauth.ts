/**
 * oauth.ts — OAuth 2.0 / OIDC Authorization Code flow with PKCE
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * The ONLY browser-facing OAuth flow we use is Authorization Code + PKCE. We do
 * NOT use the implicit flow (deprecated, leaks tokens in URLs).
 *
 * Controls (patterns/authn-oauth-pkce):
 *   - PKCE S256: a per-request CSPRNG `code_verifier`; only its SHA-256
 *     `code_challenge` goes to the IdP. An intercepted authorization code is
 *     useless without the verifier. (RFC 7636)
 *   - `state`: single-use, high-entropy, stored server-side (hashed) and
 *     verified at callback -> CSRF defense for the redirect. (RFC 6749 §10.12)
 *   - OIDC `nonce`: bound into the request and required to match the ID token,
 *     defeating ID-token replay. (OIDC Core §15.5.2)
 *   - Provider + redirect-URI ALLOWLISTS: we never build an authorize/token URL
 *     from client input, and never fetch a token-controlled URL (SSRF guard —
 *     see patterns/ssrf-prevention). Endpoints are pinned per provider.
 *   - ID-token verification: pinned algorithm allowlist, `iss`/`aud`/`exp`,
 *     `nonce` match. (RFC 8725)
 *
 * Dependency: `jose` (JWKS + JWT verify).  npm i jose
 * Refs: RFC 6749, RFC 7636 (PKCE), OIDC Core, RFC 8725, RFC 9700, OWASP A07/A10.
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { TTL, type AppConfig } from './config';
import type { AuthStore, OAuthFlowRecord } from './store';

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/**
 * Per-provider configuration. Endpoints are PINNED here, never derived from
 * client input or from a token-controlled discovery URL. `allowedSigningAlgs`
 * is the verifier allowlist for the ID token.
 */
export interface OAuthProviderConfig {
  name: string; // matched against the allowlist (deny by default)
  authorizeUrl: string; // pinned
  tokenUrl: string; // pinned
  jwksUri: string; // pinned (for ID-token signature verification)
  issuer: string; // expected `iss` of the ID token
  clientId: string;
  clientSecret: string; // from secrets manager; confidential client
  scopes: string[]; // least privilege — request the minimum
  allowedSigningAlgs: string[]; // e.g. ['RS256'] — pin, never accept 'none'
}

/** Server-side allowlist of providers. Anything not here is denied. */
export type ProviderRegistry = Readonly<Record<string, OAuthProviderConfig>>;

function base64url(buf: Buffer): string {
  return buf.toString('base64url');
}

function pkceChallenge(verifier: string): string {
  return base64url(createHash('sha256').update(verifier).digest());
}

function hmacHex(value: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(value, 'utf8').digest('hex');
}

function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/** The EXACT redirect URI we register with each IdP and re-send at exchange. */
function redirectUriFor(cfg: AppConfig, providerName: string): string {
  // Built ONLY from our own config + an allowlisted provider name. Never from
  // client input. Exact-match is what the IdP and we both enforce.
  return new URL(`/oauth/${providerName}/callback`, cfg.publicBaseUrl).toString();
}

export interface StartResult {
  /** Where to redirect the user's browser (the IdP authorize endpoint). */
  authorizeUrl: string;
  /** The `state` to return to the client only via the redirect (not stored raw).*/
  state: string;
}

/**
 * Begin the flow: generate PKCE verifier/challenge, single-use `state`, and
 * `nonce`; persist the server-side flow record (state stored HASHED); return
 * the IdP authorize URL. FAIL-CLOSED on unknown provider.
 */
export async function startOAuth(
  cfg: AppConfig,
  store: AuthStore,
  registry: ProviderRegistry,
  providerName: string,
): Promise<StartResult> {
  const provider = registry[providerName];
  if (!provider) throw new Error('Unknown OAuth provider'); // deny by default

  const codeVerifier = base64url(randomBytes(32)); // 43+ chars, RFC 7636
  const codeChallenge = pkceChallenge(codeVerifier);
  const state = base64url(randomBytes(32));
  const nonce = base64url(randomBytes(16));
  const redirectUri = redirectUriFor(cfg, provider.name);

  const rec: OAuthFlowRecord = {
    stateHash: hmacHex(state, cfg.tokenHashPepper),
    codeVerifier, // kept server-side; only the challenge is public
    nonce,
    provider: provider.name,
    redirectUri,
    consumedAt: null,
    expiresAt: nowSeconds() + TTL.mfaChallengeSeconds, // short window
  };
  await store.saveOAuthFlow(rec);

  const authorizeUrl = new URL(provider.authorizeUrl);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('client_id', provider.clientId);
  authorizeUrl.searchParams.set('redirect_uri', redirectUri);
  authorizeUrl.searchParams.set('scope', provider.scopes.join(' '));
  authorizeUrl.searchParams.set('state', state);
  authorizeUrl.searchParams.set('nonce', nonce);
  authorizeUrl.searchParams.set('code_challenge', codeChallenge);
  authorizeUrl.searchParams.set('code_challenge_method', 'S256');

  return { authorizeUrl: authorizeUrl.toString(), state };
}

export interface OAuthIdentity {
  provider: string;
  subject: string; // the IdP's stable user id (`sub`)
  email: string | null;
  emailVerified: boolean;
}

/** Cache JWKS sets per provider (jose handles rotation + caching internally). */
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function jwksFor(provider: OAuthProviderConfig) {
  let set = jwksCache.get(provider.name);
  if (!set) {
    set = createRemoteJWKSet(new URL(provider.jwksUri));
    jwksCache.set(provider.name, set);
  }
  return set;
}

/**
 * Complete the flow at the callback. Validates `state` (single-use,
 * constant-time), exchanges the code WITH the PKCE verifier, then verifies the
 * ID token (pinned alg, `iss`/`aud`/`exp`, `nonce` match). FAIL-CLOSED on any
 * mismatch. Returns the verified federated identity for local linking.
 *
 * `code` and `state` MUST already be allow-list validated (validation.ts).
 */
export async function completeOAuth(
  cfg: AppConfig,
  store: AuthStore,
  registry: ProviderRegistry,
  providerName: string,
  code: string,
  state: string,
  fetchImpl: typeof fetch = fetch,
): Promise<OAuthIdentity> {
  const provider = registry[providerName];
  if (!provider) throw new Error('Unknown OAuth provider'); // deny by default

  // 1) Validate + single-use the `state` (CSRF + replay defense).
  const stateHash = hmacHex(state, cfg.tokenHashPepper);
  const flow = await store.consumeOAuthFlow(stateHash, nowSeconds());
  if (!flow || flow.provider !== provider.name) {
    throw new Error('Invalid or expired OAuth state'); // fail-closed
  }
  if (!constantTimeEqual(flow.stateHash, stateHash)) {
    throw new Error('Invalid OAuth state');
  }

  // 2) Exchange the code for tokens, presenting the PKCE verifier. We POST to
  //    the PINNED token URL only — never a URL from the response/redirect.
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: flow.redirectUri, // EXACT match to what we sent
    client_id: provider.clientId,
    client_secret: provider.clientSecret,
    code_verifier: flow.codeVerifier,
  });
  const tokenRes = await fetchImpl(provider.tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body,
    signal: AbortSignal.timeout(5000),
  });
  if (!tokenRes.ok) throw new Error('Token exchange failed'); // fail-closed
  const tokens = (await tokenRes.json()) as { id_token?: string };
  if (!tokens.id_token) throw new Error('No id_token in response');

  // 3) Verify the ID token: PINNED algorithms, issuer, audience, then nonce.
  const { payload } = await jwtVerify(tokens.id_token, jwksFor(provider), {
    algorithms: provider.allowedSigningAlgs, // <-- pin; never 'none'
    issuer: provider.issuer,
    audience: provider.clientId,
    clockTolerance: TTL.clockToleranceSeconds,
    requiredClaims: ['sub', 'iss', 'aud', 'exp'],
  });

  // OIDC nonce binding: the ID token MUST echo the nonce we generated.
  if (typeof payload.nonce !== 'string' || !constantTimeEqual(payload.nonce, flow.nonce)) {
    throw new Error('OIDC nonce mismatch'); // replay defense, fail-closed
  }

  return {
    provider: provider.name,
    subject: String(payload.sub),
    email: typeof payload.email === 'string' ? payload.email.toLowerCase() : null,
    emailVerified: payload.email_verified === true,
  };
}
