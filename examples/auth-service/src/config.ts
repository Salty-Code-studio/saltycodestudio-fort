/**
 * config.ts — fail-closed configuration for auth-service (TypeScript / node-ts)
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * Every secret is loaded from the environment / a secrets manager and NEVER
 * hardcoded (repo code standard; OWASP A05 / Secrets Management). If a required
 * secret is missing or too weak, we REFUSE TO BOOT — an auth service with a
 * half-configured signing or pepper setup is worse than down.
 *
 * Patterns: patterns/secrets-management, patterns/authn-jwt, patterns/password-hashing.
 */

import { importPKCS8, importSPKI } from 'jose';

/**
 * The key type `jose` resolves to. jose v6 returns the Web Crypto `CryptoKey`;
 * older v5 returns its `KeyLike` alias. We derive it from the function's own
 * return type so this file is correct on either version (no hardcoded type).
 */
export type VerificationKey = Awaited<ReturnType<typeof importSPKI>>;
export type SigningKey = Awaited<ReturnType<typeof importPKCS8>>;

/** The ONE signing algorithm we issue and verify. Asymmetric => verifiers hold
 *  only the public key (least privilege). This is the load-bearing allowlist
 *  that kills `alg:none` and RS256<->HS256 confusion. (RFC 8725) */
export const SIGNING_ALG = 'ES256' as const;

/** Secure-by-default lifetimes. Short access TTL bounds a leak to minutes. */
export const TTL = {
  accessSeconds: 10 * 60, //  10 min — per-request credential
  refreshAbsoluteSeconds: 7 * 24 * 60 * 60, //   7 days — family hard cap
  refreshIdleSeconds: 24 * 60 * 60, //  24 h   — idle window
  mfaChallengeSeconds: 5 * 60, //   5 min — between password and MFA
  magicLinkSeconds: 10 * 60, //  10 min — single-use
  passwordResetSeconds: 15 * 60, //  15 min — single-use
  emailVerifySeconds: 24 * 60 * 60, //  24 h
  clockToleranceSeconds: 30, //   tiny skew leeway only
} as const;

function required(value: string | undefined, name: string): string {
  if (!value || value.trim() === '') {
    // Fail-closed: do not start with a missing security-critical secret.
    throw new Error(`Missing required env var ${name} (refusing to start, fail-closed)`);
  }
  return value;
}

function requireMinLength(value: string, name: string, minBytes: number): string {
  if (Buffer.byteLength(value, 'utf8') < minBytes) {
    throw new Error(`${name} is too short (need >= ${minBytes} bytes of entropy)`);
  }
  return value;
}

export interface AppConfig {
  issuer: string; // who mints tokens, e.g. "https://auth.example.com"
  audience: string; // THIS service's audience, e.g. "api://example"
  activeKid: string; // `kid` of the active signing key (rotation)
  privateKey: SigningKey; // signing key (issuer side only)
  publicKeysByKid: Record<string, VerificationKey>; // verify-key allowlist by kid
  /** HMAC pepper for password hashing — stored SEPARATELY from the DB so a
   *  hash-column leak alone cannot be cracked. (patterns/password-hashing) */
  passwordPepper: Buffer;
  /** Server-side secret for HMAC'ing opaque tokens before storage (extra layer).*/
  tokenHashPepper: Buffer;
  /** OAuth redirect base — used to build/validate exact redirect URIs. */
  publicBaseUrl: string;
}

/**
 * Load and validate all configuration. Throws (fail-closed) on any problem.
 * Keys are PEM strings; peppers are base64 from the secrets manager.
 */
export async function loadConfig(env: NodeJS.ProcessEnv = process.env): Promise<AppConfig> {
  const issuer = required(env.AUTH_ISSUER, 'AUTH_ISSUER');
  const audience = required(env.AUTH_AUDIENCE, 'AUTH_AUDIENCE');
  const activeKid = required(env.JWT_ACTIVE_KID, 'JWT_ACTIVE_KID');
  const publicBaseUrl = required(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL');

  const privatePem = required(env.JWT_PRIVATE_KEY_PEM, 'JWT_PRIVATE_KEY_PEM');
  const publicPem = required(env.JWT_PUBLIC_KEY_PEM, 'JWT_PUBLIC_KEY_PEM');

  const privateKey = await importPKCS8(privatePem, SIGNING_ALG);
  const publicKeysByKid: Record<string, VerificationKey> = {
    [activeKid]: await importSPKI(publicPem, SIGNING_ALG),
  };
  // Optional previous key kept live for zero-downtime rotation.
  if (env.JWT_PREVIOUS_KID && env.JWT_PREVIOUS_PUBLIC_KEY_PEM) {
    publicKeysByKid[env.JWT_PREVIOUS_KID] = await importSPKI(
      env.JWT_PREVIOUS_PUBLIC_KEY_PEM,
      SIGNING_ALG,
    );
  }

  // Peppers are high-entropy random bytes; require a real minimum.
  const passwordPepper = Buffer.from(
    requireMinLength(required(env.PASSWORD_PEPPER_B64, 'PASSWORD_PEPPER_B64'), 'PASSWORD_PEPPER_B64', 44),
    'base64',
  );
  const tokenHashPepper = Buffer.from(
    requireMinLength(required(env.TOKEN_HASH_PEPPER_B64, 'TOKEN_HASH_PEPPER_B64'), 'TOKEN_HASH_PEPPER_B64', 44),
    'base64',
  );

  return {
    issuer,
    audience,
    activeKid,
    privateKey,
    publicKeysByKid,
    passwordPepper,
    tokenHashPepper,
    publicBaseUrl,
  };
}
