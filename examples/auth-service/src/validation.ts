/**
 * validation.ts — allow-list input validation at the trust boundary
 * =============================================================================
 * Security philosophy (saltycodestudio-fort):
 *   defense-in-depth · secure-by-default · least privilege · fail-closed ·
 *   validate at every trust boundary · never trust client input · deny by default.
 *
 * Every request body is validated against an ALLOW-LIST schema before any
 * business logic touches it. `.strict()` rejects unknown keys, which kills
 * mass-assignment (a client cannot smuggle `roles`, `emailVerified`,
 * `isAdmin`, etc.). Size limits are explicit to bound DoS. This is the boundary
 * checkpoint from PRINCIPLES.md §5.
 *
 * Pattern: patterns/input-validation, patterns/api-bola-idor-mass-assignment.
 * OWASP: A03:2021 Injection, A04:2021 Insecure Design, ASVS V5.
 *
 * Dependency: `zod`.  npm i zod
 */

import { z } from 'zod';

/**
 * Email: bounded length, normalized to lowercase+trim AT VALIDATION TIME so the
 * rest of the system always sees a canonical value (prevents duplicate-account
 * and case-confusion bugs). We deliberately keep the regex conservative; full
 * RFC 5322 is a footgun. Real deliverability is proven by the verification flow.
 */
const email = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(254) // RFC 5321 max
  .email();

/**
 * Password: enforce a high MINIMUM length (NIST 800-63B favors length over
 * composition rules) and a sane maximum to bound Argon2 CPU/DoS. Strength and
 * breach checks happen in passwords.ts — schema only bounds size/shape.
 */
const password = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  .max(128, 'Password must be at most 128 characters');

/** 6-digit TOTP, OR a recovery code. Bounded, digits-only for TOTP. */
const totpCode = z
  .string()
  .trim()
  .regex(/^\d{6}$/, 'Invalid code');

/** Opaque tokens we hand out are base64url; bound the accepted length tightly. */
const opaqueToken = z
  .string()
  .trim()
  .min(20)
  .max(512)
  .regex(/^[A-Za-z0-9_-]+$/, 'Malformed token');

export const RegisterSchema = z
  .object({
    email,
    password,
  })
  .strict(); // <-- reject unknown keys (no `roles`, no `emailVerified` smuggling)

export const LoginSchema = z
  .object({
    email,
    password,
  })
  .strict();

export const MfaVerifySchema = z
  .object({
    challengeToken: opaqueToken,
    code: totpCode,
  })
  .strict();

export const MagicLinkRequestSchema = z
  .object({
    email,
  })
  .strict();

export const MagicLinkConsumeSchema = z
  .object({
    token: opaqueToken,
  })
  .strict();

export const PasswordResetRequestSchema = z
  .object({
    email,
  })
  .strict();

export const PasswordResetConfirmSchema = z
  .object({
    token: opaqueToken,
    newPassword: password,
  })
  .strict();

export const OAuthStartSchema = z
  .object({
    // The provider is matched against a server-side ALLOWLIST in oauth.ts;
    // here we only bound shape. Never use this value to build a URL directly.
    provider: z.string().trim().min(2).max(32).regex(/^[a-z0-9_-]+$/),
  })
  .strict();

export const OAuthCallbackSchema = z
  .object({
    code: z.string().trim().min(1).max(2048),
    state: opaqueToken,
  })
  .strict();

export type RegisterInput = z.infer<typeof RegisterSchema>;
export type LoginInput = z.infer<typeof LoginSchema>;
export type MfaVerifyInput = z.infer<typeof MfaVerifySchema>;

/**
 * Parse helper used by handlers. Returns a discriminated result so the caller
 * decides the response — we DO fail closed (reject) on any schema violation and
 * never echo raw input back (avoid reflected-XSS / info leak).
 */
export function parseStrict<T>(
  schema: z.ZodSchema<T>,
  body: unknown,
): { ok: true; data: T } | { ok: false; issues: string[] } {
  const result = schema.safeParse(body);
  if (result.success) return { ok: true, data: result.data };
  // Return generic field-level messages, not the offending values.
  return { ok: false, issues: result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`) };
}
