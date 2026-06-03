/**
 * Request validation schemas (zod) -- validate at the trust boundary.
 *
 * NEVER trust client input. Every body/param/query crossing into the app is
 * parsed here; unknown keys are stripped (.strict() rejects unexpected keys).
 * Strong password policy follows OWASP Authentication guidance (length-first).
 */
import { z } from 'zod';

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(254) // RFC 5321 local+domain practical max
  .email();

// Length is the dominant factor for password strength. Require >= 12 chars,
// cap length to bound Argon2 cost / DoS, and forbid obvious whitespace-only.
export const passwordSchema = z
  .string()
  .min(12, 'password must be at least 12 characters')
  .max(128, 'password must be at most 128 characters')
  .refine((v) => v.trim().length >= 12, 'password cannot be mostly whitespace');

export const registerBody = z
  .object({
    email: emailSchema,
    password: passwordSchema,
  })
  .strict();

export const loginBody = z
  .object({
    email: emailSchema,
    // For login we only check non-empty + max length (don't reveal policy).
    password: z.string().min(1).max(128),
  })
  .strict();

export const refreshBody = z
  .object({
    refreshToken: z.string().min(20).max(512),
  })
  .strict();

export const idParam = z
  .object({
    id: z.string().uuid('must be a valid UUID'),
  })
  .strict();

export const createNoteBody = z
  .object({
    title: z.string().trim().min(1).max(200),
    body: z.string().max(10_000).default(''),
  })
  .strict();

export type RegisterBody = z.infer<typeof registerBody>;
export type LoginBody = z.infer<typeof loginBody>;
export type RefreshBody = z.infer<typeof refreshBody>;
export type CreateNoteBody = z.infer<typeof createNoteBody>;
