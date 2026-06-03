/**
 * Zod schemas for auth inputs. `.strict()` rejects unexpected keys.
 *
 * Password policy follows the spirit of NIST SP 800-63B: length over arbitrary
 * composition rules. We require a reasonable minimum length and cap the max to
 * bound hashing cost (very long inputs can be a DoS vector against the KDF).
 */
import { z } from 'zod';

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .email('Must be a valid email address')
  .max(254); // RFC 5321 max length

export const passwordSchema = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  .max(128, 'Password must be at most 128 characters');

export const registerBody = z
  .object({
    email: emailSchema,
    password: passwordSchema,
  })
  .strict();

export const loginBody = z
  .object({
    email: emailSchema,
    // Don't enforce policy on login (existing passwords may predate it); just
    // bound the length to protect the KDF.
    password: z.string().min(1).max(128),
  })
  .strict();

export const refreshBody = z
  .object({
    // Optional: the refresh token normally arrives via httpOnly cookie. Allow a
    // body field too for non-browser clients.
    refreshToken: z.string().min(1).optional(),
  })
  .strict();

export const changePasswordBody = z
  .object({
    currentPassword: z.string().min(1).max(128),
    newPassword: passwordSchema,
  })
  .strict();

export type RegisterBody = z.infer<typeof registerBody>;
export type LoginBody = z.infer<typeof loginBody>;
export type ChangePasswordBody = z.infer<typeof changePasswordBody>;
