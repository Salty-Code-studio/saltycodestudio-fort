import { z } from 'zod';

export const noteIdParam = z
  .object({
    id: z.string().uuid('Note id must be a valid UUID'),
  })
  .strict();

export const createNoteBody = z
  .object({
    title: z.string().trim().min(1, 'Title is required').max(200),
    body: z.string().max(10_000).default(''),
  })
  .strict();

export type CreateNoteBody = z.infer<typeof createNoteBody>;
