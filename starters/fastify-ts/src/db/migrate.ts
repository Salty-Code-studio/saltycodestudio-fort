/**
 * Minimal idempotent schema bootstrap. For real projects use a dedicated
 * migration tool (node-pg-migrate, Drizzle, Prisma Migrate). This exists so the
 * starter is runnable end-to-end. All DDL is static -- no user input.
 */
import { pool } from './pool.js';

const DDL = /* sql */ `
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Server-side store for refresh tokens AND sessions. We persist only a HASH of
-- the opaque token, never the token itself. Enables revocation/rotation.
CREATE TABLE IF NOT EXISTS auth_tokens (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('refresh','session')),
  token_hash  TEXT NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_user ON auth_tokens(user_id);

-- Sample owned resource for the ownership/authz demo.
CREATE TABLE IF NOT EXISTS notes (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner_id);
`;

async function main(): Promise<void> {
  await pool.query(DDL);
  // eslint-disable-next-line no-console -- standalone CLI script
  console.log('[migrate] schema is up to date');
  await pool.end();
}

main().catch((err: unknown) => {
  // eslint-disable-next-line no-console -- standalone CLI script
  console.error('[migrate] failed', err);
  process.exit(1);
});
