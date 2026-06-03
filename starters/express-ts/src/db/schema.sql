-- Schema for the fort-express-ts starter (Postgres).
-- Apply with:  psql "$DATABASE_URL" -f src/db/schema.sql
--
-- Security notes:
--  * password_hash stores an Argon2id encoded hash, never a plaintext password.
--  * email is CITEXT-normalized at the app layer (lowercased) before insert.
--  * UUID primary keys avoid enumerable sequential IDs (defense against IDOR
--    enumeration; authz is still enforced in code — IDs are not a secret).

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
  id            UUID PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS notes (
  id         UUID PRIMARY KEY,
  owner_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS notes_owner_id_idx ON notes (owner_id);
