/**
 * Data access layer.
 *
 * SECURITY: All SQL is parameterized via node-postgres ($1, $2, ...). String
 * concatenation of user input into SQL is NEVER done here. OWASP A03:2021
 * Injection — parameterized queries are the primary defense against SQLi.
 *
 * To keep the starter runnable with zero infra, when DATABASE_URL is unset we
 * fall back to a small in-memory repository with identical method signatures.
 * The in-memory store is for local dev/demo ONLY — it is not persistent and
 * not safe for multi-process deployments.
 */
import { Pool } from 'pg';
import { env } from '../config/env';
import { logger } from '../config/logger';
import { randomUUID } from 'node:crypto';

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string;
  createdAt: string;
}

export interface NoteRecord {
  id: string;
  ownerId: string;
  title: string;
  body: string;
  createdAt: string;
  updatedAt: string;
}

export interface UserRepository {
  findByEmail(email: string): Promise<UserRecord | null>;
  findById(id: string): Promise<UserRecord | null>;
  create(email: string, passwordHash: string): Promise<UserRecord>;
  updatePassword(id: string, passwordHash: string): Promise<void>;
}

export interface NoteRepository {
  create(ownerId: string, title: string, body: string): Promise<NoteRecord>;
  findById(id: string): Promise<NoteRecord | null>;
  listByOwner(ownerId: string): Promise<NoteRecord[]>;
  delete(id: string): Promise<void>;
}

/* -------------------------------------------------------------------------- */
/* Postgres-backed repositories (parameterized only)                          */
/* -------------------------------------------------------------------------- */

let pool: Pool | null = null;

function getPool(): Pool {
  if (!pool) {
    pool = new Pool({
      connectionString: env.DATABASE_URL,
      // Conservative pool — tune for your workload.
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
      // Require TLS to the DB in production. Operators should supply a CA.
      ssl: env.NODE_ENV === 'production' ? { rejectUnauthorized: true } : undefined,
    });
    pool.on('error', (err) => logger.error({ err }, 'Unexpected idle Postgres client error'));
  }
  return pool;
}

const pgUsers: UserRepository = {
  async findByEmail(email) {
    const { rows } = await getPool().query<UserRecord>(
      'SELECT id, email, password_hash AS "passwordHash", created_at AS "createdAt" FROM users WHERE email = $1',
      [email],
    );
    return rows[0] ?? null;
  },
  async findById(id) {
    const { rows } = await getPool().query<UserRecord>(
      'SELECT id, email, password_hash AS "passwordHash", created_at AS "createdAt" FROM users WHERE id = $1',
      [id],
    );
    return rows[0] ?? null;
  },
  async create(email, passwordHash) {
    const { rows } = await getPool().query<UserRecord>(
      `INSERT INTO users (id, email, password_hash, created_at)
       VALUES ($1, $2, $3, now())
       RETURNING id, email, password_hash AS "passwordHash", created_at AS "createdAt"`,
      [randomUUID(), email, passwordHash],
    );
    // RETURNING guarantees exactly one row on success.
    return rows[0]!;
  },
  async updatePassword(id, passwordHash) {
    await getPool().query('UPDATE users SET password_hash = $1 WHERE id = $2', [passwordHash, id]);
  },
};

const pgNotes: NoteRepository = {
  async create(ownerId, title, body) {
    const { rows } = await getPool().query<NoteRecord>(
      `INSERT INTO notes (id, owner_id, title, body, created_at, updated_at)
       VALUES ($1, $2, $3, $4, now(), now())
       RETURNING id, owner_id AS "ownerId", title, body, created_at AS "createdAt", updated_at AS "updatedAt"`,
      [randomUUID(), ownerId, title, body],
    );
    return rows[0]!;
  },
  async findById(id) {
    const { rows } = await getPool().query<NoteRecord>(
      `SELECT id, owner_id AS "ownerId", title, body, created_at AS "createdAt", updated_at AS "updatedAt"
       FROM notes WHERE id = $1`,
      [id],
    );
    return rows[0] ?? null;
  },
  async listByOwner(ownerId) {
    const { rows } = await getPool().query<NoteRecord>(
      `SELECT id, owner_id AS "ownerId", title, body, created_at AS "createdAt", updated_at AS "updatedAt"
       FROM notes WHERE owner_id = $1 ORDER BY created_at DESC`,
      [ownerId],
    );
    return rows;
  },
  async delete(id) {
    await getPool().query('DELETE FROM notes WHERE id = $1', [id]);
  },
};

/* -------------------------------------------------------------------------- */
/* In-memory fallback (dev/demo only)                                         */
/* -------------------------------------------------------------------------- */

const memUsersById = new Map<string, UserRecord>();
const memUsersByEmail = new Map<string, string>(); // email -> id
const memNotes = new Map<string, NoteRecord>();

const memUsers: UserRepository = {
  async findByEmail(email) {
    const id = memUsersByEmail.get(email);
    return id ? (memUsersById.get(id) ?? null) : null;
  },
  async findById(id) {
    return memUsersById.get(id) ?? null;
  },
  async create(email, passwordHash) {
    const rec: UserRecord = { id: randomUUID(), email, passwordHash, createdAt: new Date().toISOString() };
    memUsersById.set(rec.id, rec);
    memUsersByEmail.set(email, rec.id);
    return rec;
  },
  async updatePassword(id, passwordHash) {
    const rec = memUsersById.get(id);
    if (rec) memUsersById.set(id, { ...rec, passwordHash });
  },
};

const memNotesRepo: NoteRepository = {
  async create(ownerId, title, body) {
    const now = new Date().toISOString();
    const rec: NoteRecord = { id: randomUUID(), ownerId, title, body, createdAt: now, updatedAt: now };
    memNotes.set(rec.id, rec);
    return rec;
  },
  async findById(id) {
    return memNotes.get(id) ?? null;
  },
  async listByOwner(ownerId) {
    return [...memNotes.values()]
      .filter((n) => n.ownerId === ownerId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  },
  async delete(id) {
    memNotes.delete(id);
  },
};

/* -------------------------------------------------------------------------- */

const usingPostgres = Boolean(env.DATABASE_URL);

if (!usingPostgres) {
  logger.warn(
    'DATABASE_URL not set — using in-memory store (NOT persistent, dev/demo only). See README to wire up Postgres.',
  );
}

export const users: UserRepository = usingPostgres ? pgUsers : memUsers;
export const notes: NoteRepository = usingPostgres ? pgNotes : memNotesRepo;

export async function pingDb(): Promise<boolean> {
  if (!usingPostgres) return true; // in-memory is always "up"
  try {
    await getPool().query('SELECT 1');
    return true;
  } catch (err) {
    logger.error({ err }, 'Database health check failed');
    return false;
  }
}

export async function closeDb(): Promise<void> {
  if (pool) {
    await pool.end();
    pool = null;
  }
}
