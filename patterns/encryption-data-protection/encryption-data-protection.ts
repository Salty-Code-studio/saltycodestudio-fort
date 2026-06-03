/**
 * encryption-data-protection.ts — saltycodestudio-fort
 * -----------------------------------------------------------------------------
 * Data protection primitives for Node.js (TypeScript). Drop-in usable from
 * Express, Fastify, or Next.js (Route Handlers / Server Actions).
 *
 * Scope of this file (defense-in-depth, secure-by-default):
 *   1. TLS everywhere — a hardened HTTPS server config + HSTS helper for the
 *      "data in transit" layer (the public network is hostile).
 *   2. Authenticated encryption at the application layer — AES-256-GCM via a
 *      versioned envelope, with a clean separation between:
 *        - a Key Encryption Key (KEK) held in a KMS/secrets manager, and
 *        - per-record Data Encryption Keys (DEKs) (envelope encryption), so the
 *          KEK can rotate without re-encrypting every row.
 *   3. Field-level encryption for sensitive PII (e.g. national ID, card-ish
 *      tokens, health notes) with a blind index so you can still look the value
 *      up without decrypting the whole table.
 *   4. Key management / rotation — keys are identified by `keyId`; ciphertext
 *      records carry the id of the key that wrote them, so multiple key
 *      versions can coexist during rotation and old data still decrypts.
 *   5. Hashing vs encryption vs tokenization — three DISTINCT operations with
 *      three distinct purposes, demonstrated and contrasted inline so callers
 *      pick the right tool (this is the most common real-world mistake).
 *
 * Threat model (STRIDE: Information disclosure / Tampering):
 *   - Attacker who exfiltrates the database must NOT get usable plaintext PII.
 *     Envelope encryption + a KEK kept OUT of the DB (in a KMS) means the stolen
 *     rows are ciphertext + wrapped DEKs the attacker cannot unwrap.
 *   - Attacker on the network must NOT read or tamper with data in transit.
 *     TLS 1.2+ (prefer 1.3) + HSTS. AES-GCM is authenticated, so tampered
 *     ciphertext fails to decrypt (fail-closed) rather than returning garbage.
 *   - "Encrypt, don't hash" and "hash, don't encrypt" confusion must be made
 *     impossible to get wrong silently.
 *
 * Honest framing: this is HARDENED, not "unhackable." It raises the cost of
 * attack and shrinks blast radius. Pair it with least-privilege DB accounts,
 * a real KMS/HSM, key rotation, logging, and TLS termination you control.
 *
 * OWASP references:
 *   - Cryptographic Storage Cheat Sheet
 *     https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
 *   - Transport Layer Security Cheat Sheet
 *     https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
 *   - HTTP Strict Transport Security Cheat Sheet
 *     https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
 *   - Key Management Cheat Sheet
 *     https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html
 *   - OWASP Top 10 A02:2021 Cryptographic Failures.
 *
 * Dependencies:
 *   Crypto + TLS come from Node's built-ins: `node:crypto`, `node:https`,
 *   `node:tls`, `node:fs`. No third-party crypto. (Do NOT roll your own.)
 *   In production, replace the LocalKekProvider below with your cloud KMS SDK
 *   (AWS KMS, GCP KMS, Azure Key Vault, or HashiCorp Vault Transit) so the KEK
 *   never lives in application memory as raw bytes.
 *
 * Required environment (NEVER hardcode — read from a secrets manager / KMS):
 *   DATA_KEK_BASE64       - DEV/local ONLY fallback Key Encryption Key, 32 bytes
 *                           base64 (AES-256). In production prefer a real KMS and
 *                           do NOT set this. Used only by LocalKekProvider.
 *   BLIND_INDEX_KEY_BASE64- HMAC key (>= 32 bytes base64) for deterministic blind
 *                           indexes. Kept out of the DB; rotating it requires
 *                           reindexing, so version it like any other key.
 * -----------------------------------------------------------------------------
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import https from "node:https";
import { constants as tlsConstants } from "node:crypto";
import type { SecureContextOptions } from "node:tls";

/* ============================================================================
 * SECTION 0 — Hashing vs Encryption vs Tokenization (pick the right tool)
 * ============================================================================
 *
 * These are NOT interchangeable. Choosing wrong is the #1 crypto-storage bug.
 *
 *   HASHING (one-way):
 *     - Purpose: prove you know a value WITHOUT being able to recover it
 *       (passwords) or to produce a stable fingerprint / blind index.
 *     - Property: irreversible. You can never get the input back.
 *     - Passwords => use a SLOW, memory-hard hash (Argon2id) — see the
 *       `password-hashing` pattern, NOT this file. Plain SHA-256 is for
 *       integrity/lookup keys ONLY, never for passwords.
 *
 *   ENCRYPTION (two-way):
 *     - Purpose: store data you MUST be able to read back later (PII, tokens,
 *       documents). Confidentiality + (with GCM) integrity.
 *     - Property: reversible WITH the key. Protect the key like crown jewels.
 *     - This file uses AES-256-GCM (authenticated) via envelope encryption.
 *
 *   TOKENIZATION (substitution / mapping):
 *     - Purpose: remove sensitive data from a system entirely by swapping it for
 *       a non-sensitive surrogate ("token"), keeping the real value in a small,
 *       tightly controlled vault (or a payment provider). Shrinks PCI/PII scope.
 *     - Property: the token has no mathematical relationship to the value; you
 *       look the value up in the vault by token. The bulk of your systems then
 *       never touch the real value at all.
 *
 * Rule of thumb:
 *   - Need to verify, not read?            -> HASH (Argon2id for passwords).
 *   - Need to read it back?                -> ENCRYPT (AES-GCM, envelope).
 *   - Want most systems to never see it?   -> TOKENIZE (vault / provider).
 * ========================================================================= */

/* ============================================================================
 * SECTION 1 — TLS everywhere (data in transit)
 * ============================================================================ */

/**
 * Hardened TLS options for a Node HTTPS server (or any `tls`-based listener).
 *
 * Secure-by-default: TLS 1.2 minimum (prefer 1.3), modern ciphers only, server
 * cipher preference honored. We do NOT downgrade, and we never disable
 * certificate verification on outbound calls (see note below).
 *
 * In most production deployments TLS is terminated at a managed load balancer /
 * ingress (ALB, Cloudflare, nginx). Even then: enforce TLS 1.2+ there, set
 * HSTS, and keep internal service-to-service hops on TLS too ("the LAN is
 * hostile" — zero trust, PRINCIPLES.md §8).
 */
export function hardenedTlsOptions(
  cert: { key: Buffer; cert: Buffer; ca?: Buffer },
): SecureContextOptions {
  return {
    key: cert.key,
    cert: cert.cert,
    ca: cert.ca,
    // Floor at TLS 1.2; allow 1.3. Refuse SSLv3 / TLS 1.0 / 1.1 (broken).
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.3",
    // Let the server choose the cipher, not the (attacker-influenced) client.
    honorCipherOrder: true,
    // Modern AEAD suites only. TLS 1.3 suites are negotiated automatically.
    ciphers: [
      "TLS_AES_256_GCM_SHA384",
      "TLS_CHACHA20_POLY1305_SHA256",
      "TLS_AES_128_GCM_SHA256",
      "ECDHE-ECDSA-AES256-GCM-SHA384",
      "ECDHE-RSA-AES256-GCM-SHA384",
      "ECDHE-ECDSA-CHACHA20-POLY1305",
      "ECDHE-RSA-CHACHA20-POLY1305",
    ].join(":"),
    // Disable legacy renegotiation and compression (CRIME/insecure reneg).
    secureOptions:
      tlsConstants.SSL_OP_NO_SSLv2 |
      tlsConstants.SSL_OP_NO_SSLv3 |
      tlsConstants.SSL_OP_NO_TLSv1 |
      tlsConstants.SSL_OP_NO_TLSv1_1 |
      tlsConstants.SSL_OP_NO_COMPRESSION |
      tlsConstants.SSL_OP_NO_RENEGOTIATION,
  };
}

/**
 * Create a hardened HTTPS server. `requestListener` is your Express/Fastify app
 * or a raw handler. Certs are read from disk paths supplied by the caller
 * (never hardcode key material; mount it from a secret).
 */
export function createHardenedHttpsServer(
  certs: { key: Buffer; cert: Buffer; ca?: Buffer },
  requestListener: https.RequestListener,
): https.Server {
  return https.createServer(hardenedTlsOptions(certs), requestListener);
}

/**
 * HSTS header value. Tells browsers to ONLY ever use HTTPS for this host.
 * Use `includeSubDomains` and `preload` only once you are certain every
 * subdomain is HTTPS-ready (preload is hard to undo). 2 years is the common
 * recommendation. Set this on every response (see the secure-headers pattern).
 *
 * Express:  res.setHeader("Strict-Transport-Security", hstsHeaderValue());
 * Fastify:  reply.header("Strict-Transport-Security", hstsHeaderValue());
 */
export function hstsHeaderValue(
  opts: { maxAgeSeconds?: number; includeSubDomains?: boolean; preload?: boolean } = {},
): string {
  const maxAge = opts.maxAgeSeconds ?? 63072000; // 2 years
  let v = `max-age=${maxAge}`;
  if (opts.includeSubDomains !== false) v += "; includeSubDomains";
  if (opts.preload) v += "; preload";
  return v;
}

/**
 * Outbound TLS reminder, encoded as a constant so it is impossible to "forget":
 * NEVER set `rejectUnauthorized: false` on outbound HTTPS/fetch. Disabling
 * certificate verification turns TLS into theater (silent MITM). If you need a
 * private CA, add it to `ca`, do not disable verification.
 */
export const OUTBOUND_TLS_REJECT_UNAUTHORIZED = true as const;

/* ============================================================================
 * SECTION 2 — Key management: KEK provider + envelope encryption
 * ============================================================================ */

/**
 * A KEK provider abstracts WHERE the Key Encryption Key lives and HOW wrapping
 * happens. In production this is your cloud KMS — the raw KEK never leaves the
 * KMS/HSM; you ask the KMS to wrap/unwrap a DEK for you. That is the whole point
 * of envelope encryption: application memory only ever holds short-lived DEKs.
 */
export interface KekProvider {
  /** Identifier of the *current* key version, e.g. "kek-2026-06" or a KMS ARN. */
  currentKeyId(): Promise<string>;
  /** Wrap (encrypt) a raw DEK under the named KEK. Returns opaque wrapped bytes. */
  wrapDek(keyId: string, dek: Buffer): Promise<Buffer>;
  /** Unwrap (decrypt) a wrapped DEK under the named KEK. */
  unwrapDek(keyId: string, wrapped: Buffer): Promise<Buffer>;
}

/**
 * LocalKekProvider — DEV / self-hosted fallback ONLY.
 *
 * It loads KEK(s) from env and wraps DEKs with AES-256-GCM locally. This keeps
 * the KEK out of the database but NOT out of application memory, so it is weaker
 * than a managed KMS/HSM. Prefer a real KMS in production; this exists so the
 * pattern is runnable and so air-gapped deployments have an honest option.
 *
 * Multiple KEK versions are supported for rotation: keep older keys readable
 * (for unwrap) while writing new data under the newest key.
 */
export class LocalKekProvider implements KekProvider {
  private readonly keys: Map<string, Buffer>;
  private readonly current: string;

  /**
   * @param keyring map of keyId -> 32-byte AES-256 key. The LAST entry (by
   *   insertion / explicit `currentKeyId`) is used for new writes.
   * @param currentKeyId which keyId to write new data with.
   */
  constructor(keyring: Record<string, Buffer>, currentKeyId: string) {
    const entries = Object.entries(keyring);
    if (entries.length === 0) throw new Error("KEK keyring is empty (fail-closed).");
    for (const [id, k] of entries) {
      if (k.length !== 32) {
        throw new Error(`KEK "${id}" must be exactly 32 bytes (AES-256). Refusing to start.`);
      }
    }
    if (!keyring[currentKeyId]) {
      throw new Error(`currentKeyId "${currentKeyId}" is not in the keyring (fail-closed).`);
    }
    this.keys = new Map(entries);
    this.current = currentKeyId;
  }

  /**
   * Build from environment. DEV/local only. Fails CLOSED if the key is missing
   * or malformed rather than silently running with weak/no encryption.
   */
  static fromEnv(): LocalKekProvider {
    const b64 = process.env.DATA_KEK_BASE64;
    if (!b64) {
      throw new Error(
        "DATA_KEK_BASE64 is not set. Set a 32-byte base64 KEK (dev) or wire a real KMS provider (prod). Fail-closed.",
      );
    }
    const key = Buffer.from(b64, "base64");
    if (key.length !== 32) {
      throw new Error("DATA_KEK_BASE64 must decode to exactly 32 bytes (AES-256). Fail-closed.");
    }
    const keyId = `local-kek:${createHash("sha256").update(key).digest("hex").slice(0, 12)}`;
    return new LocalKekProvider({ [keyId]: key }, keyId);
  }

  async currentKeyId(): Promise<string> {
    return this.current;
  }

  async wrapDek(keyId: string, dek: Buffer): Promise<Buffer> {
    const kek = this.requireKey(keyId);
    const iv = randomBytes(12); // 96-bit nonce for GCM
    const cipher = createCipheriv("aes-256-gcm", kek, iv);
    const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
    const tag = cipher.getAuthTag();
    // wrapped = iv || tag || ciphertext
    return Buffer.concat([iv, tag, ct]);
  }

  async unwrapDek(keyId: string, wrapped: Buffer): Promise<Buffer> {
    const kek = this.requireKey(keyId);
    if (wrapped.length < 12 + 16) throw new Error("Wrapped DEK is too short.");
    const iv = wrapped.subarray(0, 12);
    const tag = wrapped.subarray(12, 28);
    const ct = wrapped.subarray(28);
    const decipher = createDecipheriv("aes-256-gcm", kek, iv);
    decipher.setAuthTag(tag);
    // If anyone tampered with the wrapped DEK, .final() THROWS — fail-closed.
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  }

  private requireKey(keyId: string): Buffer {
    const k = this.keys.get(keyId);
    // Unknown keyId (e.g. a retired key not in the ring) must FAIL, not guess.
    if (!k) throw new Error(`Unknown KEK keyId "${keyId}" (fail-closed).`);
    return k;
  }
}

/**
 * The on-disk / in-DB shape of an encrypted value. Self-describing so it can be
 * decrypted years later and across key rotations. Store this as JSON, BYTEA, or
 * split columns — your choice — but keep ALL fields together.
 */
export interface EncryptedEnvelope {
  /** Format version, so the scheme can evolve without ambiguity. */
  v: 1;
  /** Algorithm marker; only AEAD ciphers are allowed. */
  alg: "AES-256-GCM";
  /** Which KEK version wrapped the DEK (drives rotation + unwrap). */
  keyId: string;
  /** DEK wrapped by the KEK (envelope encryption), base64. */
  wrappedDek: string;
  /** Random 96-bit nonce/IV for the data cipher, base64. Unique per encryption. */
  iv: string;
  /** GCM authentication tag, base64. */
  tag: string;
  /** The actual ciphertext of the plaintext value, base64. */
  ciphertext: string;
  /**
   * Optional Additional Authenticated Data context (NOT encrypted, but
   * authenticated). Bind ciphertext to its context (e.g. `user:123:ssn`) so a
   * row cannot be copied to another record without detection. Stored for audit.
   */
  aad?: string;
}

/**
 * Encrypt a value using envelope encryption:
 *   1. Generate a fresh random DEK (256-bit).
 *   2. Encrypt the plaintext with AES-256-GCM under the DEK (+ optional AAD).
 *   3. Wrap the DEK under the current KEK (via KMS/provider).
 *   4. Emit a self-describing envelope. The raw DEK is discarded immediately.
 *
 * Why per-record DEKs: rotating the KEK only requires re-wrapping small DEKs,
 * not re-encrypting terabytes of data; and a single leaked DEK exposes one
 * record, not the whole store (blast-radius reduction).
 */
export async function encryptValue(
  kek: KekProvider,
  plaintext: string | Buffer,
  opts: { aad?: string } = {},
): Promise<EncryptedEnvelope> {
  const keyId = await kek.currentKeyId();
  const dek = randomBytes(32); // 256-bit Data Encryption Key
  try {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    if (opts.aad) cipher.setAAD(Buffer.from(opts.aad, "utf8"));
    const pt = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext;
    const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
    const tag = cipher.getAuthTag();
    const wrappedDek = await kek.wrapDek(keyId, dek);
    return {
      v: 1,
      alg: "AES-256-GCM",
      keyId,
      wrappedDek: wrappedDek.toString("base64"),
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      ciphertext: ct.toString("base64"),
      aad: opts.aad,
    };
  } finally {
    // Best-effort scrub of the DEK from memory. GC will still hold copies, but
    // we minimize the window. (Don't rely on this for strong guarantees.)
    dek.fill(0);
  }
}

/**
 * Decrypt an envelope. Unwraps the DEK under the KEK named in the envelope
 * (so rotated/older data still decrypts), then AES-GCM-decrypts the value.
 *
 * If the ciphertext, tag, IV, AAD, or wrapped DEK were tampered with, GCM
 * verification fails and this THROWS. We never return partial/garbage data.
 * The AAD passed here MUST equal what was used at encryption time.
 */
export async function decryptValue(
  kek: KekProvider,
  env: EncryptedEnvelope,
  opts: { aad?: string } = {},
): Promise<Buffer> {
  if (env.v !== 1 || env.alg !== "AES-256-GCM") {
    throw new Error(`Unsupported envelope (v=${env.v}, alg=${env.alg}). Fail-closed.`);
  }
  const wrappedDek = Buffer.from(env.wrappedDek, "base64");
  const dek = await kek.unwrapDek(env.keyId, wrappedDek);
  try {
    const iv = Buffer.from(env.iv, "base64");
    const tag = Buffer.from(env.tag, "base64");
    const ct = Buffer.from(env.ciphertext, "base64");
    const decipher = createDecipheriv("aes-256-gcm", dek, iv);
    const aad = opts.aad ?? env.aad;
    if (aad) decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } finally {
    dek.fill(0);
  }
}

/**
 * Convenience: decrypt to a UTF-8 string.
 */
export async function decryptToString(
  kek: KekProvider,
  env: EncryptedEnvelope,
  opts: { aad?: string } = {},
): Promise<string> {
  return (await decryptValue(kek, env, opts)).toString("utf8");
}

/**
 * Re-wrap an envelope's DEK under the CURRENT KEK without changing the data
 * ciphertext. This is how KEK rotation works at scale: cheap, touches only the
 * tiny wrapped DEK. Run it lazily (on read/write) or as a background sweep.
 *
 * Returns the same envelope if it is already on the current key (no-op),
 * otherwise a new envelope with an updated `keyId` + `wrappedDek`.
 */
export async function rewrapEnvelope(
  kek: KekProvider,
  env: EncryptedEnvelope,
): Promise<EncryptedEnvelope> {
  const current = await kek.currentKeyId();
  if (env.keyId === current) return env; // already current
  const dek = await kek.unwrapDek(env.keyId, Buffer.from(env.wrappedDek, "base64"));
  try {
    const rewrapped = await kek.wrapDek(current, dek);
    return { ...env, keyId: current, wrappedDek: rewrapped.toString("base64") };
  } finally {
    dek.fill(0);
  }
}

/* ============================================================================
 * SECTION 3 — Field-level encryption for sensitive PII + blind index
 * ============================================================================ */

/**
 * A blind index lets you find a record by a sensitive value WITHOUT storing that
 * value in plaintext and without decrypting the whole column. It is a keyed,
 * deterministic HMAC of the NORMALIZED value. You store the HMAC alongside the
 * (randomized) ciphertext and query `WHERE blind_index = $1`.
 *
 * Trade-off (be honest): determinism leaks equality — two identical inputs
 * produce the same index, which can reveal duplicates/frequency. Use it only
 * where you must support exact-match lookups (email, national ID). The HMAC key
 * lives OUTSIDE the DB; without it the index is just opaque bytes. Rotating the
 * key requires reindexing, so version it.
 *
 * This is NOT a password hash and NOT a substitute for encryption — it sits
 * NEXT TO the encrypted value.
 */
export function blindIndex(hmacKey: Buffer, value: string): string {
  if (hmacKey.length < 32) {
    throw new Error("Blind-index HMAC key must be >= 32 bytes. Fail-closed.");
  }
  // Normalize so "Foo@Bar.com " and "foo@bar.com" index the same. Adjust the
  // normalization to the field (e.g. don't lowercase a case-sensitive ID).
  const normalized = value.trim().toLowerCase().normalize("NFKC");
  return createHmac("sha256", hmacKey).update(normalized, "utf8").digest("hex");
}

/**
 * Load the blind-index key from env. Fails CLOSED if missing/short.
 */
export function blindIndexKeyFromEnv(): Buffer {
  const b64 = process.env.BLIND_INDEX_KEY_BASE64;
  if (!b64) throw new Error("BLIND_INDEX_KEY_BASE64 is not set. Fail-closed.");
  const key = Buffer.from(b64, "base64");
  if (key.length < 32) throw new Error("BLIND_INDEX_KEY_BASE64 must be >= 32 bytes. Fail-closed.");
  return key;
}

/**
 * A ready-to-store PII field: randomized authenticated ciphertext (so the same
 * SSN encrypts differently every time — no equality leak from the ciphertext)
 * PLUS a deterministic blind index for lookups.
 */
export interface ProtectedPiiField {
  envelope: EncryptedEnvelope;
  blindIndex: string;
}

/**
 * Encrypt a PII value AND compute its blind index in one step. Bind the
 * ciphertext to a stable context via AAD (e.g. `${table}:${ownerId}:${field}`)
 * so a row cannot be silently swapped between records.
 */
export async function protectPii(
  kek: KekProvider,
  blindKey: Buffer,
  value: string,
  aadContext: string,
): Promise<ProtectedPiiField> {
  const envelope = await encryptValue(kek, value, { aad: aadContext });
  return { envelope, blindIndex: blindIndex(blindKey, value) };
}

/**
 * Compute the blind index to query by. Example (parameterized query — NEVER
 * string-concat user input into SQL):
 *
 *   const idx = lookupIndex(blindKey, userSuppliedEmail);
 *   const { rows } = await pg.query(
 *     "SELECT id, email_ct FROM users WHERE email_bidx = $1 LIMIT 1",
 *     [idx],
 *   );
 */
export function lookupIndex(blindKey: Buffer, value: string): string {
  return blindIndex(blindKey, value);
}

/* ============================================================================
 * SECTION 4 — Tokenization (vault-style surrogate)
 * ============================================================================ */

/**
 * Minimal tokenization vault. The idea: most of your system stores a random
 * `token` and never the real value. Only the vault (small, locked-down, audited)
 * can map token -> real value, and it stores the real value ENCRYPTED.
 *
 * In production the vault is a separate service / datastore with its own
 * least-privilege access, or you outsource it entirely (e.g. a payments provider
 * tokenizes card numbers so your servers never see a PAN — shrinking PCI scope).
 *
 * Critically: a token is RANDOM, not derived from the value. There is no way to
 * reverse a token without the vault — that is the security property.
 */
export interface TokenVaultStore {
  put(token: string, env: EncryptedEnvelope): Promise<void>;
  get(token: string): Promise<EncryptedEnvelope | null>;
  delete(token: string): Promise<void>;
}

export class TokenVault {
  constructor(
    private readonly store: TokenVaultStore,
    private readonly kek: KekProvider,
  ) {}

  /** Tokenize: store the encrypted value, hand back a random surrogate token. */
  async tokenize(value: string, aadContext: string): Promise<string> {
    // URL-safe random token. No relationship to the value.
    const token = `tok_${randomBytes(24).toString("base64url")}`;
    const env = await encryptValue(this.kek, value, { aad: `vault:${token}:${aadContext}` });
    await this.store.put(token, env);
    return token;
  }

  /** Detokenize: only callers with vault access can recover the real value. */
  async detokenize(token: string, aadContext: string): Promise<string | null> {
    const env = await this.store.get(token);
    if (!env) return null; // unknown token -> no value (fail-closed, no guess)
    return decryptToString(this.kek, env, { aad: `vault:${token}:${aadContext}` });
  }

  async revoke(token: string): Promise<void> {
    await this.store.delete(token);
  }
}

/* ============================================================================
 * SECTION 5 — Hashing for integrity / equality (NOT for passwords)
 * ============================================================================ */

/**
 * SHA-256 fingerprint for integrity checks, dedup keys, or cache keys.
 * IMPORTANT: this is a FAST hash. It is correct for integrity and lookups and
 * WRONG for passwords (use Argon2id — see the `password-hashing` pattern).
 */
export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256")
    .update(typeof data === "string" ? Buffer.from(data, "utf8") : data)
    .digest("hex");
}

/**
 * Constant-time comparison of two hex digests / tokens of equal length. Use this
 * (never `===`) when comparing secrets/MACs to avoid timing side-channels.
 * Returns false on length mismatch without leaking which side differed.
 */
export function constantTimeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  if (ba.length !== bb.length || ba.length === 0) return false;
  return timingSafeEqual(ba, bb);
}

/* ============================================================================
 * SECTION 6 — Example wiring (Express; Fastify/Next.js analogous)
 * ============================================================================
 *
 * import express from "express";
 * import fs from "node:fs";
 * import {
 *   createHardenedHttpsServer, hstsHeaderValue,
 *   LocalKekProvider, blindIndexKeyFromEnv, protectPii, lookupIndex, decryptToString,
 * } from "./encryption-data-protection";
 *
 * const kek = LocalKekProvider.fromEnv();      // prod: a real KMS provider
 * const blindKey = blindIndexKeyFromEnv();
 * const app = express();
 * app.use(express.json({ limit: "32kb" }));    // bound input size (DoS hygiene)
 *
 * // HSTS on every response (also set CSP etc. — see secure-headers pattern).
 * app.use((_req, res, next) => {
 *   res.setHeader("Strict-Transport-Security", hstsHeaderValue());
 *   next();
 * });
 *
 * // Store PII encrypted + indexed. AAD binds ciphertext to this owner+field.
 * app.post("/profile/ssn", async (req, res) => {
 *   const ssn = String(req.body?.ssn ?? "");
 *   if (!/^\d{9}$/.test(ssn)) return res.status(400).json({ error: "invalid" }); // validate at boundary
 *   const ownerId = req.userId;               // from your authenticated session
 *   const aad = `users:${ownerId}:ssn`;
 *   const f = await protectPii(kek, blindKey, ssn, aad);
 *   await pg.query(
 *     "UPDATE users SET ssn_ct = $1, ssn_bidx = $2 WHERE id = $3",
 *     [JSON.stringify(f.envelope), f.blindIndex, ownerId],   // parameterized
 *   );
 *   res.status(204).end();
 * });
 *
 * // Look up by exact SSN without decrypting the column.
 * app.post("/profile/find-by-ssn", async (req, res) => {
 *   const idx = lookupIndex(blindKey, String(req.body?.ssn ?? ""));
 *   const { rows } = await pg.query(
 *     "SELECT id, ssn_ct FROM users WHERE ssn_bidx = $1 LIMIT 1", [idx]);
 *   if (rows.length === 0) return res.status(404).end();
 *   const aad = `users:${rows[0].id}:ssn`;
 *   const ssn = await decryptToString(kek, JSON.parse(rows[0].ssn_ct), { aad });
 *   res.json({ id: rows[0].id, last4: ssn.slice(-4) });   // minimize exposure
 * });
 *
 * const server = createHardenedHttpsServer(
 *   { key: fs.readFileSync(process.env.TLS_KEY_PATH!), cert: fs.readFileSync(process.env.TLS_CERT_PATH!) },
 *   app,
 * );
 * server.listen(8443);
 * ========================================================================= */
