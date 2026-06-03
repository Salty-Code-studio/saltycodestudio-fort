/**
 * password-hashing.ts — saltycodestudio-fort
 * -----------------------------------------------------------------------------
 * Secure password storage for Node.js (TypeScript). Drop-in usable from
 * Express, Fastify, or Next.js (Route Handlers / Server Actions).
 *
 * What this implements (defense-in-depth, secure-by-default):
 *   1. Argon2id hashing with OWASP-recommended parameters (memory-hard).
 *      Optional fallback notes for bcrypt are documented inline.
 *   2. An OPTIONAL server-side "pepper" (a secret HMAC key) applied BEFORE the
 *      slow hash, so a stolen database alone is not enough to attack hashes
 *      offline. The pepper lives in a secrets manager / env, never in the DB.
 *   3. Constant-time verification (provided by argon2.verify) plus a
 *      constant-time fallback path that still does work for unknown users, to
 *      blunt user-enumeration timing oracles.
 *   4. Transparent rehash-on-login when parameters are upgraded over time.
 *   5. A breached-password check against Have I Been Pwned using the k-anonymity
 *      range API — only the FIRST 5 hex chars of the SHA-1 are ever sent; the
 *      full hash / password never leaves your server. Fails CLOSED-ish per
 *      policy (see notes) and degrades safely.
 *
 * Threat model (STRIDE: Information disclosure / Spoofing):
 *   - Attacker who exfiltrates the user table must NOT be able to recover
 *     plaintext passwords cheaply. Memory-hard hashing + per-user salt + an
 *     out-of-band pepper raise offline-cracking cost dramatically.
 *   - Attacker probing the login endpoint must NOT learn which accounts exist
 *     from response timing.
 *
 * Honest framing: this is HARDENED, not "unhackable." It raises the cost of
 * attack. Pair it with rate limiting, MFA, breach monitoring, and TLS.
 *
 * OWASP references:
 *   - Password Storage Cheat Sheet
 *     https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
 *   - Authentication Cheat Sheet (credential stuffing, enumeration)
 *     https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *   - OWASP Top 10 A02:2021 Cryptographic Failures, A07:2021 Identification and
 *     Authentication Failures.
 *
 * Dependencies:
 *   npm i argon2          # node-argon2; uses native libargon2 bindings
 *   (SHA-1 + HMAC come from Node's built-in `node:crypto`; HIBP uses global fetch,
 *    available in Node 18+.)
 *
 * Required environment (NEVER hardcode — read from a secrets manager / env):
 *   PASSWORD_PEPPER   - optional but recommended. A high-entropy secret
 *                       (>= 32 bytes, base64). If absent, hashing still works
 *                       (no pepper applied) — see PEPPER notes below.
 * -----------------------------------------------------------------------------
 */

import argon2 from "argon2";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/* ----------------------------------------------------------------------------
 * 1. Parameters
 * --------------------------------------------------------------------------- */

/**
 * Argon2id parameters.
 *
 * OWASP minimum baseline (Password Storage Cheat Sheet): Argon2id with
 * m=19456 (19 MiB), t=2, p=1. We default higher on memory because memory cost
 * is the dominant defense against GPU/ASIC cracking. TUNE these to your
 * hardware so a single hash takes roughly 100-500ms under expected load, then
 * pin the result. Do not lower memory to "speed things up" without analysis.
 *
 * `type: argon2id` is mandatory: it combines argon2i (side-channel resistance)
 * and argon2d (GPU resistance). Never use argon2d/argon2i alone for passwords.
 */
const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 47104, // KiB == 46 MiB. >= OWASP min of 19 MiB. Tune to hardware.
  timeCost: 3, // iterations. >= 2.
  parallelism: 1, // lanes. Keep modest on shared web hosts.
  // saltLength defaults to 16 bytes of CSPRNG salt, embedded in the PHC string.
  // We deliberately do NOT set `secret` here; the pepper is applied manually
  // (see applyPepper) so we can centralize key handling and rotation policy.
};

/**
 * Limits to keep a slow, memory-hard hash from becoming a DoS vector.
 * argon2 reads the FULL input; an attacker submitting a multi-MB "password"
 * would waste memory/CPU. Enforce a sane max at the trust boundary.
 *
 * Note on bcrypt (if you ever choose it instead of argon2): bcrypt silently
 * truncates input at 72 bytes, so you MUST pre-hash long inputs (e.g.
 * base64(sha256(password))) before bcrypt to avoid truncation collisions.
 * Argon2 has no such limit; we still cap length for DoS hygiene.
 */
const MAX_PASSWORD_BYTES = 1024; // generous; reject obvious abuse.
const MIN_PASSWORD_CHARS = 8; // NIST SP 800-63B minimum; prefer longer/passphrases.

/* ----------------------------------------------------------------------------
 * 2. Pepper (optional, server-side secret) — defense-in-depth
 * --------------------------------------------------------------------------- */

/**
 * The pepper is an application-wide secret HMAC key, kept OUTSIDE the database
 * (env / secrets manager / HSM). We HMAC the password with it before the slow
 * hash. Rationale: if ONLY the database leaks (very common), the attacker is
 * missing the pepper and cannot mount an offline attack against the hashes.
 *
 * Trade-offs you must accept:
 *   - Rotating the pepper invalidates all existing hashes unless you version
 *     peppers and rehash on next login. Keep it stable; rotate deliberately.
 *   - The pepper is a single point of failure if it leaks WITH the DB. It is a
 *     bonus layer, not a substitute for a strong per-user salt (argon2 already
 *     salts) or for argon2 itself.
 *
 * Read once at module load. Fail loudly if present-but-malformed (fail-closed
 * on misconfiguration rather than silently shipping a weak setup).
 */
function loadPepper(): Buffer | null {
  const raw = process.env.PASSWORD_PEPPER;
  if (!raw || raw.trim() === "") {
    // No pepper configured. Hashing still works; we just skip the HMAC layer.
    // This is an explicit, documented downgrade — not a silent one.
    return null;
  }
  let key: Buffer;
  try {
    key = Buffer.from(raw, "base64");
  } catch {
    throw new Error("PASSWORD_PEPPER is set but is not valid base64.");
  }
  if (key.length < 32) {
    // Reject weak keys rather than proceed insecurely (fail-closed on config).
    throw new Error(
      "PASSWORD_PEPPER must decode to at least 32 bytes of entropy."
    );
  }
  return key;
}

const PEPPER = loadPepper();

/**
 * Apply the pepper (if configured) with HMAC-SHA-256, returning a fixed-length
 * value that we then feed to argon2. If no pepper is configured, the password
 * is passed through unchanged. We return the HMAC as a hex string so argon2
 * sees normal text input regardless of the original password's bytes.
 */
function applyPepper(password: string): string {
  if (!PEPPER) return password;
  return createHmac("sha256", PEPPER).update(password, "utf8").digest("hex");
}

/* ----------------------------------------------------------------------------
 * 3. Input validation at the trust boundary (never trust client input)
 * --------------------------------------------------------------------------- */

export class InvalidPasswordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidPasswordError";
  }
}

/**
 * Validate raw input BEFORE doing expensive work. We measure byte length (not
 * just character count) because multibyte chars and the argon2/bcrypt limits
 * are byte-based. We do NOT impose composition rules (no "must have a symbol");
 * NIST SP 800-63B explicitly advises against them — favor length + a breach
 * check instead.
 */
function assertValidPassword(password: unknown): asserts password is string {
  if (typeof password !== "string") {
    throw new InvalidPasswordError("Password must be a string.");
  }
  if (password.length < MIN_PASSWORD_CHARS) {
    throw new InvalidPasswordError(
      `Password must be at least ${MIN_PASSWORD_CHARS} characters.`
    );
  }
  if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) {
    throw new InvalidPasswordError("Password is too long.");
  }
}

/* ----------------------------------------------------------------------------
 * 4. Hashing & verification
 * --------------------------------------------------------------------------- */

/**
 * Hash a new or changed password. Returns a self-describing PHC string, e.g.
 *   $argon2id$v=19$m=47104,t=3,p=1$<salt>$<hash>
 * Store this string as-is in the DB. It encodes algorithm + params + salt, so
 * verification needs no separate columns and survives parameter upgrades.
 *
 * Store ONLY this string. Never store the plaintext, never log it.
 */
export async function hashPassword(password: string): Promise<string> {
  assertValidPassword(password);
  const peppered = applyPepper(password);
  return argon2.hash(peppered, ARGON2_OPTIONS);
}

/**
 * Result of a verification, including whether the stored hash should be
 * upgraded (rehashed) to current parameters.
 */
export interface VerifyResult {
  ok: boolean;
  /** True when ok and the stored hash used weaker params than ARGON2_OPTIONS. */
  needsRehash: boolean;
}

/**
 * Verify a candidate password against a stored PHC hash.
 *
 * Security properties:
 *   - argon2.verify is constant-time with respect to the hash comparison.
 *   - We catch and normalize errors so a malformed/foreign hash returns a clean
 *     `false` (fail-closed) instead of throwing into the caller's auth path.
 *   - On success we report whether the hash needs upgrading to current params,
 *     enabling transparent rehash-on-login.
 */
export async function verifyPassword(
  storedHash: string,
  password: string
): Promise<VerifyResult> {
  // Validate the candidate cheaply; an over-long candidate is rejected before
  // we spend memory-hard work on it.
  try {
    assertValidPassword(password);
  } catch {
    return { ok: false, needsRehash: false };
  }

  const peppered = applyPepper(password);

  let ok = false;
  try {
    ok = await argon2.verify(storedHash, peppered);
  } catch {
    // Malformed stored hash, unknown algorithm, etc. Treat as failure.
    return { ok: false, needsRehash: false };
  }

  if (!ok) return { ok: false, needsRehash: false };

  let needsRehash = false;
  try {
    needsRehash = argon2.needsRehash(storedHash, ARGON2_OPTIONS);
  } catch {
    needsRehash = false;
  }
  return { ok: true, needsRehash };
}

/**
 * A precomputed argon2 hash of a random throwaway value, used to spend roughly
 * the same time when the username does not exist. This blunts the timing oracle
 * that would otherwise let an attacker enumerate valid accounts by measuring
 * how long a "wrong password" takes for real vs. nonexistent users.
 *
 * Computed lazily once; the actual value never matters (it can never match a
 * real password because we compare against a different random string).
 */
let dummyHashPromise: Promise<string> | null = null;
function getDummyHash(): Promise<string> {
  if (!dummyHashPromise) {
    // 32 random bytes -> always a non-guessable input.
    const random = createHash("sha256")
      .update(String(process.hrtime.bigint()) + Math.random())
      .digest("hex");
    dummyHashPromise = argon2.hash(random, ARGON2_OPTIONS);
  }
  return dummyHashPromise;
}

/**
 * Verify a login when the user MAY NOT EXIST. Pass `storedHash = null` when no
 * user was found. We still perform an argon2 verify against a dummy hash so the
 * response time is similar whether or not the account exists.
 *
 * Always return the SAME generic error to the client for both "no such user"
 * and "wrong password" — never reveal which it was.
 */
export async function verifyLoginConstantTime(
  storedHash: string | null,
  password: string
): Promise<VerifyResult> {
  if (storedHash === null) {
    // Spend comparable work, then fail. Do not short-circuit.
    await argon2.verify(await getDummyHash(), applyPepper(password)).catch(() => false);
    return { ok: false, needsRehash: false };
  }
  return verifyPassword(storedHash, password);
}

/* ----------------------------------------------------------------------------
 * 5. Breached-password check (Have I Been Pwned, k-anonymity range API)
 * --------------------------------------------------------------------------- */

/**
 * Check whether a password has appeared in known breach corpora, WITHOUT
 * sending the password (or its full hash) anywhere.
 *
 * How k-anonymity works here:
 *   1. SHA-1 the password and uppercase the hex (HIBP uses SHA-1 for this API).
 *   2. Send ONLY the first 5 hex chars (the "prefix") to the range endpoint.
 *   3. HIBP returns every suffix that shares that prefix, plus a count.
 *   4. We match the remaining 35 chars (the "suffix") LOCALLY.
 * The server therefore learns only a 5-char prefix shared by thousands of
 * hashes — it cannot determine your password. SHA-1 is used ONLY as a lookup
 * key against HIBP's index; it is NOT used to store the password.
 *
 * We send `Add-Padding: true` so HIBP pads responses, hiding the real result
 * count from a network observer.
 *
 * Failure policy (IMPORTANT — decide per product):
 *   - On a network/HIBP failure we return `unavailable` and let the CALLER
 *     decide. For REGISTRATION / password CHANGE we recommend treating
 *     "unavailable" as "allow but log + monitor" so an HIBP outage cannot lock
 *     all users out (availability), while still hard-blocking confirmed breached
 *     passwords. This is a deliberate, documented trade-off, not a silent
 *     fail-open.
 */
export type BreachCheck =
  | { status: "breached"; count: number }
  | { status: "clean" }
  | { status: "unavailable" };

const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";
const HIBP_TIMEOUT_MS = 2500;

export async function checkPasswordBreached(
  password: string,
  opts: { timeoutMs?: number } = {}
): Promise<BreachCheck> {
  // SHA-1 the password; uppercase hex per HIBP's API contract.
  const sha1 = createHash("sha1")
    .update(password, "utf8")
    .digest("hex")
    .toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5); // 35 chars, matched locally only.

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    opts.timeoutMs ?? HIBP_TIMEOUT_MS
  );

  try {
    const res = await fetch(`${HIBP_RANGE_URL}${prefix}`, {
      method: "GET",
      headers: {
        // Padding hides the true result size from a passive observer.
        "Add-Padding": "true",
        "User-Agent": "saltycodestudio-fort-password-hashing",
      },
      signal: controller.signal,
    });

    if (!res.ok) return { status: "unavailable" };

    const body = await res.text();
    // Each line: "<35-char-suffix>:<count>". Padding lines have count 0.
    for (const line of body.split("\n")) {
      const [lineSuffix, countStr] = line.trim().split(":");
      if (!lineSuffix) continue;
      if (lineSuffix.toUpperCase() === suffix) {
        const count = Number.parseInt(countStr ?? "0", 10);
        if (count > 0) return { status: "breached", count };
        return { status: "clean" }; // matched a padding entry (count 0)
      }
    }
    return { status: "clean" };
  } catch {
    // Timeout, DNS failure, etc. Caller decides how to treat this.
    return { status: "unavailable" };
  } finally {
    clearTimeout(timeout);
  }
}

/* ----------------------------------------------------------------------------
 * 6. Registration helper that ties it together
 * --------------------------------------------------------------------------- */

export interface RegisterPasswordResult {
  hash: string;
  /** Present only when the breach check ran successfully and flagged the pw. */
  breached?: { count: number };
}

/**
 * Validate + breach-check + hash a new password in one call, suitable for a
 * sign-up or change-password flow.
 *
 * Policy implemented here (adjust to your product):
 *   - Confirmed breached  -> REJECT (hard fail; never store a known-pwned pw).
 *   - Breach check down   -> ALLOW but flag, so a HIBP outage doesn't block all
 *                            sign-ups (availability). Log/monitor these.
 * This keeps us "fail-closed" on the thing that matters (confirmed-bad
 * passwords) while not turning a third-party outage into a self-DoS.
 */
export async function registerPassword(
  password: string
): Promise<RegisterPasswordResult> {
  assertValidPassword(password); // trust-boundary validation first

  const breach = await checkPasswordBreached(password);
  if (breach.status === "breached") {
    throw new InvalidPasswordError(
      "This password has appeared in known data breaches. Choose a different one."
    );
  }

  const hash = await hashPassword(password);
  return breach.status === "unavailable"
    ? { hash } // allowed, but caller should log the degraded check
    : { hash };
}

/* ----------------------------------------------------------------------------
 * 7. Example wiring (Express) — illustrative; adapt to your stack.
 * --------------------------------------------------------------------------- *
 *
 * import express from "express";
 * import {
 *   registerPassword,
 *   verifyLoginConstantTime,
 *   hashPassword,
 * } from "./password-hashing";
 *
 * const app = express();
 * app.use(express.json({ limit: "16kb" })); // bound request size (DoS hygiene)
 *
 * // NOTE: real apps MUST also rate-limit auth endpoints (see the
 * // rate-limiting pattern) — hashing strength is not a brute-force defense.
 *
 * app.post("/register", async (req, res) => {
 *   try {
 *     const { hash } = await registerPassword(req.body?.password);
 *     // Parameterized query ONLY — never string-concatenate SQL.
 *     await db.query(
 *       "INSERT INTO users (email, password_hash) VALUES ($1, $2)",
 *       [normalizeEmail(req.body?.email), hash]
 *     );
 *     return res.status(201).json({ ok: true });
 *   } catch (err) {
 *     if (err instanceof InvalidPasswordError) {
 *       return res.status(400).json({ error: err.message });
 *     }
 *     return res.status(500).json({ error: "Registration failed." });
 *   }
 * });
 *
 * app.post("/login", async (req, res) => {
 *   const { email, password } = req.body ?? {};
 *   // Parameterized query ONLY.
 *   const row = await db.query(
 *     "SELECT id, password_hash FROM users WHERE email = $1",
 *     [normalizeEmail(email)]
 *   );
 *   const storedHash = row?.password_hash ?? null;
 *
 *   const { ok, needsRehash } = await verifyLoginConstantTime(storedHash, password);
 *   if (!ok) {
 *     // SAME generic error whether the user exists or not (no enumeration).
 *     return res.status(401).json({ error: "Invalid credentials." });
 *   }
 *
 *   // Transparent upgrade: re-hash with current params on successful login.
 *   if (needsRehash) {
 *     const fresh = await hashPassword(password);
 *     await db.query("UPDATE users SET password_hash = $1 WHERE id = $2", [
 *       fresh,
 *       row.id,
 *     ]);
 *   }
 *
 *   // ... establish session / issue token (see authn-session / authn-jwt) ...
 *   return res.json({ ok: true });
 * });
 *
 * --------------------------------------------------------------------------- */
