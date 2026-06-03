"""
password-hashing.py — saltycodestudio-fort
-------------------------------------------------------------------------------
Secure password storage for Python, wired for FastAPI. Framework-agnostic core
(the hashing/verification/breach functions) with an example FastAPI router.

What this implements (defense-in-depth, secure-by-default):
  1. Argon2id hashing with OWASP-recommended parameters (memory-hard), via the
     `argon2-cffi` library. Notes on a bcrypt fallback are inline.
  2. An OPTIONAL server-side "pepper" (a secret HMAC key) applied BEFORE the
     slow hash, so a stolen database alone is not enough to attack the hashes
     offline. The pepper lives in a secrets manager / env, never in the DB.
  3. Constant-time verification (argon2-cffi compares in constant time) plus a
     dummy-verify path for unknown users to blunt user-enumeration timing
     oracles.
  4. Transparent rehash-on-login when parameters are upgraded over time.
  5. A breached-password check against Have I Been Pwned using the k-anonymity
     range API — only the FIRST 5 hex chars of the SHA-1 are ever sent; the
     full hash / password never leaves your server. Degrades safely on outage.

Threat model (STRIDE: Information disclosure / Spoofing):
  - DB exfiltration must not yield cheap plaintext recovery: memory-hard hash +
    per-user salt + out-of-band pepper raise offline-cracking cost dramatically.
  - Login-endpoint timing must not reveal which accounts exist.

Honest framing: HARDENED, not "unhackable." Raises attacker cost. Pair with
rate limiting, MFA, breach monitoring, and TLS.

OWASP references:
  - Password Storage Cheat Sheet
    https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
  - Authentication Cheat Sheet (credential stuffing, enumeration)
    https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
  - OWASP Top 10 A02:2021 Cryptographic Failures, A07:2021 Identification and
    Authentication Failures.

Dependencies:
    pip install "argon2-cffi>=23.1.0" "httpx>=0.27" fastapi pydantic

Required environment (NEVER hardcode — read from a secrets manager / env):
    PASSWORD_PEPPER  - optional but recommended. High-entropy secret
                       (>= 32 bytes, base64). If absent, hashing still works
                       (no pepper layer applied) — an explicit, documented
                       downgrade, not a silent one.
-------------------------------------------------------------------------------
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Optional

import httpx
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError, VerificationError

logger = logging.getLogger("password_hashing")

# ----------------------------------------------------------------------------
# 1. Parameters
# ----------------------------------------------------------------------------

# Argon2id parameters.
#
# OWASP minimum baseline (Password Storage Cheat Sheet): Argon2id with
# m=19456 (19 MiB), t=2, p=1. We default higher on memory because memory cost
# is the dominant defense against GPU/ASIC cracking. TUNE these to your hardware
# so a single hash takes roughly 100-500ms under expected load, then pin the
# result. Do not lower memory to "speed things up" without analysis.
#
# type=Type.ID is mandatory (Argon2id): it combines argon2i (side-channel
# resistance) and argon2d (GPU resistance). Never use argon2d/argon2i alone for
# passwords.
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,          # iterations; >= OWASP min of 2
    memory_cost=47104,    # KiB == 46 MiB; >= OWASP min of 19 MiB. Tune to hardware.
    parallelism=1,        # lanes; keep modest on shared hosts
    hash_len=32,          # output length in bytes
    salt_len=16,          # CSPRNG salt; embedded in the PHC string
    type=Type.ID,         # Argon2id
)

# DoS hygiene: the hasher reads the FULL input. Reject oversized "passwords"
# at the trust boundary so an attacker cannot waste memory/CPU.
#
# bcrypt note (if you choose it instead): bcrypt silently truncates at 72 bytes,
# so you MUST pre-hash longer inputs (e.g. base64(sha256(password))) before
# bcrypt. Argon2 has no such limit; we still cap length for hygiene.
MAX_PASSWORD_BYTES = 1024
MIN_PASSWORD_CHARS = 8  # NIST SP 800-63B minimum; prefer longer/passphrases.


# ----------------------------------------------------------------------------
# 2. Pepper (optional, server-side secret) — defense-in-depth
# ----------------------------------------------------------------------------

def _load_pepper() -> Optional[bytes]:
    """Load the optional application-wide pepper from the environment.

    The pepper is a secret HMAC key kept OUTSIDE the database (env / secrets
    manager / HSM). If ONLY the database leaks, the attacker is missing the
    pepper and cannot mount an offline attack against the hashes.

    Trade-offs: rotating the pepper invalidates existing hashes unless you
    version peppers and rehash on next login. It is a bonus layer, not a
    substitute for the per-user salt (argon2 already salts) or for argon2.

    Fails CLOSED on misconfiguration: a present-but-weak/malformed pepper raises
    rather than silently shipping a weak setup.
    """
    raw = os.environ.get("PASSWORD_PEPPER", "").strip()
    if not raw:
        return None  # explicit, documented downgrade (no pepper layer)
    try:
        # validate=True raises binascii.Error (a ValueError subclass) on
        # non-base64 input rather than silently discarding bad characters.
        key = base64.b64decode(raw, validate=True)
    except ValueError as exc:
        raise RuntimeError("PASSWORD_PEPPER is set but is not valid base64.") from exc
    if len(key) < 32:
        raise RuntimeError(
            "PASSWORD_PEPPER must decode to at least 32 bytes of entropy."
        )
    return key


_PEPPER = _load_pepper()


def _apply_pepper(password: str) -> str:
    """HMAC-SHA-256 the password with the pepper (if configured).

    Returns hex so argon2 always receives normal text regardless of the
    original password's bytes. With no pepper configured, returns the password
    unchanged.
    """
    if _PEPPER is None:
        return password
    return hmac.new(_PEPPER, password.encode("utf-8"), hashlib.sha256).hexdigest()


# ----------------------------------------------------------------------------
# 3. Input validation at the trust boundary (never trust client input)
# ----------------------------------------------------------------------------

class InvalidPasswordError(ValueError):
    """Raised when a candidate password fails policy at the trust boundary."""


def _assert_valid_password(password: object) -> str:
    """Validate input BEFORE doing expensive work.

    We measure BYTE length (argon2/bcrypt limits are byte-based). We do NOT
    impose composition rules ("must have a symbol"); NIST SP 800-63B advises
    against them — favor length + a breach check instead.
    """
    if not isinstance(password, str):
        raise InvalidPasswordError("Password must be a string.")
    if len(password) < MIN_PASSWORD_CHARS:
        raise InvalidPasswordError(
            f"Password must be at least {MIN_PASSWORD_CHARS} characters."
        )
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise InvalidPasswordError("Password is too long.")
    return password


# ----------------------------------------------------------------------------
# 4. Hashing & verification
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    # True when ok and the stored hash used weaker params than current config.
    needs_rehash: bool = False


def hash_password(password: str) -> str:
    """Hash a new/changed password into a self-describing PHC string, e.g.
        $argon2id$v=19$m=47104,t=3,p=1$<salt>$<hash>
    Store this string as-is; it encodes algorithm + params + salt and survives
    parameter upgrades. Never store plaintext; never log it.
    """
    _assert_valid_password(password)
    return _PASSWORD_HASHER.hash(_apply_pepper(password))


def verify_password(stored_hash: str, password: str) -> VerifyResult:
    """Verify a candidate against a stored PHC hash.

    Security properties:
      - argon2-cffi verifies in constant time w.r.t. the hash comparison.
      - Errors (malformed/foreign hash) normalize to a clean failure
        (fail-closed) rather than raising into the caller's auth path.
      - On success, reports whether the hash needs upgrading to current params,
        enabling transparent rehash-on-login.
    """
    # Cheaply reject over-long candidates before spending memory-hard work.
    try:
        _assert_valid_password(password)
    except InvalidPasswordError:
        return VerifyResult(ok=False)

    peppered = _apply_pepper(password)
    try:
        _PASSWORD_HASHER.verify(stored_hash, peppered)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return VerifyResult(ok=False)
    except Exception:  # noqa: BLE001 — any unexpected error fails CLOSED.
        logger.exception("Unexpected error during password verification")
        return VerifyResult(ok=False)

    try:
        needs_rehash = _PASSWORD_HASHER.check_needs_rehash(stored_hash)
    except Exception:  # noqa: BLE001
        needs_rehash = False
    return VerifyResult(ok=True, needs_rehash=needs_rehash)


# A precomputed hash of a random throwaway value, used to spend comparable time
# when the username does not exist. This blunts the timing oracle that would
# otherwise let an attacker enumerate accounts by measuring "wrong password"
# timing for real vs. nonexistent users. The value can never match a real
# password (it hashes a different random string).
_DUMMY_HASH = _PASSWORD_HASHER.hash(secrets.token_hex(32))


def verify_login_constant_time(
    stored_hash: Optional[str], password: str
) -> VerifyResult:
    """Verify a login when the user MAY NOT EXIST.

    Pass ``stored_hash=None`` when no user was found; we still run a verify
    against a dummy hash so response time is similar regardless of existence.
    Always return the SAME generic error to the client for both
    "no such user" and "wrong password".
    """
    if stored_hash is None:
        try:
            _PASSWORD_HASHER.verify(_DUMMY_HASH, _apply_pepper(password))
        except Exception:  # noqa: BLE001 — expected to mismatch; ignore result.
            pass
        return VerifyResult(ok=False)
    return verify_password(stored_hash, password)


# ----------------------------------------------------------------------------
# 5. Breached-password check (Have I Been Pwned, k-anonymity range API)
# ----------------------------------------------------------------------------

class BreachStatus(str, Enum):
    BREACHED = "breached"
    CLEAN = "clean"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class BreachCheck:
    status: BreachStatus
    count: int = 0  # only meaningful when status == BREACHED


_HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
_HIBP_TIMEOUT_S = 2.5


async def check_password_breached(
    password: str, *, timeout_s: float = _HIBP_TIMEOUT_S
) -> BreachCheck:
    """Check if a password appears in known breach corpora WITHOUT sending the
    password (or its full hash) anywhere.

    k-anonymity flow:
      1. SHA-1 the password, uppercase hex (HIBP uses SHA-1 for this lookup).
      2. Send ONLY the first 5 hex chars (the "prefix") to the range endpoint.
      3. HIBP returns every suffix sharing that prefix, plus a count.
      4. Match the remaining 35 chars (the "suffix") LOCALLY.
    The server learns only a 5-char prefix shared by thousands of hashes; it
    cannot determine your password. SHA-1 is used ONLY as a lookup key against
    HIBP's index — NOT to store the password.

    ``Add-Padding: true`` makes HIBP pad responses, hiding the real result count
    from a passive network observer.

    Failure policy (decide per product): on network/HIBP failure we return
    UNAVAILABLE and let the CALLER decide. For registration / password change we
    recommend treating UNAVAILABLE as "allow but log + monitor" so an HIBP
    outage cannot lock out all users (availability), while still hard-blocking
    confirmed breached passwords. Deliberate trade-off, not a silent fail-open.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]  # suffix (35 chars) matched locally only

    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            res = await client.get(
                f"{_HIBP_RANGE_URL}{prefix}",
                headers={
                    "Add-Padding": "true",
                    "User-Agent": "saltycodestudio-fort-password-hashing",
                },
            )
        if res.status_code != 200:
            return BreachCheck(status=BreachStatus.UNAVAILABLE)

        for line in res.text.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            line_suffix, _, count_str = line.partition(":")
            if line_suffix.upper() == suffix:
                try:
                    count = int(count_str)
                except ValueError:
                    count = 0
                if count > 0:
                    return BreachCheck(status=BreachStatus.BREACHED, count=count)
                return BreachCheck(status=BreachStatus.CLEAN)  # padding entry
        return BreachCheck(status=BreachStatus.CLEAN)
    except (httpx.HTTPError, OSError):
        # Timeout, DNS failure, connection error, etc. Caller decides.
        return BreachCheck(status=BreachStatus.UNAVAILABLE)


# ----------------------------------------------------------------------------
# 6. Registration helper that ties it together
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class RegisterPasswordResult:
    hash: str
    breach_check_unavailable: bool = False  # caller should log/monitor if True


async def register_password(password: str) -> RegisterPasswordResult:
    """Validate + breach-check + hash a new password (sign-up / change flow).

    Policy implemented here (adjust to your product):
      - Confirmed breached  -> REJECT (never store a known-pwned password).
      - Breach check down   -> ALLOW but flag, so a HIBP outage doesn't block
                               all sign-ups (availability). Log/monitor these.
    Fail-closed on the thing that matters (confirmed-bad passwords) without
    turning a third-party outage into a self-DoS.
    """
    _assert_valid_password(password)

    breach = await check_password_breached(password)
    if breach.status is BreachStatus.BREACHED:
        raise InvalidPasswordError(
            "This password has appeared in known data breaches. "
            "Choose a different one."
        )

    return RegisterPasswordResult(
        hash=hash_password(password),
        breach_check_unavailable=(breach.status is BreachStatus.UNAVAILABLE),
    )


# ----------------------------------------------------------------------------
# 7. Example wiring (FastAPI) — illustrative; adapt to your stack.
# ----------------------------------------------------------------------------
#
# from fastapi import APIRouter, HTTPException, status
# from pydantic import BaseModel, EmailStr, Field
#
# router = APIRouter()
#
# class Credentials(BaseModel):
#     email: EmailStr
#     # Bound length at the schema (trust-boundary validation). Pydantic rejects
#     # oversized/under-length input before it reaches the hasher.
#     password: str = Field(min_length=MIN_PASSWORD_CHARS, max_length=256)
#
# @router.post("/register", status_code=status.HTTP_201_CREATED)
# async def register(creds: Credentials):
#     try:
#         result = await register_password(creds.password)
#     except InvalidPasswordError as exc:
#         raise HTTPException(status_code=400, detail=str(exc)) from exc
#     if result.breach_check_unavailable:
#         logger.warning("HIBP breach check unavailable during registration")
#     # Parameterized query ONLY — never string-concatenate / f-string SQL.
#     await db.execute(
#         "INSERT INTO users (email, password_hash) VALUES (:email, :hash)",
#         {"email": creds.email.lower(), "hash": result.hash},
#     )
#     return {"ok": True}
#
# @router.post("/login")
# async def login(creds: Credentials):
#     # Parameterized query ONLY.
#     row = await db.fetch_one(
#         "SELECT id, password_hash FROM users WHERE email = :email",
#         {"email": creds.email.lower()},
#     )
#     stored_hash = row["password_hash"] if row else None
#     result = verify_login_constant_time(stored_hash, creds.password)
#     if not result.ok:
#         # SAME generic error whether or not the user exists (no enumeration).
#         raise HTTPException(status_code=401, detail="Invalid credentials.")
#     # Transparent upgrade: re-hash with current params on successful login.
#     if result.needs_rehash:
#         await db.execute(
#             "UPDATE users SET password_hash = :hash WHERE id = :id",
#             {"hash": hash_password(creds.password), "id": row["id"]},
#         )
#     # ... establish session / issue token (see authn-session / authn-jwt) ...
#     # NOTE: real apps MUST also rate-limit auth endpoints (see rate-limiting
#     # pattern) — hashing strength is not a brute-force defense on its own.
#     return {"ok": True}
