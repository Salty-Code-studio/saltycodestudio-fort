"""Core security primitives: password hashing, JWT, CSRF, constant-time compare.

Security philosophy:
- password hashing with Argon2id (OWASP-recommended; memory-hard) via argon2-cffi.
- JWT signed with HS256 over a strong secret; explicit typ/exp/iat/jti claims.
- access vs refresh tokens carry a distinct "type" claim and cannot be swapped.
- CSRF tokens are HMAC-signed and timestamped (signed double-submit pattern).
- constant-time comparisons to avoid timing side channels.

OWASP refs:
- A02:2021 Cryptographic Failures (strong KDF, signed tokens)
- A07:2021 Identification and Authentication Failures
- OWASP Password Storage Cheat Sheet (Argon2id parameters)
"""

from __future__ import annotations

import base64
import hmac
import secrets
import time
import uuid
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2 import exceptions as argon2_exceptions

from app.core.config import get_settings

# Argon2id with parameters at/above OWASP minimums. Tune for your hardware:
# OWASP suggests m>=19 MiB, t>=2, p>=1 as a floor. We use a stronger profile.
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

_JWT_ALG = "HS256"

TokenType = Literal["access", "refresh"]


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(plaintext: str) -> str:
    """Hash a password with Argon2id. The salt is generated and embedded."""
    return _hasher.hash(plaintext)


def verify_password(plaintext: str, stored_hash: str) -> bool:
    """Verify a password against a stored Argon2 hash. Never raises on mismatch."""
    try:
        return _hasher.verify(stored_hash, plaintext)
    except (argon2_exceptions.VerifyMismatchError, argon2_exceptions.InvalidHashError):
        return False
    except argon2_exceptions.VerificationError:
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True if the hash was produced with weaker params and should be upgraded."""
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except argon2_exceptions.InvalidHashError:
        return True


# --------------------------------------------------------------------------- #
# JWT (access + refresh)
# --------------------------------------------------------------------------- #
def _create_token(subject: str, token_type: TokenType, ttl_seconds: int) -> str:
    now = int(time.time())
    settings = get_settings()
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": uuid.uuid4().hex,  # unique id — enables server-side revocation lists
    }
    return jwt.encode(payload, settings.jwt_secret.get_secret_value(), algorithm=_JWT_ALG)


def create_access_token(subject: str) -> str:
    settings = get_settings()
    return _create_token(subject, "access", settings.access_token_ttl_seconds)


def create_refresh_token(subject: str) -> str:
    settings = get_settings()
    return _create_token(subject, "refresh", settings.refresh_token_ttl_seconds)


class TokenError(Exception):
    """Raised when a JWT is invalid, expired, or of the wrong type."""


def decode_token(token: str, expected_type: TokenType) -> dict[str, Any]:
    """Decode and fully validate a JWT. Fail-closed on any problem.

    Enforces signature, expiry (exp), not-before (nbf), required claims, and the
    expected token type — preventing a refresh token from being used as access.
    """
    settings = get_settings()
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[_JWT_ALG],  # explicit allow-list; never accept "none"
            options={"require": ["exp", "iat", "nbf", "sub", "type", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("invalid token") from exc

    if claims.get("type") != expected_type:
        raise TokenError("unexpected token type")
    return claims


# --------------------------------------------------------------------------- #
# CSRF (signed, SESSION-BOUND double-submit token for the cookie-auth path)
# --------------------------------------------------------------------------- #
# Token format: "<random>.<subject>.<issued_ts>.<hex_hmac>". The HMAC binds the
# random nonce, the session subject, and the timestamp. Binding the subject
# means a token minted for user/session A cannot be replayed to authorize a
# state-changing request for user/session B — it is not a single globally-valid
# token class. The subject is URL-safe-encoded so it never collides with the "."
# separator.
_CSRF_TTL_SECONDS = 60 * 60 * 8  # 8h; rotate alongside the session


def _csrf_sign(message: str) -> str:
    settings = get_settings()
    key = settings.csrf_secret.get_secret_value().encode("utf-8")
    return hmac.new(key, message.encode("utf-8"), digestmod="sha256").hexdigest()


def _csrf_encode_subject(subject: str) -> str:
    # base64url without padding -> no "." and safe in a cookie value.
    return base64.urlsafe_b64encode(subject.encode("utf-8")).decode("ascii").rstrip("=")


def generate_csrf_token(subject: str) -> str:
    """Mint a CSRF token bound to a specific session subject (user id)."""
    nonce = secrets.token_urlsafe(32)
    issued = str(int(time.time()))
    encoded_subject = _csrf_encode_subject(subject)
    message = f"{nonce}.{encoded_subject}.{issued}"
    return f"{message}.{_csrf_sign(message)}"


def validate_csrf_token(token: str | None, subject: str) -> bool:
    """Validate a CSRF token's signature, freshness, AND that it was minted for
    `subject`. Fail-closed on any mismatch."""
    if not token or not subject:
        return False
    parts = token.split(".")
    if len(parts) != 4:
        return False
    nonce, encoded_subject, issued, signature = parts
    message = f"{nonce}.{encoded_subject}.{issued}"
    expected = _csrf_sign(message)
    if not constant_time_equals(signature, expected):
        return False
    # Bind to the authenticated subject (constant-time to avoid leaking which
    # check failed).
    if not constant_time_equals(encoded_subject, _csrf_encode_subject(subject)):
        return False
    try:
        issued_ts = int(issued)
    except ValueError:
        return False
    return (int(time.time()) - issued_ts) <= _CSRF_TTL_SECONDS


# --------------------------------------------------------------------------- #
# Misc
# --------------------------------------------------------------------------- #
def constant_time_equals(left: str, right: str) -> bool:
    """Timing-safe string comparison."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
