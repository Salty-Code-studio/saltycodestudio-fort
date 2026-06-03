"""Signed, expiring session cookies (stateless server-side identity claim).

Uses itsdangerous to HMAC-sign a small, timestamped payload. The cookie is
tamper-evident: any modification invalidates the signature. For full revocation
support, store an opaque session id here and keep server-side session state.

Security philosophy: never trust client input — the signed payload is verified
on every read and expires after SESSION_TTL_SECONDS.

OWASP refs: A07:2021 Identification and Authentication Failures; Session
Management Cheat Sheet (signed, expiring, HttpOnly + SameSite cookies).
"""

from __future__ import annotations

from typing import Any

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.core.config import get_settings

_SALT = "fort.session.v1"


def _serializer() -> URLSafeTimedSerializer:
    settings = get_settings()
    return URLSafeTimedSerializer(
        secret_key=settings.session_secret.get_secret_value(),
        salt=_SALT,
    )


def sign_session(data: dict[str, Any]) -> str:
    return _serializer().dumps(data)


def read_session(cookie_value: str | None) -> dict[str, Any] | None:
    """Verify and decode a session cookie. Returns None if absent/invalid/expired."""
    if not cookie_value:
        return None
    settings = get_settings()
    try:
        data = _serializer().loads(cookie_value, max_age=settings.session_ttl_seconds)
    except (BadSignature, SignatureExpired):
        return None
    return data if isinstance(data, dict) else None
