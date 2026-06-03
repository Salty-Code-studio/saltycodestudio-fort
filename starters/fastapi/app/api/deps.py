"""Authentication & authorization dependencies.

Two independent auth paths are supported and demonstrated:
  1. Bearer JWT (access token) — for SPAs / mobile / service clients.
  2. Signed session cookie — for classic browser sessions (CSRF-protected).

Security philosophy:
- deny-by-default: protected routes require a valid principal or get 401.
- least privilege: role checks gate privileged routes; ownership checks gate
  per-object access (BOLA/IDOR defense — OWASP API1:2023).
- fail-closed: any decode/lookup error results in 401/403, never a pass-through.

OWASP refs: A01:2021 Broken Access Control, A07:2021 Auth Failures.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.security import TokenError, decode_token
from app.core.session import read_session
from app.db.session import get_db
from app.models.user import User
from app.services.user_service import get_user_by_id

# auto_error=False so we can fall back to cookie auth before failing.
_bearer = HTTPBearer(auto_error=False)

SESSION_COOKIE_NAME = "fort_session"
CSRF_COOKIE_NAME = "fort_csrf"
CSRF_HEADER_NAME = "x-csrf-token"


@dataclass(frozen=True)
class Principal:
    """The authenticated caller and how they authenticated."""

    user: User
    auth_method: str  # "jwt" | "session"


def _load_active_user(db: Session, user_id: str) -> User:
    user = get_user_by_id(db, user_id)
    if user is None or not user.is_active:
        # Generic 401 — never reveal whether the subject existed.
        raise AppError("not authenticated", status_code=status.HTTP_401_UNAUTHORIZED)
    return user


def get_current_principal(
    request: Request,
    db: Session = Depends(get_db),
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    """Resolve the caller from a Bearer access token OR a signed session cookie.

    Bearer is tried first; if absent, the session cookie is verified. Either
    way an invalid/expired/absent credential yields 401 (deny-by-default).
    """
    # --- Path 1: Bearer JWT access token ---
    if credentials is not None and credentials.scheme.lower() == "bearer":
        try:
            claims = decode_token(credentials.credentials, expected_type="access")
        except TokenError as exc:
            raise AppError("not authenticated", status_code=status.HTTP_401_UNAUTHORIZED) from exc
        user = _load_active_user(db, str(claims["sub"]))
        return Principal(user=user, auth_method="jwt")

    # --- Path 2: signed session cookie ---
    session = read_session(request.cookies.get(SESSION_COOKIE_NAME))
    if session and isinstance(session.get("sub"), str):
        user = _load_active_user(db, session["sub"])
        return Principal(user=user, auth_method="session")

    raise AppError("not authenticated", status_code=status.HTTP_401_UNAUTHORIZED)


def get_current_user(principal: Principal = Depends(get_current_principal)) -> User:
    return principal.user


def require_role(*allowed_roles: str) -> Callable[[Principal], Principal]:
    """Dependency factory enforcing role-based access (least privilege)."""

    def _checker(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.user.role not in allowed_roles:
            # 403: authenticated but not authorized. Generic message.
            raise AppError("insufficient permissions", status_code=status.HTTP_403_FORBIDDEN)
        return principal

    return _checker


def enforce_csrf(request: Request, principal: Principal) -> None:
    """CSRF defense for the cookie-auth path (signed double-submit cookie).

    Only enforced for session-authenticated, state-changing requests. Bearer
    (Authorization header) auth is not sent automatically by browsers and so is
    not vulnerable to CSRF in the same way — but cookie auth IS, so we require a
    valid, signed CSRF token that matches the CSRF cookie.

    OWASP refs: A01:2021; OWASP CSRF Prevention Cheat Sheet.
    """
    from app.core.security import constant_time_equals, validate_csrf_token

    if principal.auth_method != "session":
        return  # not a cookie-auth request; CSRF check not applicable

    header_token = request.headers.get(CSRF_HEADER_NAME)
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)

    if not header_token or not cookie_token:
        raise AppError("missing CSRF token", status_code=status.HTTP_403_FORBIDDEN)
    # Double-submit: header must equal cookie, AND the token must be a valid
    # signature we issued (so an attacker can't set both to an arbitrary value
    # without our CSRF_SECRET).
    if not constant_time_equals(header_token, cookie_token):
        raise AppError("CSRF token mismatch", status_code=status.HTTP_403_FORBIDDEN)
    # Bind the token to the authenticated session subject so a token minted for
    # another user/session cannot be replayed here.
    if not validate_csrf_token(header_token, subject=principal.user.id):
        raise AppError("invalid CSRF token", status_code=status.HTTP_403_FORBIDDEN)
