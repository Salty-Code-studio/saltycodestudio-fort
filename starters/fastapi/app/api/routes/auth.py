"""Authentication routes — BOTH JWT (access+refresh) and session-cookie flows.

Security philosophy:
- tight rate limits on every auth route (brute-force / stuffing resistance).
- generic error messages (no user enumeration).
- JWT path: short-lived access token + longer refresh token; refresh enforces
  token "type" so an access token can't be used to refresh and vice-versa.
- Session path: HttpOnly + SameSite + Secure(-in-prod) signed cookie, paired
  with a signed CSRF cookie/header (double-submit). Logout clears cookies.

OWASP refs: A01, A02, A07:2021; CSRF & Session Management Cheat Sheets.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    Principal,
    enforce_csrf,
    get_current_principal,
)
from app.core.config import get_settings
from app.core.rate_limit import AUTH_RATE_LIMIT, limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_csrf_token,
    TokenError,
)
from app.core.session import sign_session
from app.core.errors import AppError
from app.db.session import get_db
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
    UserPublic,
)
from app.services.user_service import authenticate_user, register_user

router = APIRouter(prefix="/auth", tags=["auth"])

settings = get_settings()


def _set_auth_cookies(response: Response, user_id: str) -> str:
    """Set the signed session cookie + a signed CSRF cookie. Returns CSRF token."""
    session_value = sign_session({"sub": user_id})
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_value,
        max_age=settings.session_ttl_seconds,
        httponly=True,  # JS cannot read it (XSS token theft mitigation)
        secure=settings.cookie_secure,  # HTTPS-only in production
        samesite=settings.cookie_samesite,  # CSRF mitigation
        path="/",
    )
    csrf_token = generate_csrf_token(user_id)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.session_ttl_seconds,
        httponly=False,  # readable by JS so the SPA can echo it in a header
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )
    return csrf_token


def _clear_auth_cookies(response: Response) -> None:
    for name in (SESSION_COOKIE_NAME, CSRF_COOKIE_NAME):
        response.delete_cookie(key=name, path="/")


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
@limiter.limit(AUTH_RATE_LIMIT)
def register(
    request: Request,
    response: Response,  # required so slowapi can inject X-RateLimit-* headers
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> UserPublic:
    user = register_user(db, email=str(payload.email), password=payload.password)
    return UserPublic.model_validate(user)


# --------------------------------------------------------------------------- #
# JWT flow: login -> access + refresh
# --------------------------------------------------------------------------- #
@router.post("/login", response_model=TokenPair)
@limiter.limit(AUTH_RATE_LIMIT)
def login_jwt(
    request: Request,
    response: Response,  # required so slowapi can inject X-RateLimit-* headers
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenPair:
    user = authenticate_user(db, email=str(payload.email), password=payload.password)
    return TokenPair(
        access_token=create_access_token(user.id),
        refresh_token=create_refresh_token(user.id),
    )


@router.post("/refresh", response_model=TokenPair)
@limiter.limit(AUTH_RATE_LIMIT)
def refresh_jwt(
    request: Request,
    response: Response,  # required so slowapi can inject X-RateLimit-* headers
    payload: RefreshRequest,
    db: Session = Depends(get_db),
) -> TokenPair:
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
    except TokenError as exc:
        raise AppError("invalid refresh token", status_code=status.HTTP_401_UNAUTHORIZED) from exc
    subject = str(claims["sub"])
    # Rotate both tokens. For full security, persist & check the refresh `jti`
    # against a server-side allow/deny list to enable revocation and detect
    # refresh-token replay (see README "what you still must do").
    return TokenPair(
        access_token=create_access_token(subject),
        refresh_token=create_refresh_token(subject),
    )


# --------------------------------------------------------------------------- #
# Session-cookie flow: login sets cookies, logout clears them
# --------------------------------------------------------------------------- #
@router.post("/session/login", response_model=MessageResponse)
@limiter.limit(AUTH_RATE_LIMIT)
def login_session(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> MessageResponse:
    user = authenticate_user(db, email=str(payload.email), password=payload.password)
    csrf_token = _set_auth_cookies(response, user.id)
    # Also echo the CSRF token in a response header for first-load convenience.
    response.headers["x-csrf-token"] = csrf_token
    return MessageResponse(message="logged in")


@router.post("/session/logout", response_model=MessageResponse)
@limiter.limit(AUTH_RATE_LIMIT)
def logout_session(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
) -> MessageResponse:
    # State-changing cookie action -> require CSRF when authed via session.
    enforce_csrf(request, principal)
    _clear_auth_cookies(response)
    return MessageResponse(message="logged out")


# --------------------------------------------------------------------------- #
# Who am I (works for either auth method)
# --------------------------------------------------------------------------- #
@router.get("/me", response_model=UserPublic)
def me(principal: Principal = Depends(get_current_principal)) -> UserPublic:
    return UserPublic.model_validate(principal.user)
