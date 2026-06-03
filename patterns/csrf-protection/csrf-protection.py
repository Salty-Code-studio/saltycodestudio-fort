"""
csrf-protection.py — Hardened CSRF defense for cookie-based auth (FastAPI).

Implements the OWASP-recommended layered controls (defense-in-depth):

    Layer 1  SameSite + Secure + HttpOnly cookie attributes (browser-enforced)
    Layer 2  Signed double-submit token (HMAC-bound to the session; stateless)
             OR Synchronizer token (server-stored; stateful) — both provided
    Layer 3  Origin / Referer allowlist verification (fail-closed)

Security philosophy applied here:
    - secure-by-default: session cookie => HttpOnly + Secure + SameSite=Lax, __Host- prefix.
    - never trust client input: every token verified server-side, constant-time.
    - fail-closed: missing/malformed token or disallowed Origin => 403.
    - least privilege: GET/HEAD/OPTIONS are safe and require no token.
    - no secrets in code: HMAC secret read from the environment (fail-closed if absent).

Standard library only for the crypto primitives (`hmac`, `hashlib`, `secrets`).
FastAPI/Starlette is the only third-party dependency for the adapters.

Ref: OWASP CSRF Prevention Cheat Sheet
     https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

Usage (dependency form, recommended):

    from fastapi import Depends, FastAPI, Request, Response
    from csrf_protection import (
        CsrfProtect, issue_csrf_token, build_csrf_cookie_kwargs, CSRF_COOKIE_NAME,
    )

    app = FastAPI()

    @app.get("/csrf")
    def get_csrf(request: Request, response: Response):
        session_id = get_session_id(request)            # your auth layer
        token = issue_csrf_token(session_id)
        response.set_cookie(value=token, **build_csrf_cookie_kwargs())
        return {"csrfToken": token}

    @app.post("/transfer", dependencies=[Depends(CsrfProtect(get_session_id))])
    def transfer(...):
        ...                                              # only runs if CSRF passed
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional, Protocol
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, status

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

#: Cookie name. The ``__Host-`` prefix is browser-enforced: the cookie is only
#: accepted when it is Secure, Path=/, and has NO Domain attribute — preventing a
#: sibling subdomain from overwriting it (closes the double-submit injection gap).
CSRF_COOKIE_NAME = "__Host-csrf"

#: Header the client echoes the token back in (double-submit).
CSRF_HEADER_NAME = "x-csrf-token"

#: Token lifetime in seconds (the signed token carries its own expiry).
TOKEN_TTL_SECONDS = 60 * 60 * 8  # 8h

#: HTTP methods that are read-only / "safe" and never require a CSRF token.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _get_csrf_secret() -> bytes:
    """Read the HMAC secret. NEVER hardcode it. Fail-closed if absent/weak."""
    secret = os.environ.get("CSRF_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError(
            "CSRF_SECRET env var is required and must be >= 32 chars. "
            "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    return secret.encode("utf-8")


def _allowed_origins() -> frozenset[str]:
    """Trusted origins allowed to make state-changing requests (deny-by-default)."""
    raw = os.environ.get("CSRF_ALLOWED_ORIGINS", "https://app.example.com")
    return frozenset(o.strip() for o in raw.split(",") if o.strip())


# ---------------------------------------------------------------------------
# Constant-time helpers
# ---------------------------------------------------------------------------


def _constant_time_equal(a: str, b: str) -> bool:
    """Constant-time comparison; avoids timing side channels (OWASP)."""
    # hmac.compare_digest is the standard constant-time primitive in Python.
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# Signed double-submit token (stateless)
# ---------------------------------------------------------------------------
#
# Token format:
#   "<random>.<expiry>.<urlsafe_b64(HMAC-SHA256(secret, '<random>.<expiry>.<sessionId>'))>"
#
# Binding the HMAC to the session id is what hardens the double-submit pattern:
# a cookie-injecting attacker who does not know the victim's session id (and the
# server secret) cannot forge a valid token. (OWASP: signed double-submit.)


def _sign(payload: str) -> str:
    digest = hmac.new(_get_csrf_secret(), payload.encode("utf-8"), hashlib.sha256).digest()
    # urlsafe base64 without padding, to keep the token cookie-safe.
    import base64

    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def issue_csrf_token(session_id: str) -> str:
    """Mint a fresh CSRF token bound to ``session_id``."""
    if not session_id:
        raise ValueError("issue_csrf_token: session_id is required")
    random = secrets.token_urlsafe(32)  # 256 bits of entropy
    expiry = int(time.time()) + TOKEN_TTL_SECONDS
    payload = f"{random}.{expiry}.{session_id}"
    mac = _sign(payload)
    return f"{random}.{expiry}.{mac}"


def verify_csrf_token(token: Optional[str], session_id: Optional[str]) -> bool:
    """Verify a token against the session it must be bound to. Fail-closed."""
    if not token or not session_id:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    random, expiry_str, mac = parts
    try:
        expiry = int(expiry_str)
    except ValueError:
        return False
    if int(time.time()) > expiry:  # expired => reject
        return False
    expected_mac = _sign(f"{random}.{expiry}.{session_id}")
    return _constant_time_equal(mac, expected_mac)


# ---------------------------------------------------------------------------
# Secure cookie helpers
# ---------------------------------------------------------------------------


def build_csrf_cookie_kwargs(same_site: str = "lax") -> dict:
    """
    Keyword args for ``response.set_cookie(value=token, **build_csrf_cookie_kwargs())``.

    The CSRF cookie is intentionally NOT httponly in the double-submit model,
    because the SPA must read it to echo it back in the header. The *session*
    cookie, by contrast, MUST be httponly (see ``build_session_cookie_kwargs``).
    The ``__Host-`` prefix forces secure + path=/ + no domain (browser-enforced).
    """
    if same_site not in ("lax", "strict"):
        raise ValueError("same_site must be 'lax' or 'strict' for CSRF cookies")
    return dict(
        key=CSRF_COOKIE_NAME,
        path="/",
        secure=True,          # HTTPS-only; required by __Host- prefix
        httponly=False,       # client JS reads it for the double-submit header
        samesite=same_site,   # Layer 1
        max_age=TOKEN_TTL_SECONDS,
    )


def build_session_cookie_kwargs(name: str) -> dict:
    """
    Reference: how the *session/auth* cookie (the ambient-authority credential)
    should be set — httponly + secure + samesite. This is CSRF Layer 1.
    """
    return dict(
        key=f"__Host-{name}",
        path="/",
        secure=True,
        httponly=True,        # not readable by JS — mitigates token theft via XSS
        samesite="lax",       # Layer 1: withhold cookie on cross-site POST/subresource
        max_age=TOKEN_TTL_SECONDS,
    )


# ---------------------------------------------------------------------------
# Origin / Referer verification (Layer 3)
# ---------------------------------------------------------------------------


def _origin_of(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    try:
        s = urlsplit(url)
        if not s.scheme or not s.netloc:
            return None
        return f"{s.scheme}://{s.netloc}"
    except ValueError:
        return None


def is_allowed_origin(origin: Optional[str], referer: Optional[str]) -> bool:
    """
    Verify the request origin against the allowlist. The browser sets ``Origin``
    on cross-site/POST requests and page JS cannot spoof it cross-site.
    Fail-closed: no verifiable origin on a state-changing request => reject.
    (OWASP: verifying origin with standard headers.)
    """
    candidate = origin or _origin_of(referer)
    if not candidate:
        return False
    return candidate in _allowed_origins()


# ---------------------------------------------------------------------------
# Framework-agnostic core guard
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CsrfRequestView:
    method: str
    submitted_token: Optional[str]  # from header (preferred) or body field
    cookie_token: Optional[str]     # from the double-submit cookie
    session_id: Optional[str]       # server-known session id to bind the token to
    origin: Optional[str]
    referer: Optional[str]


@dataclass(frozen=True)
class CsrfResult:
    ok: bool
    reason: str = "ok"


def check_csrf(req: CsrfRequestView) -> CsrfResult:
    """Single source of truth: is this state-changing request CSRF-safe? Deny-by-default."""
    # Least privilege: safe (read-only) methods need no token.
    if req.method.upper() in SAFE_METHODS:
        return CsrfResult(ok=True)

    # Layer 3: Origin/Referer must be on the allowlist (cheap, fail-closed).
    if not is_allowed_origin(req.origin, req.referer):
        return CsrfResult(ok=False, reason="origin_not_allowed")

    # No session => no cookie auth to abuse; a bearer-only route should not reach
    # this guard. Reject here for safety (fail-closed).
    if not req.session_id:
        return CsrfResult(ok=False, reason="no_session")

    # Layer 2a: double-submit — cookie value and submitted value must match (constant-time).
    if (
        not req.cookie_token
        or not req.submitted_token
        or not _constant_time_equal(req.cookie_token, req.submitted_token)
    ):
        return CsrfResult(ok=False, reason="csrf_token_mismatch")

    # Layer 2b: the submitted token must be a valid, unexpired, session-bound HMAC.
    if not verify_csrf_token(req.submitted_token, req.session_id):
        return CsrfResult(ok=False, reason="csrf_token_invalid")

    return CsrfResult(ok=True)


# ---------------------------------------------------------------------------
# FastAPI dependency adapter
# ---------------------------------------------------------------------------

# A callable that extracts the server-known session id from the request.
SessionIdGetter = Callable[[Request], Optional[str]]


class CsrfProtect:
    """
    FastAPI dependency that enforces CSRF on state-changing requests.

    Attach per-route or per-router:

        protect = CsrfProtect(get_session_id)
        @app.post("/transfer", dependencies=[Depends(protect)])
        async def transfer(...): ...

    Raises HTTP 403 (fail-closed) when validation fails.
    """

    def __init__(self, get_session_id: SessionIdGetter) -> None:
        self._get_session_id = get_session_id

    async def __call__(self, request: Request) -> None:
        submitted = request.headers.get(CSRF_HEADER_NAME)
        if not submitted and request.headers.get("content-type", "").startswith(
            "application/json"
        ):
            # Optionally accept the token from a JSON body field. We do NOT consume
            # the stream destructively for the route: Starlette caches the body, so
            # await request.json() here is safe for the downstream handler too.
            try:
                body = await request.json()
                if isinstance(body, dict):
                    submitted = body.get("csrfToken")
            except Exception:  # noqa: BLE001 - malformed body => no token => fail-closed
                submitted = None

        result = check_csrf(
            CsrfRequestView(
                method=request.method,
                submitted_token=submitted,
                cookie_token=request.cookies.get(CSRF_COOKIE_NAME),
                session_id=self._get_session_id(request),
                origin=request.headers.get("origin"),
                referer=request.headers.get("referer"),
            )
        )
        if not result.ok:
            # fail-closed; expose only a stable reason code, not internal detail.
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": "csrf_validation_failed", "reason": result.reason},
            )


# ---------------------------------------------------------------------------
# Starlette middleware adapter (apply CSRF globally; safe methods bypass)
# ---------------------------------------------------------------------------
#
#   from starlette.middleware.base import BaseHTTPMiddleware
#   app.add_middleware(CsrfMiddleware, get_session_id=get_session_id)
#
# Defined without importing BaseHTTPMiddleware at module top so this file can be
# imported even in environments that only need the dependency form.


def make_csrf_middleware(get_session_id: SessionIdGetter):
    """Factory returning a Starlette BaseHTTPMiddleware subclass bound to your session getter."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class CsrfMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):  # type: ignore[override]
            submitted = request.headers.get(CSRF_HEADER_NAME)
            result = check_csrf(
                CsrfRequestView(
                    method=request.method,
                    submitted_token=submitted,
                    cookie_token=request.cookies.get(CSRF_COOKIE_NAME),
                    session_id=get_session_id(request),
                    origin=request.headers.get("origin"),
                    referer=request.headers.get("referer"),
                )
            )
            if not result.ok:
                return JSONResponse(
                    {"error": "csrf_validation_failed", "reason": result.reason},
                    status_code=status.HTTP_403_FORBIDDEN,
                )
            return await call_next(request)

    return CsrfMiddleware


# ---------------------------------------------------------------------------
# Synchronizer Token Pattern (stateful alternative) — reference implementation
# ---------------------------------------------------------------------------
#
# If you prefer server-side storage over the signed double-submit model, store the
# minted token in your session store and compare on submit. Strongest OWASP
# pattern, but requires shared session state.


class SessionTokenStore(Protocol):
    async def save(self, session_id: str, token: str, ttl_seconds: int) -> None: ...
    async def load(self, session_id: str) -> Optional[str]: ...


async def issue_synchronizer_token(session_id: str, store: SessionTokenStore) -> str:
    if not session_id:
        raise ValueError("issue_synchronizer_token: session_id required")
    token = secrets.token_urlsafe(32)
    await store.save(session_id, token, TOKEN_TTL_SECONDS)
    return token


async def verify_synchronizer_token(
    submitted_token: Optional[str],
    session_id: Optional[str],
    store: SessionTokenStore,
) -> bool:
    if not submitted_token or not session_id:  # fail-closed
        return False
    stored = await store.load(session_id)
    if not stored:
        return False
    return _constant_time_equal(submitted_token, stored)  # constant-time compare
