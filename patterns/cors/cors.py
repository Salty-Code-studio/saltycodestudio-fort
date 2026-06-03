"""cors.py - Hardened CORS for FastAPI / Starlette (Python).

Part of saltycodestudio-fort. See ./README.md for the full threat model.

Security philosophy (see ../../PRINCIPLES.md):
  - Deny by default: no allowlist match => no CORS allow headers => the browser's
    Same-Origin Policy blocks the cross-origin read. Fail closed.
  - Least privilege: only the exact origins, methods, and headers you need.
  - Never trust client input: the request `Origin` header is attacker-
    controllable. We only ever use it to LOOK UP an entry in our own allowlist;
    we never reflect it back. The value we send is the matched entry FROM OUR LIST.
  - Validate at the trust boundary (Internet -> app).

Why a custom middleware instead of just Starlette's stock CORSMiddleware?
  Starlette's CORSMiddleware is fine when used carefully, but it makes two
  dangerous footguns easy:
    1. `allow_origins=["*"]` together with `allow_credentials=True` is silently
       coerced into reflecting the Origin (it cannot send "*" with credentials),
       effectively allowing every origin to read credentialed responses.
    2. `allow_origin_regex` invites loose patterns (suffix/substring matches) that
       let `evil-example.com` or `example.com.attacker.com` through.
  This middleware removes both footguns: exact-equality matching only, and a hard
  invariant that credentials require a concrete, non-empty allowlist (never "*").

What this does NOT do (by design):
  - It is not authentication, authorization, CSRF protection, or rate limiting.
    CORS is a *browser* policy enforced by the browser; non-browser clients (curl,
    server-to-server) ignore it. Keep authn/authz on every request regardless.
    (OWASP A01:2021 - Broken Access Control.)

Reference: OWASP A05:2021 Security Misconfiguration; OWASP API Security Top 10;
WHATWG Fetch CORS protocol; MDN CORS.

Requires: starlette (bundled with FastAPI). No other dependencies.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send


# ============================================================================
# 1. Configuration
# ============================================================================


@dataclass(frozen=True)
class CorsConfig:
    """Immutable CORS policy.

    allowed_origins: exact, full origins ("scheme://host[:port]", no path, no
        trailing slash), matched by EXACT equality - never substring/suffix/regex.
    allowed_methods / allowed_headers: least-privilege lists; never "*".
    exposed_headers: response headers the calling page's JS may read.
    allow_credentials: enable ONLY when needed; when True we emit a single concrete
        origin, NEVER "*".
    max_age_seconds: preflight cache lifetime (kept modest so changes propagate).
    """

    allowed_origins: frozenset[str]
    allowed_methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
    allowed_headers: tuple[str, ...] = ("Content-Type", "Authorization")
    exposed_headers: tuple[str, ...] = field(default_factory=tuple)
    allow_credentials: bool = False
    max_age_seconds: int = 600

    def __post_init__(self) -> None:
        # Hard invariant: credentials must never be paired with a wildcard/empty
        # policy. We never emit "*"; this also blocks the "credentials + empty
        # allowlist" misconfiguration. Fail closed at construction time.
        if self.allow_credentials and not self.allowed_origins:
            raise ValueError(
                "allow_credentials=True requires a non-empty allowed_origins allowlist. "
                "Credentialed CORS must name concrete origins; '*' with credentials is forbidden."
            )
        for origin in self.allowed_origins:
            if _normalize_configured_origin(origin) != origin:
                raise ValueError(
                    f"Invalid CORS origin {origin!r}. Expected an exact origin like "
                    f'"https://app.example.com" (scheme://host[:port], no path, no "*", no "null").'
                )


def _normalize_configured_origin(value: str) -> str | None:
    """Validate/normalize a CONFIGURED origin (from our config, not the request).

    Returns the canonical "scheme://host[:port]" or None if invalid. Rejects "*",
    "null", paths, trailing slashes, query/fragment, and non-http(s) schemes.
    """
    if value == "*" or value.lower() == "null":
        return None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https"):
        return None
    if not parts.netloc:
        return None
    # An origin has no path/query/fragment. Browsers send exactly scheme://host[:port].
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    # Lowercase scheme + host (host is case-insensitive); preserve explicit port.
    host = parts.hostname or ""
    netloc = host.lower()
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    return f"{parts.scheme.lower()}://{netloc}"


def cors_config_from_env(env: dict[str, str] | None = None) -> CorsConfig:
    """Build a CorsConfig from environment variables.

    Driving the allowlist from config (not code) keeps prod/staging/dev distinct
    and keeps localhost out of production. Origins are not secrets, but sourcing
    them from config keeps them deploy-specific and reviewable.

    Env:
      CORS_ALLOWED_ORIGINS    comma-separated exact origins
      CORS_ALLOWED_METHODS    comma-separated; default GET,POST,PUT,PATCH,DELETE,OPTIONS
      CORS_ALLOWED_HEADERS    comma-separated; default Content-Type,Authorization
      CORS_EXPOSED_HEADERS    comma-separated; default none
      CORS_ALLOW_CREDENTIALS  "true" to enable; default false
      CORS_MAX_AGE_SECONDS    integer; default 600
    """
    src = env if env is not None else dict(os.environ)

    def parse_list(raw: str | None) -> list[str]:
        return [item.strip() for item in (raw or "").split(",") if item.strip()]

    raw_origins = parse_list(src.get("CORS_ALLOWED_ORIGINS"))
    normalized: set[str] = set()
    for o in raw_origins:
        canon = _normalize_configured_origin(o)
        if canon is None:
            raise ValueError(
                f"Invalid CORS origin in CORS_ALLOWED_ORIGINS: {o!r}. "
                f'Expected an exact origin like "https://app.example.com".'
            )
        normalized.add(canon)

    methods = parse_list(src.get("CORS_ALLOWED_METHODS"))
    headers = parse_list(src.get("CORS_ALLOWED_HEADERS"))
    exposed = parse_list(src.get("CORS_EXPOSED_HEADERS"))

    try:
        max_age = int(src.get("CORS_MAX_AGE_SECONDS", "600"))
    except ValueError:
        max_age = 600
    max_age = max(0, min(86_400, max_age))

    return CorsConfig(
        allowed_origins=frozenset(normalized),
        allowed_methods=tuple(methods) if methods else ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"),
        allowed_headers=tuple(headers) if headers else ("Content-Type", "Authorization"),
        exposed_headers=tuple(exposed),
        allow_credentials=(src.get("CORS_ALLOW_CREDENTIALS", "").lower() == "true"),
        max_age_seconds=max_age,
    )


# ============================================================================
# 2. Framework-agnostic core - the security decision lives here.
# ============================================================================


@dataclass
class CorsDecision:
    origin_allowed: bool
    is_preflight: bool
    headers: dict[str, str]
    preflight_status: int | None = None


def evaluate_cors(method: str, origin: str | None, config: CorsConfig) -> CorsDecision:
    """Decide the CORS headers for a request.

    The ONLY place an origin string is trusted is the exact-equality lookup against
    config.allowed_origins. The value written to Access-Control-Allow-Origin is the
    request origin ONLY AFTER it is confirmed to be a member of our own allowlist -
    i.e. we echo a value we already vouch for, never reflect arbitrary input.
    """
    headers: dict[str, str] = {}
    is_options = method.upper() == "OPTIONS"

    # `Origin` is client-controlled / untrusted. Absent => same-origin or non-CORS;
    # emit no allow headers. Exact equality only. Never match the literal "null".
    origin_allowed = (
        origin is not None
        and origin.lower() != "null"
        and origin in config.allowed_origins
    )

    if not origin_allowed:
        # Fail closed: no Access-Control-Allow-Origin at all. The browser SOP blocks
        # the cross-origin read. (Non-browser clients ignore CORS - that's expected;
        # CORS is not access control.)
        return CorsDecision(
            origin_allowed=False,
            is_preflight=is_options and origin is not None,
            headers=headers,
            preflight_status=204 if is_options else None,
        )

    # Safe to echo: `origin` is a confirmed member of our allowlist.
    headers["Access-Control-Allow-Origin"] = origin  # type: ignore[assignment]
    # The allow-origin value depends on the request Origin, so caches MUST vary on it.
    headers["Vary"] = "Origin"

    if config.allow_credentials:
        # Only ever set with a single concrete origin (above) - NEVER with "*".
        headers["Access-Control-Allow-Credentials"] = "true"

    if config.exposed_headers:
        headers["Access-Control-Expose-Headers"] = ", ".join(config.exposed_headers)

    if is_options:
        # Preflight: advertise exactly the methods/headers we support. No wildcards.
        headers["Access-Control-Allow-Methods"] = ", ".join(config.allowed_methods)
        headers["Access-Control-Allow-Headers"] = ", ".join(config.allowed_headers)
        headers["Access-Control-Max-Age"] = str(config.max_age_seconds)
        return CorsDecision(origin_allowed=True, is_preflight=True, headers=headers, preflight_status=204)

    return CorsDecision(origin_allowed=True, is_preflight=False, headers=headers)


# ============================================================================
# 3. Starlette / FastAPI ASGI middleware
# ============================================================================


class HardenedCORSMiddleware:
    """Pure-ASGI CORS middleware with exact-match, deny-by-default semantics.

    Usage (FastAPI):

        from fastapi import FastAPI
        from cors import HardenedCORSMiddleware, cors_config_from_env

        app = FastAPI()
        app.add_middleware(HardenedCORSMiddleware, config=cors_config_from_env())

    Add it early (outermost) so preflight is answered before auth/business logic.
    """

    def __init__(self, app: ASGIApp, config: CorsConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # WebSocket/lifespan: pass through untouched.
            await self.app(scope, receive, send)
            return

        request_headers = Headers(scope=scope)
        origin = request_headers.get("origin")
        method: str = scope.get("method", "GET")

        decision = evaluate_cors(method, origin, self.config)

        # Answer preflight here so it never reaches route handlers or auth.
        # Browsers send preflight WITHOUT credentials and expect a header-bearing 2xx.
        if method.upper() == "OPTIONS" and origin is not None:
            response_headers = MutableHeaders()
            for name, value in decision.headers.items():
                response_headers.append(name, value)
            await send(
                {
                    "type": "http.response.start",
                    "status": decision.preflight_status or 204,
                    "headers": response_headers.raw,
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return

        # Non-preflight: let the request through, but attach CORS headers to the
        # response start message (only safe, allowlist-derived values).
        async def send_with_cors(message: Message) -> None:
            if message["type"] == "http.response.start" and decision.headers:
                response_headers = MutableHeaders(scope=message)
                for name, value in decision.headers.items():
                    # `Vary` may already exist; append rather than overwrite so we
                    # don't clobber an existing Vary set by the app.
                    if name == "Vary":
                        _append_vary(response_headers, value)
                    else:
                        response_headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_cors)


def _append_vary(headers: MutableHeaders, value: str) -> None:
    """Add `value` to the Vary header without duplicating it (case-insensitive)."""
    existing = headers.get("Vary")
    if not existing:
        headers["Vary"] = value
        return
    fields: Iterable[str] = (f.strip() for f in existing.split(","))
    lowered = {f.lower() for f in fields if f}
    if value.lower() not in lowered:
        headers["Vary"] = f"{existing}, {value}"


# ============================================================================
# 4. Example wiring (illustrative; not executed on import)
# ============================================================================
#
#   # main.py
#   from fastapi import FastAPI
#   from cors import HardenedCORSMiddleware, cors_config_from_env
#
#   app = FastAPI()
#   # Reads CORS_ALLOWED_ORIGINS etc. from the environment. With an empty allowlist
#   # this denies all cross-origin reads by default (fail closed) - safe.
#   app.add_middleware(HardenedCORSMiddleware, config=cors_config_from_env())
#
#   @app.get("/health")
#   async def health() -> dict[str, str]:
#       return {"status": "ok"}
#
# Run:  CORS_ALLOWED_ORIGINS="https://app.example.com" uvicorn main:app
#
# Negative test (must NOT echo the origin):
#   curl -i -H "Origin: https://evil.example" http://localhost:8000/health
# Positive test (echoes the exact allowlisted origin + Vary: Origin):
#   curl -i -H "Origin: https://app.example.com" http://localhost:8000/health
# Preflight test:
#   curl -i -X OPTIONS -H "Origin: https://app.example.com" \
#        -H "Access-Control-Request-Method: POST" http://localhost:8000/health
