"""
secure-headers-csp.py
---------------------------------------------------------------------------
Strict, defense-in-depth HTTP security headers for FastAPI / Starlette.

Stack: python / fastapi / starlette. Pure-stdlib + Starlette; no extra deps
beyond what FastAPI already brings.

Security philosophy applied here:
  - secure-by-default : a single middleware protects EVERY response, so a
                        forgotten route is still hardened.
  - deny-by-default   : CSP starts at `default-src 'none'`; every
                        Permissions-Policy feature is `()` (denied for all).
  - least privilege   : each directive only allows what that resource needs.
  - fail-closed       : a missing/short nonce raises; we never emit a
                        permissive fallback policy.
  - never trust client: the nonce is server-generated per request with a
                        CSPRNG (`secrets`); no request input shapes the policy.

This raises the bar against XSS, clickjacking, MIME-sniffing, SSL-stripping,
and referrer/feature leakage. It is NOT a replacement for output encoding,
input validation, or HttpOnly/SameSite cookies — it is a layer behind them.

Refs:
  OWASP Secure Headers Project  https://owasp.org/www-project-secure-headers/
  OWASP CSP Cheat Sheet         https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
  OWASP Top 10 2021 A05         https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---------------------------------------------------------------------------
"""

from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass, field

from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

# A nonce shorter than this provides too little entropy to be unguessable.
MIN_NONCE_BYTES = 16  # 128 bits, per OWASP CSP guidance.


def generate_csp_nonce(byte_length: int = MIN_NONCE_BYTES) -> str:
    """Return a fresh, CSPRNG-backed base64 nonce for a SINGLE response.

    `secrets.token_bytes` is a CSPRNG. `random` is NOT and must never be used.
    Fail-closed: refuse to mint a weak nonce rather than silently weaken CSP.
    """
    if byte_length < MIN_NONCE_BYTES:
        raise ValueError(
            f"CSP nonce must be >= {MIN_NONCE_BYTES} bytes; got {byte_length}"
        )
    return base64.b64encode(secrets.token_bytes(byte_length)).decode("ascii")


@dataclass(frozen=True)
class SecureHeadersConfig:
    """Configuration for the strict header baseline.

    Defaults are deliberately strict (deny-by-default). Widen only with a
    concrete, minimal need (least privilege).
    """

    # Roll-out switch. Start in report-only so a strict policy cannot silently
    # break the app; flip to enforce once violation reports are clean.
    report_only: bool = True
    # Optional endpoint to receive CSP violation reports during roll-out.
    report_uri: str | None = None

    # Extra origins your app genuinely needs. Keep minimal. Never add "*".
    connect_src: tuple[str, ...] = ()
    img_src: tuple[str, ...] = ()
    style_src: tuple[str, ...] = ()
    font_src: tuple[str, ...] = ()

    # Who may frame this site. Default 'none' (clickjacking-proof).
    frame_ancestors: tuple[str, ...] = ("'none'",)

    # HSTS is only honored over HTTPS. `preload` is effectively irreversible
    # for the max-age window — enable ONLY when every subdomain serves HTTPS.
    hsts: bool = True
    hsts_max_age: int = 63072000  # 2 years (OWASP-recommended long max-age).
    hsts_include_subdomains: bool = True
    hsts_preload: bool = False

    # Permissions-Policy: deny-by-default. Empty `()` disables the feature for
    # ALL origins. Add `(self)` to a feature only when the app truly uses it.
    permissions_policy: tuple[str, ...] = field(
        default=(
            "accelerometer=()",
            "autoplay=()",
            "camera=()",
            "display-capture=()",
            "encrypted-media=()",
            "fullscreen=()",
            "geolocation=()",
            "gyroscope=()",
            "magnetometer=()",
            "microphone=()",
            "midi=()",
            "payment=()",
            "usb=()",
            "interest-cohort=()",  # opt out of Topics/FLoC tracking.
        )
    )


def _build_csp(nonce: str, cfg: SecureHeadersConfig) -> str:
    """Assemble the strict CSP string for one response, using its nonce."""
    if not nonce:
        # fail-closed: never emit a policy without a usable nonce.
        raise RuntimeError("CSP nonce missing; refusing to build a policy.")

    style_src = " ".join(("'self'", *cfg.style_src))
    img_src = " ".join(("'self'", "data:", *cfg.img_src))
    font_src = " ".join(("'self'", *cfg.font_src))
    connect_src = " ".join(("'self'", *cfg.connect_src))
    frame_ancestors = " ".join(cfg.frame_ancestors)

    directives = [
        # deny-by-default: nothing allowed unless a specific directive permits it.
        "default-src 'none'",
        # Scripts: nonce + strict-dynamic. `strict-dynamic` lets a nonced script
        # load its own deps, avoiding bypassable host allowlists. The
        # 'unsafe-inline'/https: fallbacks are IGNORED by CSP3 browsers when a
        # nonce is present and only tolerated by legacy ones.
        f"script-src 'nonce-{nonce}' 'strict-dynamic' https: 'unsafe-inline'",
        # Block <object>/<embed> plugin injection.
        "object-src 'none'",
        # Block <base href> hijacking of relative resource paths.
        "base-uri 'none'",
        # Forms may only post back to same origin.
        "form-action 'self'",
        # Clickjacking defense (CSP-native).
        f"frame-ancestors {frame_ancestors}",
        "frame-src 'none'",
        f"style-src {style_src}",
        f"img-src {img_src}",
        f"font-src {font_src}",
        f"connect-src {connect_src}",
        "worker-src 'self'",
        "manifest-src 'self'",
        # Upgrade any accidental http subresource to https.
        "upgrade-insecure-requests",
    ]
    if cfg.report_uri:
        directives.append(f"report-uri {cfg.report_uri}")
    return "; ".join(directives)


class SecureHeadersMiddleware(BaseHTTPMiddleware):
    """Starlette/FastAPI middleware that sets the strict header baseline on
    every response and exposes a per-request CSP nonce.

    The nonce is stored on `request.state.csp_nonce` so templates / route
    handlers can reference it on inline <script nonce="..."> tags.
    """

    def __init__(self, app: ASGIApp, config: SecureHeadersConfig | None = None) -> None:
        super().__init__(app)
        self._cfg = config or SecureHeadersConfig()

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        cfg = self._cfg

        # 1) Mint a fresh nonce for THIS request and expose it to handlers.
        nonce = generate_csp_nonce()
        request.state.csp_nonce = nonce

        # 2) Run the route.
        response: Response = await call_next(request)

        # 3) Apply headers to the response (secure-by-default: every route).
        csp = _build_csp(nonce, cfg)
        header_name = (
            "Content-Security-Policy-Report-Only"
            if cfg.report_only
            else "Content-Security-Policy"
        )
        response.headers[header_name] = csp

        # MIME-sniffing protection (stops data being executed as script).
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Legacy clickjacking defense for browsers lacking frame-ancestors.
        response.headers["X-Frame-Options"] = (
            "SAMEORIGIN" if "'self'" in cfg.frame_ancestors else "DENY"
        )

        # Referrer-Policy: origin-only cross-site; full URL only same-origin.
        # Prevents leaking path/query (tokens/PII) to third parties.
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Permissions-Policy: deny-by-default for powerful browser features.
        response.headers["Permissions-Policy"] = ", ".join(cfg.permissions_policy)

        # Cross-origin isolation hardening (limits data-theft side channels).
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        # HSTS — only honored by browsers over HTTPS. Set it only when this
        # request arrived over TLS (or you terminate TLS in front of the app).
        if cfg.hsts and request.url.scheme == "https":
            hsts_value = f"max-age={cfg.hsts_max_age}"
            if cfg.hsts_include_subdomains:
                hsts_value += "; includeSubDomains"
            if cfg.hsts_preload:
                # IRREVERSIBLE for the max-age window — opt in only when every
                # subdomain can serve HTTPS.
                hsts_value += "; preload"
            response.headers["Strict-Transport-Security"] = hsts_value

        # Don't advertise the server/framework (least information disclosure).
        if "server" in response.headers:
            del response.headers["server"]

        return response


# ---------------------------------------------------------------------------
# FastAPI usage
# ---------------------------------------------------------------------------
#   from fastapi import FastAPI, Request
#   from fastapi.responses import HTMLResponse
#   from secure_headers_csp import SecureHeadersMiddleware, SecureHeadersConfig
#
#   app = FastAPI()
#   app.add_middleware(
#       SecureHeadersMiddleware,
#       config=SecureHeadersConfig(
#           report_only=True,           # observe first; flip to False to enforce
#           report_uri="/csp-report",
#           hsts_preload=False,         # opt in only after verifying subdomains
#       ),
#   )
#
#   @app.get("/", response_class=HTMLResponse)
#   async def home(request: Request) -> HTMLResponse:
#       # Reference the per-request nonce on every inline script.
#       nonce = request.state.csp_nonce
#       return HTMLResponse(
#           f'<!doctype html><html><head><title>ok</title></head>'
#           f'<body><script nonce="{nonce}">/* trusted inline */</script></body></html>'
#       )
# ---------------------------------------------------------------------------
