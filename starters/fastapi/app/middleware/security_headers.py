"""Secure response headers + CSP (the FastAPI equivalent of Helmet).

Adds defense-in-depth browser protections on every response.

OWASP refs: A05:2021 Security Misconfiguration; OWASP Secure Headers Project.

Headers set:
- Content-Security-Policy: locked-down default-src 'self', no inline scripts.
  This API serves JSON, so the policy is deliberately restrictive. Adjust if you
  serve HTML/assets.
- Strict-Transport-Security: force HTTPS for a year incl. subdomains (prod only).
- X-Content-Type-Options: nosniff — stop MIME sniffing.
- X-Frame-Options + frame-ancestors 'none' — clickjacking defense.
- Referrer-Policy: no-referrer — don't leak URLs cross-origin.
- Permissions-Policy: disable powerful features by default (least privilege).
- Cross-Origin-Opener/Resource/Embedder policies — isolate the browsing context.
- X-Powered-By / Server scrubbing — reduce fingerprinting.
"""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# API-only CSP: nothing is allowed to load, frames are denied, base/forms locked.
_CSP = (
    "default-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "object-src 'none'; "
    "upgrade-insecure-requests"
)

_PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=(), interest-cohort=()"
)


class SecurityHeadersMiddleware:
    """Pure-ASGI middleware so headers are applied to every response, including
    error and streaming responses."""

    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                added: list[tuple[bytes, bytes]] = [
                    (b"content-security-policy", _CSP.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", _PERMISSIONS_POLICY.encode()),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (b"cross-origin-embedder-policy", b"require-corp"),
                    (b"cache-control", b"no-store"),
                ]
                if self.hsts:
                    added.append(
                        (
                            b"strict-transport-security",
                            b"max-age=31536000; includeSubDomains; preload",
                        )
                    )

                # Drop fingerprinting headers if a downstream layer set them.
                lowered_drop = {b"server", b"x-powered-by"}
                headers[:] = [(k, v) for (k, v) in headers if k.lower() not in lowered_drop]
                headers.extend(added)
            await send(message)

        await self.app(scope, receive, send_with_headers)
