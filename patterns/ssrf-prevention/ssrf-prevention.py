"""ssrf-prevention.py — Hardened, SSRF-resistant outbound HTTP fetch for Python.

Part of saltycodestudio-fort. See README.md and ../../PRINCIPLES.md.

Threat: Server-Side Request Forgery (OWASP A10:2021 / API7:2023, CWE-918).
When the server fetches a URL an attacker can influence, the attacker can steer
it at the cloud metadata service (169.254.169.254 -> IAM credential theft), at
loopback/private/link-local internal services, or at dangerous schemes
(file://, gopher://). This module fails closed and layers controls:

  1. Parse + scheme allowlist (https by default), reject embedded creds/ports.
  2. Optional host allowlist (prefer this when the use case allows it).
  3. Resolve DNS ourselves and validate EVERY resolved IP against the full set
     of private/loopback/link-local/reserved ranges (IPv4 + IPv6, including
     IPv4-mapped IPv6 and 169.254.169.254). The stdlib `ipaddress` module does
     the heavy lifting and correctly handles alternate IP encodings.
  4. PIN the validated IP for the actual TCP connection (defeats DNS-rebinding
     TOCTOU) while still sending the original Host header / SNI.
  5. Do NOT auto-follow redirects; follow manually with a hop cap and
     re-validate every hop.
  6. Tight timeouts + response-size cap; never reflect raw upstream output.

Application checks are defense-in-depth. The primary control is at the network
layer: default-deny egress firewall + IMDSv2 with hop limit 1.

Dependencies: httpx>=0.24 (pip install httpx). Standard library otherwise.
Usable from FastAPI route handlers — see the bottom of the file.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, urljoin

import httpx

# ---------------------------------------------------------------------------
# Configuration (secure-by-default; tighten per deployment).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GuardOptions:
    """Secure-by-default outbound-fetch policy. Deny by default everywhere."""

    # Allowed URL schemes. Default: https only. Add "http" only if you must.
    allowed_schemes: tuple[str, ...] = ("https",)
    # Optional exact-match host allowlist. When non-empty, ONLY these hostnames
    # may be fetched. Strongly preferred when a fixed destination set is viable.
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    # Allowed ports. Default: 443 (and 80 if http is allowed; see __post_init__).
    allowed_ports: frozenset[int] = field(default_factory=lambda: frozenset({443}))
    # Max redirects to follow manually (each re-validated). Default: 3.
    max_redirects: int = 3
    # Per-request timeout in seconds. Default: 5.0.
    timeout_s: float = 5.0
    # Max response body bytes to read. Default: 5 MiB.
    max_response_bytes: int = 5 * 1024 * 1024


class SsrfBlockedError(Exception):
    """Raised when a URL is blocked.

    The message/reason are safe to LOG server-side. Never echo them verbatim to
    the client, or you create a blind-SSRF oracle.
    """

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


# ---------------------------------------------------------------------------
# Layer 3 — IP classification. Deny by default: only "global" (publicly
# routable) unicast addresses are allowed. `ipaddress` already understands
# loopback/private/link-local/multicast/reserved, and parses alternate
# encodings, so we lean on it rather than hand-rolling string checks.
# ---------------------------------------------------------------------------

# Extra ranges that are not flagged by .is_global alone but must be blocked for
# SSRF. (IANA special-purpose registries.) `.is_global` already excludes
# loopback/private/link-local/etc., but we list a few explicitly for clarity and
# to block carrier-grade NAT and benchmarking which are technically non-global.
_EXTRA_BLOCKED_V4 = (
    ipaddress.ip_network("100.64.0.0/10"),  # carrier-grade NAT
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
)


def is_unsafe_ip(ip_str: str) -> bool:
    """Return True if this literal IP (v4 or v6) is unsafe to connect to.

    Fails closed: anything that is not a parseable, global (publicly routable)
    unicast address is treated as unsafe. Explicitly covers loopback, private,
    link-local (169.254.0.0/16 -> the cloud metadata range, and fe80::/10),
    unique-local (fc00::/7), multicast, reserved, unspecified, and
    IPv4-mapped IPv6 (::ffff:127.0.0.1 / ::ffff:169.254.169.254).
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> fail closed

    # Unwrap IPv4-mapped / IPv4-compatible IPv6 and re-check the embedded IPv4,
    # so ::ffff:169.254.169.254 cannot bypass the IPv4 checks.
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_unsafe_ip(str(ip.ipv4_mapped))
        # sixtofour and teredo embed an IPv4 address; treat their embedded v4 too.
        if getattr(ip, "sixtofour", None) is not None:
            return is_unsafe_ip(str(ip.sixtofour))
        if getattr(ip, "teredo", None) is not None:
            return is_unsafe_ip(str(ip.teredo[1]))

    # Always block these categories outright, regardless of is_global. Note that
    # some multicast scopes report is_global == True in the stdlib, so multicast
    # MUST be checked explicitly and cannot rely on the is_global rule alone.
    if (
        ip.is_multicast
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_private
    ):
        return True

    # Core rule: after the explicit categories above, only globally routable
    # addresses are permitted. Fail closed on anything non-global.
    if not ip.is_global:
        return True

    # Belt-and-suspenders for ranges some stdlib versions mark inconsistently.
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _EXTRA_BLOCKED_V4):
            return True

    return False


# ---------------------------------------------------------------------------
# Layers 1 & 2 — Parse, scheme/host/port allowlist. Returns (scheme, host, port).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ValidatedUrl:
    raw: str
    scheme: str
    host: str  # hostname without brackets, lowercased
    port: int


def _validate_url_shape(raw_url: str, opts: GuardOptions) -> _ValidatedUrl:
    try:
        parsed = urlparse(raw_url)
    except ValueError as exc:  # malformed IPv6 literal, etc.
        raise SsrfBlockedError("URL did not parse", "unparseable") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in opts.allowed_schemes:
        raise SsrfBlockedError(f"scheme {scheme!r} not allowed", "scheme")

    # Embedded credentials (https://user:pass@host) are a parser-confusion vector.
    if parsed.username or parsed.password:
        raise SsrfBlockedError("embedded credentials not allowed", "userinfo")

    host = (parsed.hostname or "").lower()
    if not host:
        raise SsrfBlockedError("missing host", "no-host")

    default_port = 443 if scheme == "https" else 80
    try:
        port = parsed.port or default_port
    except ValueError as exc:  # non-numeric port
        raise SsrfBlockedError("invalid port", "port") from exc
    if port not in opts.allowed_ports:
        raise SsrfBlockedError(f"port {port} not allowed", "port")

    if opts.allowed_hosts:
        if host not in {h.lower() for h in opts.allowed_hosts}:
            raise SsrfBlockedError(f"host {host!r} not in allowlist", "host-allowlist")

    # If the host is a bare IP literal, validate it immediately (no DNS needed).
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal and is_unsafe_ip(host):
        raise SsrfBlockedError("host is a blocked IP literal", "ip-literal")

    return _ValidatedUrl(raw=raw_url, scheme=scheme, host=host, port=port)


# ---------------------------------------------------------------------------
# Layers 3 & 4 — Resolve DNS, validate every IP, and PIN one safe IP for the
# connection. Pinning is what defeats DNS rebinding: httpx connects to the exact
# IP we approved, not whatever DNS says at connect time. The original Host
# header and SNI are preserved so TLS and virtual hosting still work.
# ---------------------------------------------------------------------------


def _resolve_and_pin(host: str) -> str:
    """Resolve `host`, ensure EVERY resolved IP is safe, return one pinned IP."""
    try:
        ipaddress.ip_address(host)
        return host  # already a literal, validated in _validate_url_shape
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SsrfBlockedError("DNS resolution failed", "dns") from exc

    addresses = []
    for info in infos:
        addr = info[4][0]
        # Strip IPv6 scope id ("fe80::1%eth0") before classification.
        addr = addr.split("%", 1)[0]
        addresses.append(addr)

    if not addresses:
        raise SsrfBlockedError("no DNS records", "dns-empty")

    # Deny by default: if ANY resolved address is unsafe, reject the whole host.
    # A name that resolves to both public and internal IPs is a rebinding signal.
    for addr in addresses:
        if is_unsafe_ip(addr):
            raise SsrfBlockedError(f"host resolves to blocked IP {addr}", "resolved-ip")

    return addresses[0]


def _pinned_transport(host: str, pinned_ip: str) -> httpx.HTTPTransport:
    """httpx transport that maps `host` -> the validated `pinned_ip`.

    httpx resolves through a `socket.getaddrinfo`-compatible hook. We override
    resolution so the connection always goes to the IP we approved, while the
    SNI/Host (driven by the request URL's host) stays the real hostname for
    correct certificate validation.
    """
    family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET

    class _PinnedResolver:
        def getaddrinfo(self, h, port, *args, **kwargs):  # noqa: ANN001
            # Only pin the host we validated; anything else fails closed.
            if h != host:
                raise SsrfBlockedError("unexpected host during connect", "pin-mismatch")
            return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (pinned_ip, port))]

    # httpcore (httpx's backend) accepts a `local_address`/resolver indirectly;
    # the portable, dependency-free way to pin is to override the module-level
    # getaddrinfo for the duration of the request via a custom transport that
    # rewrites the connection target. We implement that with a subclass.
    class _PinnedHTTPTransport(httpx.HTTPTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:  # type: ignore[override]
            # Re-assert the pin defensively: the URL host must match what we
            # validated, and we connect by IP via the patched resolver below.
            if request.url.host != host:
                raise SsrfBlockedError("host changed before connect", "pin-mismatch")
            original = socket.getaddrinfo
            resolver = _PinnedResolver()
            socket.getaddrinfo = resolver.getaddrinfo  # type: ignore[assignment]
            try:
                return super().handle_request(request)
            finally:
                socket.getaddrinfo = original  # type: ignore[assignment]

    return _PinnedHTTPTransport()


# ---------------------------------------------------------------------------
# Layers 5 & 6 — Public API: guarded_fetch. Manual redirect handling with
# per-hop re-validation, timeouts, and a response-size cap.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GuardedResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    final_url: str


def guarded_fetch(raw_url: str, opts: Optional[GuardOptions] = None) -> GuardedResponse:
    """Fetch `raw_url` with full SSRF protection. Raises SsrfBlockedError on block."""
    opts = opts or GuardOptions()
    # If http is allowed, also permit port 80 by default unless the caller pinned ports.
    if "http" in opts.allowed_schemes and opts.allowed_ports == frozenset({443}):
        opts = GuardOptions(
            allowed_schemes=opts.allowed_schemes,
            allowed_hosts=opts.allowed_hosts,
            allowed_ports=frozenset({80, 443}),
            max_redirects=opts.max_redirects,
            timeout_s=opts.timeout_s,
            max_response_bytes=opts.max_response_bytes,
        )

    current_url = raw_url

    for hop in range(opts.max_redirects + 1):
        v = _validate_url_shape(current_url, opts)  # Layers 1 & 2 (per hop)
        pinned_ip = _resolve_and_pin(v.host)  # Layers 3 & 4 (per hop)
        transport = _pinned_transport(v.host, pinned_ip)

        try:
            with httpx.Client(
                transport=transport,
                timeout=httpx.Timeout(opts.timeout_s),
                follow_redirects=False,  # Layer 5: never auto-follow
                # Do NOT forward inbound auth/cookies to the upstream.
                headers={"Accept": "*/*"},
            ) as client:
                # Stream so we can enforce the size cap (Layer 6) before buffering.
                with client.stream("GET", current_url) as resp:
                    if 300 <= resp.status_code < 400:
                        location = resp.headers.get("location")
                        if not location:
                            raise SsrfBlockedError("redirect without Location", "redirect")
                        if hop == opts.max_redirects:
                            raise SsrfBlockedError("too many redirects", "redirect-limit")
                        current_url = urljoin(current_url, location)  # loop re-validates
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > opts.max_response_bytes:
                            raise SsrfBlockedError("response exceeds size cap", "size-cap")
                        chunks.append(chunk)

                    return GuardedResponse(
                        status_code=resp.status_code,
                        headers=dict(resp.headers),
                        content=b"".join(chunks),
                        final_url=str(resp.url),
                    )
        except SsrfBlockedError:
            raise
        except httpx.HTTPError as exc:
            raise SsrfBlockedError("outbound request failed", "fetch-error") from exc

    raise SsrfBlockedError("redirect handling exhausted", "redirect-exhausted")


# ---------------------------------------------------------------------------
# FastAPI adapter (illustrative). SSRF blocks must return a GENERIC error — never
# echo the upstream URL, body, or block reason, or you hand the attacker a
# blind-SSRF oracle. Log the detail server-side only.
# ---------------------------------------------------------------------------

# import logging
# import os
# from fastapi import FastAPI, HTTPException
# from pydantic import BaseModel, HttpUrl
#
# log = logging.getLogger("ssrf")
# app = FastAPI()
#
# # Prefer an allowlist whenever the use case permits a fixed destination set.
# _ALLOWED = frozenset(h for h in os.environ.get("SSRF_ALLOWED_HOSTS", "").split(",") if h)
# _OPTS = GuardOptions(allowed_hosts=_ALLOWED, max_response_bytes=1 * 1024 * 1024)
#
#
# class FetchRequest(BaseModel):
#     url: HttpUrl  # Pydantic validates the URL shape at the trust boundary
#
#
# @app.post("/api/fetch-preview")
# def fetch_preview(body: FetchRequest) -> dict:
#     try:
#         result = guarded_fetch(str(body.url), _OPTS)
#     except SsrfBlockedError as exc:
#         log.warning("ssrf blocked url=%s reason=%s", body.url, exc.reason)  # server-side only
#         # Generic message; do not reveal whether/why it was internal.
#         raise HTTPException(status_code=400, detail="requested URL is not allowed") from exc
#     # Do not reflect the raw upstream body back to the client.
#     return {"status": result.status_code, "bytes": len(result.content)}
