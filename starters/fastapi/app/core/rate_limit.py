"""Rate limiting via slowapi (token-bucket per client key).

Security philosophy:
- brute-force / credential-stuffing resistance: auth routes get a much tighter
  limit than the global default (OWASP A07:2021).
- fail-closed surface: when exceeded, return 429 with a generic message and no
  internal detail.

NOTE: the default in-memory store is per-process and resets on restart. For
multi-instance / production deployments, configure a shared store (e.g. Redis)
via slowapi's `storage_uri` so limits are enforced cluster-wide.
"""

from __future__ import annotations

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.config import get_settings

_settings = get_settings()


def _client_key(request) -> str:  # type: ignore[no-untyped-def]
    """Identify the client for rate limiting.

    Uses the peer IP. IMPORTANT: only trust X-Forwarded-For if you run behind a
    trusted proxy that sets it (configure uvicorn --proxy-headers and a trusted
    forwarded-allow-ips list). Otherwise clients can spoof it to evade limits.
    """
    return get_remote_address(request)


limiter = Limiter(
    key_func=_client_key,
    default_limits=[_settings.rate_limit_default],
    headers_enabled=True,
    strategy="moving-window",
)

# Reusable decorator string for auth routes.
AUTH_RATE_LIMIT = _settings.rate_limit_auth
