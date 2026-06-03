"""
rate-limiting.py — saltycodestudio-fort
---------------------------------------------------------------------------
Hardened, distributed (Redis) TOKEN-BUCKET rate limiter for FastAPI / Starlette.

Provides:
    - a framework-agnostic core            -> `RateLimiter.consume(...)`
    - a FastAPI dependency factory          -> `rate_limit(...)`
    - an ASGI middleware for a global cap   -> `GlobalRateLimitMiddleware`

Security posture (see ./README.md and ../../PRINCIPLES.md):
    - Defense-in-depth : APPLICATION layer; keep a WAF/CDN/gateway limit in
                         front of it. Not your only control.
    - Distributed      : counters live in Redis -> the limit is GLOBAL across
                         every worker/pod, not per-process.
    - Atomic           : check-and-decrement runs in ONE Redis Lua script ->
                         no TOCTOU race lets concurrent requests slip past.
    - Fail closed      : if Redis is unreachable, sensitive routes DENY. Only
                         explicitly-opted-in low-risk routes may fail open.
    - Never trust input: client IP is derived from a CONFIGURED trusted proxy,
                         never from a raw, forgeable X-Forwarded-For value.
    - Multi-dimension  : auth/side-effect endpoints limited per-IP AND
                         per-account at once (brute force + distributed
                         credential stuffing both caught).

Mitigates (OWASP):
    - API4:2023 Unrestricted Resource Consumption
    - API6:2023 Unrestricted Access to Sensitive Business Flows
    - A07:2021  Identification and Authentication Failures (anti-brute-force)
    - A04:2021  Insecure Design (rate limiting as a named control)

Dependencies:
    pip install "redis>=5" fastapi
    (uses redis.asyncio — the async client bundled with redis-py >= 4.2)

Config comes from the environment — NO secrets in source:
    REDIS_URL=redis://:password@host:6379/0     (use rediss:// for TLS)

NOTE: This raises the bar. It is not "unhackable." Pair with MFA, account
lockout/step-up, CAPTCHA on the worst flows, breached-password checks, a WAF,
and monitoring/alerting on 429 spikes.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable, Optional, Sequence

import redis.asyncio as redis
from fastapi import HTTPException, Request, status
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# ---------------------------------------------------------------------------
# Atomic token-bucket as a Redis Lua script.
#
# Redis runs a script atomically, so the read-refill-decrement sequence cannot
# interleave with another request (no race past the limit).
#
# State at KEYS[1] is a hash {tokens, ts} with a TTL so idle buckets self-expire
# (bounded memory; an unseen key starts as a FULL bucket -> a legitimate burst
# is allowed, abuse is then throttled to the average rate).
#
# ARGV: capacity, refill_per_sec, now_ms, cost, ttl_sec
# Returns: {allowed(0|1), remaining(int), retry_after_ms(int)}
# ---------------------------------------------------------------------------
_TOKEN_BUCKET_LUA = """
local key          = KEYS[1]
local capacity     = tonumber(ARGV[1])
local refillPerSec = tonumber(ARGV[2])
local nowMs        = tonumber(ARGV[3])
local cost         = tonumber(ARGV[4])
local ttlSec       = tonumber(ARGV[5])

local data   = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])

if tokens == nil then
  tokens = capacity
  ts = nowMs
end

local elapsedSec = math.max(0, (nowMs - ts) / 1000.0)
tokens = math.min(capacity, tokens + (elapsedSec * refillPerSec))
ts = nowMs

local allowed = 0
local retryAfterMs = 0
if tokens >= cost then
  allowed = 1
  tokens = tokens - cost
else
  local deficit = cost - tokens
  if refillPerSec > 0 then
    retryAfterMs = math.ceil((deficit / refillPerSec) * 1000)
  else
    retryAfterMs = ttlSec * 1000
  end
end

redis.call('HMSET', key, 'tokens', tokens, 'ts', ts)
redis.call('EXPIRE', key, ttlSec)

return { allowed, math.floor(tokens), retryAfterMs }
"""


@dataclass(frozen=True)
class BucketConfig:
    """Token-bucket parameters for a route group."""

    capacity: int                 # max tokens = burst ceiling
    refill_per_sec: float         # sustained average rate (tokens/second)
    cost: int = 1                 # tokens this request costs (>1 for expensive)
    ttl_sec: Optional[int] = None  # per-key TTL; default = full-refill time + 60


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    limit: int
    retry_after_ms: int
    degraded: bool = False  # True if a fail-open/closed fallback was used


_KEY_SANITIZE_RE = re.compile(r"[^a-z0-9._@-]")
_IP_VALID_RE = re.compile(r"^[0-9a-f:.%]+$")


def _sanitize_key_part(value: str) -> str:
    """Allow only safe chars in a Redis key segment; cap length to bound
    key cardinality (an attacker must not be able to explode the keyspace)."""
    return _KEY_SANITIZE_RE.sub("_", value.lower())[:128]


class RateLimiter:
    """Distributed token-bucket limiter backed by Redis.

    fail_open controls behavior when Redis is unreachable:
        False (DEFAULT, secure) -> DENY the request (fail CLOSED). Use for auth,
                                   payment, and any side-effecting route.
        True                    -> ALLOW the request (fail OPEN). ONLY a
                                   deliberate, documented choice for low-risk
                                   read endpoints where availability > throttle.
    """

    def __init__(
        self,
        client: redis.Redis,
        *,
        key_prefix: str = "rl",
        fail_open: bool = False,  # secure-by-default: fail CLOSED
    ) -> None:
        self._redis = client
        self._prefix = key_prefix
        self._fail_open = fail_open
        self._sha: Optional[str] = None

    async def _ensure_script(self) -> str:
        if self._sha is None:
            self._sha = await self._redis.script_load(_TOKEN_BUCKET_LUA)
        return self._sha

    async def consume(self, identity_key: str, cfg: BucketConfig) -> RateLimitResult:
        """Atomically consume cfg.cost tokens for identity_key.

        identity_key is the dimension being limited, e.g. "login:ip:1.2.3.4" or
        "login:user:42". Build it only from sanitized parts.
        """
        ttl_sec = cfg.ttl_sec or (int(cfg.capacity / max(cfg.refill_per_sec, 1e-9)) + 60)
        key = f"{self._prefix}:{identity_key}"
        now_ms = int(time.time() * 1000)

        try:
            sha = await self._ensure_script()
            try:
                res = await self._redis.evalsha(
                    sha, 1, key,
                    cfg.capacity, cfg.refill_per_sec, now_ms, cfg.cost, ttl_sec,
                )
            except redis.exceptions.NoScriptError:
                # Redis evicts scripts on restart -> reload once, then retry.
                self._sha = None
                sha = await self._ensure_script()
                res = await self._redis.evalsha(
                    sha, 1, key,
                    cfg.capacity, cfg.refill_per_sec, now_ms, cfg.cost, ttl_sec,
                )

            allowed, remaining, retry_after_ms = int(res[0]), int(res[1]), int(res[2])
            return RateLimitResult(
                allowed=allowed == 1,
                remaining=remaining,
                limit=cfg.capacity,
                retry_after_ms=retry_after_ms,
                degraded=False,
            )
        except (redis.exceptions.RedisError, OSError):
            # Store unreachable. Honor the configured failure mode.
            # SECURE DEFAULT: fail_open=False -> deny (fail CLOSED). Record the
            # degraded state in your central logger/metrics, not here.
            return RateLimitResult(
                allowed=self._fail_open,
                remaining=0,
                limit=cfg.capacity,
                retry_after_ms=1000,
                degraded=True,
            )


# ---------------------------------------------------------------------------
# Trusted client-IP resolution.
#
# X-Forwarded-For is ATTACKER-CONTROLLED unless your own infra sets it. We only
# trust it when trust_proxy is enabled (you terminate behind a known LB/CDN),
# and even then we take the RIGHT-MOST entry your proxy appended — not the
# forgeable left-most client-supplied value.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class IpResolverOptions:
    trust_proxy: bool                 # True only if behind a trusted reverse proxy
    trusted_hops: int = 1             # proxy hops you control (CDN->LB == 2)


def _normalize_ip(ip: Optional[str]) -> Optional[str]:
    if not ip:
        return None
    v = ip.strip().lower()
    if v.startswith("::ffff:"):
        v = v[len("::ffff:"):]
    if not _IP_VALID_RE.match(v):
        return None  # untrusted/garbage -> do not use to build a key
    return v


def resolve_client_ip(request: Request, opts: IpResolverOptions) -> str:
    """Return a trustworthy client IP for keying the limiter."""
    peer = request.client.host if request.client else None

    if not opts.trust_proxy:
        # Do not trust any forwarding header; use the L3 peer address.
        return _normalize_ip(peer) or "unknown"

    xff = request.headers.get("x-forwarded-for")
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        # Right-most entries are appended by proxies closest to us = trustworthy.
        hops = max(1, opts.trusted_hops)
        idx = max(0, len(parts) - hops)
        candidate = _normalize_ip(parts[idx])
        if candidate:
            return candidate
    return _normalize_ip(peer) or "unknown"


# ---------------------------------------------------------------------------
# Preset configs — STARTING POINTS. Tune to your real p95 traffic and watch the
# 429 rate. Too loose protects nothing; too tight is a self-inflicted DoS.
# ---------------------------------------------------------------------------
class Presets:
    API = BucketConfig(capacity=100, refill_per_sec=100 / 60)             # ~100/min
    AUTH = BucketConfig(capacity=5, refill_per_sec=5 / (15 * 60))         # ~5/15min
    SENSITIVE = BucketConfig(capacity=3, refill_per_sec=3 / 3600)         # ~3/hour
    EXPENSIVE = BucketConfig(capacity=10, refill_per_sec=10 / 60)         # ~10/min


def rate_limit_headers(r: RateLimitResult) -> dict[str, str]:
    """Retry-After + RateLimit-* so well-behaved clients back off. Body/headers
    are kept UNIFORM regardless of which dimension tripped (no enumeration aid)."""
    retry_after = max(1, -(-r.retry_after_ms // 1000))  # ceil ms->s
    return {
        "Retry-After": str(retry_after),
        "RateLimit-Limit": str(r.limit),
        "RateLimit-Remaining": str(max(0, r.remaining)),
        "RateLimit-Reset": str(retry_after),
    }


# ---------------------------------------------------------------------------
# FastAPI dependency factory.
#
# Enforces ALL configured dimensions and denies if ANY is exhausted (the
# STRICTEST applicable limit wins). For auth/sensitive flows use BOTH "ip" and
# "account" so brute force (one IP) AND distributed credential stuffing (many
# IPs, one account) are both caught.
# ---------------------------------------------------------------------------
# account_key extractor: given the Request, return the account dimension value
# (e.g. submitted username pre-auth, or the authenticated user id post-auth),
# or None to skip the account dimension for this request.
AccountKeyFn = Callable[[Request], Awaitable[Optional[str]]]


def rate_limit(
    limiter: RateLimiter,
    *,
    name: str,
    config: BucketConfig,
    ip: IpResolverOptions,
    dimensions: Sequence[str] = ("ip",),
    account_key: Optional[AccountKeyFn] = None,
    on_decision: Optional[Callable[[dict], None]] = None,
):
    """Build a FastAPI dependency that enforces the limit before the handler.

    Usage:
        @app.post("/auth/login", dependencies=[Depends(login_guard)])
    """

    async def dependency(request: Request) -> None:
        client_ip = resolve_client_ip(request, ip)

        checks: list[tuple[str, str]] = []
        if "ip" in dimensions:
            checks.append(("ip", f"{name}:ip:{client_ip}"))
        if "account" in dimensions and account_key is not None:
            acct = await account_key(request)
            if acct:
                checks.append(("account", f"{name}:acct:{_sanitize_key_part(acct)}"))

        # `blocked` holds the FIRST dimension that tripped (its retry_after_ms is
        # the accurate one for the 429). `tightest` tracks the lowest remaining
        # across dimensions, for informational headers on the allowed path.
        blocked: Optional[RateLimitResult] = None
        tightest: Optional[RateLimitResult] = None

        for dimension, key in checks:
            result = await limiter.consume(key, config)
            if on_decision is not None:
                on_decision(
                    {
                        "name": name,
                        "dimension": dimension,
                        "allowed": result.allowed,
                        "degraded": result.degraded,
                    }
                )
            if not result.allowed and blocked is None:
                blocked = result  # preserve the blocking result for the response
            if tightest is None or result.remaining < tightest.remaining:
                tightest = result

        if blocked is not None:
            # Uniform 429 with the blocking dimension's headers (correct
            # Retry-After). Do NOT disclose which dimension tripped or whether an
            # account exists — that would aid enumeration. Fail CLOSED behavior
            # for degraded sensitive flows is already baked into limiter.consume.
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Slow down.",
                headers=rate_limit_headers(blocked),
            )

    return dependency


# ---------------------------------------------------------------------------
# ASGI middleware for a coarse, global per-IP cap (defense-in-depth in front of
# per-route dependencies). Keep it fail-open-friendly for reads OR fail-closed —
# configure the limiter you hand it accordingly.
# ---------------------------------------------------------------------------
@dataclass
class GlobalRateLimitMiddleware:
    app: ASGIApp
    limiter: RateLimiter
    config: BucketConfig
    ip: IpResolverOptions
    name: str = "global"
    exempt_paths: tuple[str, ...] = field(default_factory=lambda: ("/health", "/metrics"))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        if request.url.path in self.exempt_paths:
            await self.app(scope, receive, send)
            return

        client_ip = resolve_client_ip(request, self.ip)
        result = await self.limiter.consume(f"{self.name}:ip:{client_ip}", self.config)

        if not result.allowed:
            headers = rate_limit_headers(result)
            await send(
                {
                    "type": "http.response.start",
                    "status": status.HTTP_429_TOO_MANY_REQUESTS,
                    "headers": [
                        (b"content-type", b"application/json"),
                        *[(k.lower().encode(), v.encode()) for k, v in headers.items()],
                    ],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"error":"too_many_requests","message":"Rate limit exceeded. Slow down."}',
                }
            )
            return

        await self.app(scope, receive, send)


# ===========================================================================
# USAGE EXAMPLE (read, adapt — do not paste blindly)
# ===========================================================================
#
# import os
# from fastapi import Depends, FastAPI, Request
# import redis.asyncio as redis
#
# # One async Redis client, config from env (NO secrets in code).
# redis_client = redis.from_url(os.environ["REDIS_URL"], decode_responses=False)
#
# # Two limiters: fail-CLOSED for sensitive flows, fail-open ONLY for low-risk
# # reads (a deliberate, documented availability tradeoff).
# strict = RateLimiter(redis_client, fail_open=False)  # fail CLOSED
# reads = RateLimiter(redis_client, fail_open=True)     # documented opt-in
#
# ip_opts = IpResolverOptions(trust_proxy=True, trusted_hops=1)  # only if true!
#
# app = FastAPI()
#
# # Coarse global per-IP cap as middleware (defense-in-depth).
# app.add_middleware(GlobalRateLimitMiddleware, limiter=reads,
#                    config=Presets.API, ip=ip_opts)
#
# # STRICT login: per-IP AND per-submitted-username, fail CLOSED. Stops both
# # brute force (one IP) and distributed credential stuffing (many IPs).
# async def login_username(request: Request) -> str | None:
#     try:
#         body = await request.json()
#     except Exception:
#         return None
#     u = body.get("username")
#     return u.strip().lower() if isinstance(u, str) and len(u) <= 256 else None
#
# login_guard = rate_limit(strict, name="login", config=Presets.AUTH,
#                          ip=ip_opts, dimensions=("ip", "account"),
#                          account_key=login_username)
#
# @app.post("/auth/login", dependencies=[Depends(login_guard)])
# async def login(request: Request):
#     ...  # verify creds with constant-time compare, then MFA/step-up
#
# # Expensive route: per-account, higher cost.
# from dataclasses import replace
# report_guard = rate_limit(strict, name="reports",
#                           config=replace(Presets.EXPENSIVE, cost=5),
#                           ip=ip_opts, dimensions=("account",),
#                           account_key=lambda req: _current_user_id(req))
# ===========================================================================
