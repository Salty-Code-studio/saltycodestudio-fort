"""
webhook-signing-replay.py — Hardened inbound-webhook verification (FastAPI).

Implements the OWASP-recommended, layered controls (defense-in-depth) used by
Stripe / GitHub-style webhook signing:

    Layer 0  RAW BODY capture — verify the exact transmitted bytes (await request.body()),
             never a re-serialized JSON object.
    Layer 1  HMAC-SHA256 signature, recomputed server-side, compared CONSTANT-TIME
             (hmac.compare_digest).
    Layer 2  Timestamp tolerance window (signed timestamp) to bound replay.
    Layer 3  Nonce / event-ID dedupe store to stop in-window replay + give idempotency.
    Layer 4  Fail-closed on every error path; deny by default.

Security philosophy applied here:
    - validate at trust boundary: verify BEFORE parsing JSON or running any side effect.
    - never trust client input: body + headers are attacker-controlled until verified.
    - secure-by-default: SHA-256 HMAC, constant-time compare, 5-min tolerance, dedupe on.
    - fail-closed: missing header / bad sig / stale timestamp / unconfigured secret => 4xx.
    - least privilege & isolation: one secret per provider/endpoint, loaded from env.
    - no secrets in code: secrets come from the environment; weak/absent => refuse to load.

Refs:
    OWASP REST Security Cheat Sheet
      https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html
    OWASP API Security Top 10 (2023): API2 (auth) / API8 (misconfig)

NOTE: For providers that ship an official verifier (e.g. Stripe's
      `stripe.Webhook.construct_event`), prefer it — it performs exactly these checks.
      This module is the reference / fallback for providers without one.

Standard library only for the crypto primitives (`hmac`, `hashlib`, `time`, `os`).
FastAPI/Starlette is the only third-party dependency, used by the route adapters.

Usage (route form):

    from fastapi import FastAPI, Request
    from webhook_signing_replay import (
        load_webhook_secrets, verify_webhook, InMemoryReplayStore, SignatureScheme,
    )

    app = FastAPI()
    _secrets = load_webhook_secrets("STRIPE_WEBHOOK_SECRET")  # fail-closed at import/boot
    _store = InMemoryReplayStore()  # use RedisReplayStore in production

    @app.post("/webhooks/stripe")
    async def stripe_webhook(request: Request):
        return await handle_stripe_webhook(
            request, secrets=_secrets, replay_store=_store, on_event=process_event
        )
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from enum import Enum
from typing import Awaitable, Callable, Iterable, Optional, Protocol

# ---------------------------------------------------------------------------
# Configuration & secret loading (fail-closed)
# ---------------------------------------------------------------------------

# Default replay tolerance: 5 minutes, matching Stripe's documented default.
DEFAULT_TOLERANCE_SECONDS = 5 * 60

# Allow a tiny clock skew for "future" timestamps (sender clock slightly ahead).
_FUTURE_SKEW_SECONDS = 60

# Minimum acceptable secret length (bytes). High-entropy provider secrets are long.
_MIN_SECRET_LEN = 16


def load_webhook_secrets(env_var: str) -> tuple[bytes, ...]:
    """Load the active webhook signing secret(s) for a provider from the environment.

    Returns ALL currently-active secrets so verification can match any of them — this is
    what enables zero-downtime rotation: publish the new secret, keep accepting the old
    one for a window, then remove it. Comma-separate multiple secrets in the env var.

    Fail-closed: missing or weak secret raises, so a route cannot silently accept
    unverified traffic. Call this at import/startup so misconfiguration fails the boot.
    """
    raw = os.environ.get(env_var)
    if not raw:
        raise RuntimeError(
            f"{env_var} is not set. Refusing to verify webhooks without a signing "
            f"secret. Load it from your secrets manager / environment."
        )
    secrets = tuple(
        s.strip().encode("utf-8") for s in raw.split(",") if s.strip()
    )
    if not secrets or any(len(s) < _MIN_SECRET_LEN for s in secrets):
        raise RuntimeError(
            f"{env_var} must contain at least one secret of >= {_MIN_SECRET_LEN} "
            f"bytes (rotate-friendly: comma-separate multiple)."
        )
    return secrets


# ---------------------------------------------------------------------------
# Constant-time HMAC helpers (never use == to compare secrets/MACs)
# ---------------------------------------------------------------------------

def _hmac_sha256_hex(secret: bytes, payload: bytes) -> str:
    """Compute HMAC-SHA256 (a real keyed MAC, not sha256(secret+body)) -> hex."""
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def _constant_time_equal_hex(a_hex: str, b_hex: str) -> bool:
    """Constant-time comparison of two hex MAC strings.

    `hmac.compare_digest` does not short-circuit on the first differing byte, so it does
    not leak the correct signature one byte at a time via response timing. We compare the
    raw bytes; compare_digest handles unequal lengths without early-out leakage.
    """
    try:
        a = bytes.fromhex(a_hex)
        b = bytes.fromhex(b_hex)
    except ValueError:
        return False
    if not a or not b:
        return False
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Replay / nonce store (anti-replay, Layer 3)
# ---------------------------------------------------------------------------

class ReplayStore(Protocol):
    """Store for 'have I seen this event ID before?'.

    `mark_if_new` MUST be atomic (check-and-set), returning True only the FIRST time a
    given id is seen within the TTL. This gives exactly-once processing and blocks
    in-window replay. Implement on Redis with `SET key val NX EX <ttl>`, or a unique DB
    column with INSERT ... ON CONFLICT DO NOTHING.
    """

    async def mark_if_new(self, event_id: str, ttl_seconds: int) -> bool:
        ...


class InMemoryReplayStore:
    """In-memory replay store. Single-process dev/test ONLY.

    Production MUST use a shared store (Redis/DB) so replays are blocked across all
    instances and survive restarts. The TTL MUST be >= the signature tolerance window,
    or a replayed request whose timestamp is still valid could slip through after its
    dedupe record expired.
    """

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}  # id -> expiry epoch seconds

    async def mark_if_new(self, event_id: str, ttl_seconds: int) -> bool:
        now = time.time()
        # Opportunistic cleanup of expired entries to bound memory.
        for k in [k for k, exp in self._seen.items() if exp <= now]:
            self._seen.pop(k, None)
        if event_id in self._seen:
            return False  # replay / honest retry — already processed
        self._seen[event_id] = now + ttl_seconds
        return True


class RedisReplayStore:
    """Reference Redis-backed store (async redis client, e.g. redis.asyncio).

    Shape-only so this file stays free of a hard redis dependency. `set(... nx=True,
    ex=ttl)` returns True only when the key did not exist => first time we've seen it.
    """

    def __init__(self, client, key_prefix: str = "wh:nonce:") -> None:
        self._client = client
        self._prefix = key_prefix

    async def mark_if_new(self, event_id: str, ttl_seconds: int) -> bool:
        # SET NX returns truthy only if the key was absent (first delivery).
        res = await self._client.set(
            self._prefix + event_id, "1", nx=True, ex=ttl_seconds
        )
        return bool(res)


# ---------------------------------------------------------------------------
# Signature header parsing (Stripe-style and GitHub-style)
# ---------------------------------------------------------------------------

class SignatureScheme(str, Enum):
    STRIPE = "stripe"
    GITHUB = "github"


@dataclass(frozen=True)
class ParsedSignature:
    timestamp: Optional[int]  # epoch seconds when the scheme signs a timestamp
    signatures: tuple[str, ...]  # hex MACs to try (rotation / multi-version)


_HEX_RE = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)
_GITHUB_RE = re.compile(r"^sha256=([0-9a-f]+)$", re.IGNORECASE)


def parse_stripe_signature_header(header: str) -> ParsedSignature:
    """Parse `t=1700000000,v1=abc...,v1=def...`.

    Stripe's signed payload is `"{t}.{raw_body}"`. Multiple `v1` values can appear during
    secret rotation; collect all.
    """
    timestamp: Optional[int] = None
    sigs: list[str] = []
    for part in header.split(","):
        key, sep, value = part.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                timestamp = None
        elif key == "v1" and _HEX_RE.match(value):
            sigs.append(value.lower())
    return ParsedSignature(timestamp=timestamp, signatures=tuple(sigs))


def parse_github_signature_header(header: str) -> ParsedSignature:
    """Parse `sha256=abc...`.

    GitHub signs the raw body directly (no timestamp inside the signed payload); replay
    defense relies on the `X-GitHub-Delivery` GUID fed to the dedupe store.
    """
    m = _GITHUB_RE.match(header.strip())
    return ParsedSignature(
        timestamp=None, signatures=(m.group(1).lower(),) if m else ()
    )


# ---------------------------------------------------------------------------
# Core verifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    status: int = 200  # 200 ok | 400 bad request | 401 unauthorized | 409 duplicate
    reason: str = ""


async def verify_webhook(
    *,
    raw_body: bytes,
    signature_header: Optional[str],
    secrets: Iterable[bytes],
    scheme: SignatureScheme,
    event_id: str,
    replay_store: ReplayStore,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> VerifyResult:
    """Verify an inbound webhook. Returns a tagged result; the caller maps it to HTTP.

    Fail-closed: any uncertainty yields ok=False. No exception leaks the secret.

    Order follows the canonical flow:
        raw body -> parse header -> timestamp tolerance -> constant-time HMAC -> dedupe.
    """
    now = int(time.time()) if now_seconds is None else now_seconds
    secrets = tuple(secrets)

    # --- guard: header present? (fail-closed) ---
    if not signature_header:
        return VerifyResult(False, 401, "missing signature header")
    # --- guard: raw body present and is bytes? ---
    if not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) == 0:
        return VerifyResult(False, 400, "missing or non-raw request body")
    if not secrets:
        # Should not happen if load_webhook_secrets() is used; never fail open.
        return VerifyResult(False, 401, "no signing secret configured")

    # --- parse header per scheme ---
    parsed = (
        parse_stripe_signature_header(signature_header)
        if scheme is SignatureScheme.STRIPE
        else parse_github_signature_header(signature_header)
    )
    if not parsed.signatures:
        return VerifyResult(False, 400, "malformed signature header")

    # --- Layer 2: timestamp tolerance (timestamp-bearing schemes) ---
    if scheme is SignatureScheme.STRIPE:
        if parsed.timestamp is None:
            return VerifyResult(False, 400, "missing signed timestamp")
        age = now - parsed.timestamp
        if age > tolerance_seconds:
            return VerifyResult(False, 401, "timestamp outside tolerance (too old)")
        if age < -_FUTURE_SKEW_SECONDS:
            return VerifyResult(False, 401, "timestamp too far in the future")
        # Stripe signs "{t}.{raw_body}" — the timestamp is part of the signed payload,
        # so an attacker cannot rewrite the timestamp header without breaking the sig.
        signed_payload = f"{parsed.timestamp}.".encode("utf-8") + bytes(raw_body)
    else:
        # GitHub signs the raw body directly; replay defense is the delivery-GUID dedupe.
        signed_payload = bytes(raw_body)

    # --- Layer 1: constant-time HMAC compare against EACH active secret (rotation) ---
    signature_valid = False
    for secret in secrets:
        expected = _hmac_sha256_hex(secret, signed_payload)
        for provided in parsed.signatures:
            if _constant_time_equal_hex(expected, provided):
                signature_valid = True
                break
        if signature_valid:
            break
    if not signature_valid:
        return VerifyResult(False, 401, "signature verification failed")

    # --- Layer 3: replay / idempotency dedupe ---
    # TTL must be >= tolerance so nothing can be replayed while its timestamp is valid.
    ttl = max(tolerance_seconds, DEFAULT_TOLERANCE_SECONDS)
    is_new = await replay_store.mark_if_new(event_id, ttl)
    if not is_new:
        # Already processed: malicious replay OR an honest at-least-once retry.
        return VerifyResult(False, 409, "duplicate event (replay or retry)")

    return VerifyResult(True, 200, "")


# ---------------------------------------------------------------------------
# FastAPI route adapters
# ---------------------------------------------------------------------------
#
# Layer 0 in FastAPI: `await request.body()` returns the exact raw bytes — Starlette does
# not parse JSON unless you ask for request.json(). So just verify against request.body()
# and only call json.loads() AFTER verification. There is no body parser to disable.

import json  # noqa: E402  (kept near the adapters for clarity)

try:  # Keep core import-able without FastAPI for unit-testing verify_webhook in isolation.
    from fastapi import Request
    from fastapi.responses import JSONResponse
except Exception:  # pragma: no cover - FastAPI optional for the pure-crypto core
    Request = object  # type: ignore[assignment,misc]
    JSONResponse = None  # type: ignore[assignment]


# A handler that runs your idempotent business logic on a unique, verified event.
EventHandler = Callable[[dict], Awaitable[None]]


async def handle_stripe_webhook(
    request: "Request",
    *,
    secrets: Iterable[bytes],
    replay_store: ReplayStore,
    on_event: EventHandler,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> "JSONResponse":
    """FastAPI handler for a Stripe-style webhook (header `stripe-signature`)."""
    raw_body = await request.body()  # exact bytes — do NOT use await request.json() yet
    signature_header = request.headers.get("stripe-signature")

    # Derive an event id for dedupe by peeking at the body WITHOUT trusting it for any
    # decision; the real parse + business logic happen only after verification passes.
    event_id = signature_header or ""  # fallback: dedupe on the signature itself
    try:
        peeked = json.loads(raw_body or b"{}")
        if isinstance(peeked, dict) and isinstance(peeked.get("id"), str) and peeked["id"]:
            event_id = peeked["id"]
    except (ValueError, TypeError):
        pass  # not JSON / malformed — keep the signature-based id

    result = await verify_webhook(
        raw_body=raw_body,
        signature_header=signature_header,
        secrets=secrets,
        scheme=SignatureScheme.STRIPE,
        event_id=event_id,
        replay_store=replay_store,
        tolerance_seconds=tolerance_seconds,
    )

    if not result.ok:
        # 409 (duplicate) is safe to ack as success so the provider stops retrying.
        if result.status == 409:
            return JSONResponse({"received": True, "duplicate": True}, status_code=200)
        # Generic message: do not reveal which check failed in a way that aids forgery.
        return JSONResponse(
            {"error": "webhook verification failed"}, status_code=result.status
        )

    # Verified + first-seen. NOW parse and run idempotent business logic.
    event = json.loads(raw_body)
    await on_event(event)
    return JSONResponse({"received": True}, status_code=200)


async def handle_github_webhook(
    request: "Request",
    *,
    secrets: Iterable[bytes],
    replay_store: ReplayStore,
    on_event: EventHandler,
) -> "JSONResponse":
    """FastAPI handler for a GitHub-style webhook.

    Uses `X-Hub-Signature-256` for the HMAC and `X-GitHub-Delivery` (a per-delivery GUID)
    as the replay/dedupe id, since GitHub does not put a timestamp in the signed payload.
    """
    raw_body = await request.body()
    signature_header = request.headers.get("x-hub-signature-256")
    delivery_id = request.headers.get("x-github-delivery") or (signature_header or "")

    result = await verify_webhook(
        raw_body=raw_body,
        signature_header=signature_header,
        secrets=secrets,
        scheme=SignatureScheme.GITHUB,
        event_id=delivery_id,
        replay_store=replay_store,
    )

    if not result.ok:
        if result.status == 409:
            return JSONResponse({"received": True, "duplicate": True}, status_code=200)
        return JSONResponse(
            {"error": "webhook verification failed"}, status_code=result.status
        )

    event = json.loads(raw_body)
    await on_event(event)
    return JSONResponse({"received": True}, status_code=200)
