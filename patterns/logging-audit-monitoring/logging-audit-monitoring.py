"""
logging-audit-monitoring.py — saltycodestudio-fort
---------------------------------------------------------------------------
Hardened structured logging + tamper-evident security audit trail for
Python / FastAPI (works under Starlette / any ASGI app).

What this gives you:
  1. A structured (JSON) logging formatter that REDACTS secrets/PII by default
     before anything is written (deny-by-default key blocklist + value-pattern
     scrubbing + PII masking). Prefer ``pick_safe`` (allow-list) where you
     control the shape.
  2. A correlation-ID ASGI middleware so every log line for one request shares a
     trace id — and an attacker-supplied id is validated/sanitised, never
     trusted blindly.
  3. A tamper-evident AUDIT trail for security events: records are hash-chained
     (prev_hash -> hash), optionally HMAC-signed with a key from the secrets
     manager, so silent edits/deletions become DETECTABLE.
  4. A small sliding-window anomaly detector that fires an alert when failure
     events (e.g. AUTH_LOGIN_FAILURE) for a key cross a threshold.

Security posture (see ./README.md and ../../PRINCIPLES.md):
  - Secure by default : the formatter redacts; opt fields IN, not out.
  - Never trust input : an inbound correlation id is validated or replaced.
  - Fail closed       : a value that can't be proven safe is redacted; a failed
                        audit write raises (the caller decides) rather than being
                        swallowed.
  - Defense in depth  : app logging is ONE layer. Ship logs off-host to an
                        append-only / WORM store; this code can't protect logs a
                        root attacker on the box can reach.
  - Least privilege   : the audit store port exposes append/read only — no
                        update/delete of historical records.

Mitigates (OWASP):
  - A09:2021 Security Logging and Monitoring Failures (primary)
  - A09 also warns against logging SENSITIVE data — we redact so the log itself
    is not the breach (OWASP Logging Cheat Sheet).

Dependencies: standard library only for the core (``hashlib``, ``hmac``,
``secrets``, ``logging``, ``re``, ``json``). The ASGI middleware targets
Starlette/FastAPI but needs no extra package beyond what FastAPI already pulls.

Config from the environment — NO secrets in source:
  AUDIT_HMAC_KEY  (optional) hex/base64 key to HMAC each audit record. Load it
                  from a secrets manager / KMS, never hardcode.

NOTE: This raises the bar; it is not "unhackable." A hash chain DETECTS
tampering, it does not PREVENT it. Pair with off-host shipping, append-only
storage, time sync (NTP), and alerting a human actually watches.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets as _secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Mapping,
    Optional,
    Protocol,
    Sequence,
)

# ===========================================================================
# 1) REDACTION — never let secrets/PII reach the log sink.
# ===========================================================================

# Substrings (lower-cased) that mark a dict key as sensitive. Extend freely.
SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
    "authorization", "auth", "cookie", "session", "sessionid", "set-cookie",
    "jwt", "bearer", "credential", "private_key", "privatekey", "client_secret",
    "refresh_token", "access_token", "otp", "mfa", "totp", "pin", "cvv", "cvc",
    "card", "pan", "iban", "ssn", "sin", "taxid", "dob", "passport",
    "salt", "hash", "signature", "recovery", "seed", "mnemonic",
)

# Value patterns redacted regardless of key name. Conservative on purpose.
SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*\b", re.IGNORECASE),                    # Bearer
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b"),                      # Stripe-style
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                               # AWS key id
    re.compile(r"-----BEGIN[ A-Z]+PRIVATE KEY-----"),                                  # PEM key
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),                                             # PAN-ish
)

_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}\b")

REDACTED = "[REDACTED]"
_MAX_DEPTH = 8
_MAX_ARRAY = 100
_MAX_STRING_LEN = 4096

# C0 controls (incl. CR \x0D, LF \x0A, tab \x09), DEL, and C1 controls. Stripping
# these BEFORE writing neutralises LOG INJECTION / FORGING (an attacker who can
# smuggle "\nfake-level fake-event" into a value could otherwise forge whole log
# lines). Defense-in-depth: we don't rely on the JSON encoder to escape them.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _key_is_sensitive(key: str) -> bool:
    k = key.lower()
    return any(part in k for part in SENSITIVE_KEY_PARTS)


def _strip_control_chars(value: str) -> str:
    return _CONTROL_RE.sub(" ", value)


def _redact_string(value: str) -> str:
    # Defang log-injection FIRST, then size-cap, then check for secrets so a
    # CRLF-smuggled secret can't slip past the pattern match on a split line.
    value = _strip_control_chars(value)
    if len(value) > _MAX_STRING_LEN:
        value = value[:_MAX_STRING_LEN] + "[…truncated]"
    if any(pat.search(value) for pat in SENSITIVE_VALUE_PATTERNS):
        return REDACTED
    # Mask PII shapes but keep a hint so logs stay debuggable.
    value = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(2)}", value)
    value = _IPV4_RE.sub(lambda m: f"{m.group(1)}.x.x.x", value)
    return value


def _sanitize_audit_scalar(value: str, max_len: int = 256) -> str:
    """Sanitise a scalar stored verbatim in the tamper-evident audit trail
    (actor_id, target, correlation_id, source_ip). These bypass the deep
    redactor by design, so they must be defanged here: strip control chars
    (audit-log forging) and cap length (unbounded-growth / DoS of the chain).
    """
    value = _strip_control_chars(value)
    return value[:max_len] if len(value) > max_len else value


def redact(value: Any, _depth: int = 0, _seen: Optional[set[int]] = None) -> Any:
    """Recursively redact an arbitrary value. Never mutates the input.

    Handles cycles, depth/size limits, bytes, mappings and sequences. Returns a
    new structure safe to serialise into a log line.
    """
    if _seen is None:
        _seen = set()
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        # Never log raw bytes — they may be a key/secret.
        return f"[Binary:{len(bytes(value))}b]"
    if _depth > _MAX_DEPTH:
        return "[Truncated:max-depth]"

    if isinstance(value, BaseException):
        return {
            "type": type(value).__name__,
            "message": _redact_string(str(value)),
        }

    obj_id = id(value)
    if obj_id in _seen:
        return "[Circular]"

    if isinstance(value, Mapping):
        _seen.add(obj_id)
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            out[ks] = REDACTED if _key_is_sensitive(ks) else redact(v, _depth + 1, _seen)
        _seen.discard(obj_id)
        return out

    if isinstance(value, (list, tuple, set, frozenset)):
        _seen.add(obj_id)
        items = list(value)
        out_list = [redact(v, _depth + 1, _seen) for v in items[:_MAX_ARRAY]]
        if len(items) > _MAX_ARRAY:
            out_list.append(f"[+{len(items) - _MAX_ARRAY} more]")
        _seen.discard(obj_id)
        return out_list

    # Unknown object: stringify defensively (and scrub the string).
    return _redact_string(repr(value))


def pick_safe(obj: Mapping[str, Any], allow: Sequence[str]) -> dict[str, Any]:
    """Allow-list helper. Prefer this when you control the shape: log ONLY the
    fields you've decided are safe, instead of scrubbing the whole object.
    """
    return {k: obj[k] for k in allow if k in obj}


# ===========================================================================
# 2) STRUCTURED LOGGER — JSON lines, redacted, correlation-aware.
# ---------------------------------------------------------------------------
# We use stdlib ``logging`` with a JSON formatter so it composes with whatever
# already configures the root logger. Extra structured fields go in
# ``extra={"fields": {...}}`` and are redacted by the formatter.
# ===========================================================================

# Standard ``LogRecord`` attribute names we must not treat as user fields.
_RESERVED_LOGRECORD_ATTRS = frozenset(vars(logging.makeLogRecord({})).keys()) | {
    "message", "asctime", "fields", "correlation_id",
}


class JsonRedactingFormatter(logging.Formatter):
    """Format a ``LogRecord`` as a single redacted JSON line."""

    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "service": self.service,
            "msg": _redact_string(record.getMessage()),
        }
        cid = getattr(record, "correlation_id", None)
        if cid:
            # cid is normally a vetted id, but a caller could pass anything via
            # extra={"correlation_id": ...}; defang it so it can't forge a line.
            payload["correlationId"] = _strip_control_chars(str(cid))[:128]

        # Structured fields explicitly passed via extra={"fields": {...}}.
        fields = getattr(record, "fields", None)
        if isinstance(fields, Mapping):
            payload.update(redact(dict(fields)))

        # Any ad-hoc extras that slipped onto the record also get redacted.
        for key, val in record.__dict__.items():
            if key not in _RESERVED_LOGRECORD_ATTRS and key not in payload:
                payload[key] = REDACTED if _key_is_sensitive(key) else redact(val)

        if record.exc_info:
            # Redact the traceback text too — exceptions can carry DSNs/tokens.
            payload["error"] = _redact_string(self.formatException(record.exc_info))

        try:
            return json.dumps(payload, default=str, separators=(",", ":"))
        except Exception:  # logging must never raise into the request path
            return json.dumps({"ts": payload["ts"], "level": "error",
                               "msg": "log-serialize-failed"})


def get_logger(service: str, level: int = logging.INFO) -> logging.Logger:
    """Return a logger wired to emit redacted JSON lines to stderr (collector
    territory). Idempotent: re-calling won't stack duplicate handlers.
    """
    logger = logging.getLogger(f"saltycode.{service}")
    logger.setLevel(level)
    logger.propagate = False  # don't double-log through the root handler
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonRedactingFormatter(service))
        logger.addHandler(handler)
    return logger


# ===========================================================================
# 3) CORRELATION ID — never trust the client's value blindly.
# ===========================================================================

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")


def new_correlation_id() -> str:
    # url-safe, unguessable, fixed length.
    return _secrets.token_urlsafe(24)


def resolve_correlation_id(inbound: Optional[str]) -> str:
    """Accept an inbound id only if it matches a strict shape; else mint one.
    Stops header injection / log-forging via a hostile X-Request-Id.
    """
    if isinstance(inbound, str) and _SAFE_ID_RE.match(inbound):
        return inbound
    return new_correlation_id()


class CorrelationIdMiddleware:
    """ASGI middleware (FastAPI/Starlette): assign a correlation id per request,
    expose it on ``request.state.correlation_id`` and the ``X-Request-Id``
    response header, and emit a structured access line on completion.

    Usage:
        app.add_middleware(CorrelationIdMiddleware, logger=get_logger("api"))
    """

    def __init__(self, app: Callable, logger: logging.Logger) -> None:
        self.app = app
        self.logger = logger

    async def __call__(self, scope: Mapping[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        cid = resolve_correlation_id(headers.get("x-request-id"))

        # Stash on state so handlers/dependencies can read it.
        state = scope.setdefault("state", {})
        if hasattr(state, "__dict__"):
            setattr(state, "correlation_id", cid)
        elif isinstance(state, dict):
            state["correlation_id"] = cid

        status_code = {"code": 500}

        async def send_wrapper(message: Mapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_code["code"] = message["status"]
                raw = list(message.get("headers", []))
                raw.append((b"x-request-id", cid.encode("latin-1")))
                message = {**message, "headers": raw}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            # Log only the path, not the query string (it may carry tokens/PII).
            self.logger.info(
                "http_request",
                extra={
                    "correlation_id": cid,
                    "fields": {
                        "method": scope.get("method"),
                        "path": scope.get("path"),
                        "status": status_code["code"],
                    },
                },
            )


# ===========================================================================
# 4) TAMPER-EVIDENT AUDIT TRAIL — hash-chained security events.
# ---------------------------------------------------------------------------
# hash = sha256(seq | ts | prev_hash | canonical(body)). Optional HMAC keyed by
# AUDIT_HMAC_KEY so forging the chain needs the key (kept in a KMS, not here).
# Detective control: verify() recomputes the chain and confirms linkage. For
# PREVENTION add append-only/WORM storage and off-host shipping.
# ===========================================================================

# Curated security-event vocabulary (not free text).
AUDIT_ACTIONS = frozenset({
    "AUTH_LOGIN_SUCCESS", "AUTH_LOGIN_FAILURE", "AUTH_LOGOUT",
    "AUTH_MFA_CHALLENGE", "AUTH_PASSWORD_RESET", "AUTHZ_DENIED",
    "PRIVILEGE_GRANTED", "PRIVILEGE_REVOKED", "DATA_EXPORT",
    "CONFIG_CHANGED", "SECRET_ACCESSED", "USER_DELETED",
})
AUDIT_OUTCOMES = frozenset({"success", "failure", "denied"})

_GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    """Stable JSON (sorted keys, no whitespace) so the hash is reproducible."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    ts: str
    action: str
    outcome: str
    actor_id: str
    target: str
    correlation_id: str
    source_ip: str
    context: dict[str, Any]
    prev_hash: str
    hash: str
    hmac: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        d = {
            "seq": self.seq, "ts": self.ts, "action": self.action,
            "outcome": self.outcome, "actor_id": self.actor_id,
            "target": self.target, "correlation_id": self.correlation_id,
            "source_ip": self.source_ip, "context": self.context,
            "prev_hash": self.prev_hash, "hash": self.hash,
        }
        if self.hmac is not None:
            d["hmac"] = self.hmac
        return d


class AuditStore(Protocol):
    """Persistence port: an append-only store. Implement against your DB/WORM."""

    async def append(self, record: AuditRecord) -> None: ...
    async def last(self) -> Optional[AuditRecord]: ...
    def all(self) -> AsyncIterator[AuditRecord]: ...


def _body_of(action: str, outcome: str, actor_id: str, target: str,
             correlation_id: str, source_ip: str, context: dict[str, Any]) -> dict[str, Any]:
    # Sorted/known shape used for both hashing and verification.
    return {
        "action": action, "outcome": outcome, "actor_id": actor_id,
        "target": target, "correlation_id": correlation_id,
        "source_ip": source_ip, "context": context,
    }


class AuditTrail:
    """Hash-chained, optionally HMAC-signed security audit trail."""

    def __init__(self, store: AuditStore, hmac_key: Optional[str] = None,
                 now: Optional[Callable[[], datetime]] = None) -> None:
        self._store = store
        self._now = now or (lambda: datetime.now(timezone.utc))
        # Serialise appends so concurrent events can't fork the chain.
        self._lock = threading.Lock()
        self._hmac_key: Optional[bytes] = None
        if hmac_key:
            # Accept hex or base64; never log/echo the key.
            if re.fullmatch(r"[0-9a-fA-F]+", hmac_key):
                self._hmac_key = bytes.fromhex(hmac_key)
            else:
                import base64
                self._hmac_key = base64.b64decode(hmac_key)

    def _hash(self, seq: int, ts: str, prev_hash: str, body: dict[str, Any]) -> str:
        material = f"{seq}|{ts}|{prev_hash}|{_canonical(body)}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _mac(self, digest: str) -> Optional[str]:
        if self._hmac_key is None:
            return None
        return hmac.new(self._hmac_key, digest.encode("utf-8"), hashlib.sha256).hexdigest()

    async def record(
        self,
        *,
        action: str,
        outcome: str,
        actor_id: Optional[str] = None,
        target: str = "",
        correlation_id: str = "",
        source_ip: str = "",
        context: Optional[Mapping[str, Any]] = None,
    ) -> AuditRecord:
        """Append one security event to the chain. Validates the vocabulary
        (deny-by-default), redacts ``context``, and links to the prior record.
        """
        if action not in AUDIT_ACTIONS:
            raise ValueError(f"unknown audit action: {action!r}")
        if outcome not in AUDIT_OUTCOMES:
            raise ValueError(f"unknown audit outcome: {outcome!r}")

        # The lock guards the read-prev/compute/append sequence (no chain fork).
        with self._lock:
            prev = await self._store.last()
            seq = (prev.seq + 1) if prev else 1
            prev_hash = prev.hash if prev else _GENESIS_HASH
            ts = self._now().isoformat()

            body = _body_of(
                action=action,
                outcome=outcome,
                # Scalars are stored verbatim (stable, queryable ids) so they
                # bypass the deep redactor — sanitise them against audit-log
                # forging (control chars) and unbounded growth.
                actor_id=_sanitize_audit_scalar(actor_id or "anonymous"),
                target=_sanitize_audit_scalar(target),
                correlation_id=_sanitize_audit_scalar(correlation_id),
                source_ip=_sanitize_audit_scalar(source_ip, 64),
                # An audit trail must not become a PII/secret store.
                context=redact(dict(context or {})),
            )
            digest = self._hash(seq, ts, prev_hash, body)
            record = AuditRecord(
                seq=seq, ts=ts, prev_hash=prev_hash, hash=digest,
                hmac=self._mac(digest), **body,
            )
            # A failed append raises — a lost audit write is itself a security
            # event; the caller decides how to fail closed.
            await self._store.append(record)
            return record

    async def verify(self) -> dict[str, Any]:
        """Re-walk the chain and confirm integrity. Returns
        ``{"ok": True}`` or ``{"ok": False, "seq": n, "reason": "..."}``.
        Run on a schedule and ALERT on any non-ok result.
        """
        expected_seq = 1
        expected_prev = _GENESIS_HASH

        async for rec in self._store.all():
            if rec.seq != expected_seq:
                return {"ok": False, "seq": rec.seq,
                        "reason": f"gap/reorder: expected seq {expected_seq}"}
            if rec.prev_hash != expected_prev:
                return {"ok": False, "seq": rec.seq,
                        "reason": "prev_hash does not match previous record"}

            body = _body_of(
                action=rec.action, outcome=rec.outcome, actor_id=rec.actor_id,
                target=rec.target, correlation_id=rec.correlation_id,
                source_ip=rec.source_ip, context=rec.context,
            )
            recomputed = self._hash(rec.seq, rec.ts, rec.prev_hash, body)
            if not hmac.compare_digest(recomputed, rec.hash):  # constant-time
                return {"ok": False, "seq": rec.seq,
                        "reason": "hash mismatch (record altered)"}

            if self._hmac_key is not None:
                expected_mac = self._mac(rec.hash)
                if rec.hmac is None or not hmac.compare_digest(expected_mac or "", rec.hmac):
                    return {"ok": False, "seq": rec.seq,
                            "reason": "HMAC mismatch (forged/unsigned record)"}

            expected_seq = rec.seq + 1
            expected_prev = rec.hash

        return {"ok": True}


# ===========================================================================
# 5) ANOMALY ALERTING — turn failure spikes into a signal someone sees.
# ===========================================================================

@dataclass
class AnomalyDetector:
    """Sliding-window failure counter. Fires ``on_alert`` when a key crosses
    ``threshold`` failures within ``window_seconds``.
    """

    window_seconds: float
    threshold: int
    on_alert: Callable[[dict[str, Any]], None]
    cooldown_seconds: Optional[float] = None
    now: Callable[[], float] = field(default_factory=lambda: __import__("time").monotonic)
    _events: dict[str, list[float]] = field(default_factory=dict, init=False, repr=False)
    _last_alert: dict[str, float] = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record_failure(self, key: str) -> None:
        """Record a failure for ``key`` (e.g. ``login:ip:1.2.x.x``)."""
        cooldown = self.cooldown_seconds if self.cooldown_seconds is not None else self.window_seconds
        with self._lock:
            t = self.now()
            cutoff = t - self.window_seconds
            arr = [ts for ts in self._events.get(key, ()) if ts > cutoff]
            arr.append(t)
            self._events[key] = arr

            if len(arr) >= self.threshold:
                # Default "never alerted" to -inf so the FIRST alert always
                # clears the cooldown gate (a literal 0.0 would wrongly suppress
                # early alerts when a monotonic/injected clock starts near zero).
                last = self._last_alert.get(key, float("-inf"))
                if t - last >= cooldown:
                    self._last_alert[key] = t
                    self.on_alert({
                        "key": key,
                        "count": len(arr),
                        "windowSeconds": self.window_seconds,
                        "ts": datetime.now(timezone.utc).isoformat(),
                    })


# ===========================================================================
# 6) EXAMPLE WIRING (FastAPI). Illustrative — adapt to your app.
# ---------------------------------------------------------------------------
#
#   import os
#   from fastapi import FastAPI, Request, Response
#   from logging_audit_monitoring import (
#       get_logger, CorrelationIdMiddleware, AuditTrail, AnomalyDetector,
#   )
#
#   log = get_logger("api")
#   audit = AuditTrail(my_append_only_store, hmac_key=os.environ.get("AUDIT_HMAC_KEY"))
#   anomalies = AnomalyDetector(
#       window_seconds=300, threshold=10,
#       on_alert=lambda a: log.error("SECURITY_ALERT_login_failures", extra={"fields": a}),
#   )
#
#   app = FastAPI()
#   app.add_middleware(CorrelationIdMiddleware, logger=log)
#
#   @app.post("/login")
#   async def login(request: Request, response: Response):
#       cid = getattr(request.state, "correlation_id", "")
#       body = await request.json()
#       ok = await try_authenticate(body)          # your auth logic
#       actor_id = ok.user_id if ok else None      # NEVER the password
#       await audit.record(
#           action="AUTH_LOGIN_SUCCESS" if ok else "AUTH_LOGIN_FAILURE",
#           outcome="success" if ok else "failure",
#           actor_id=actor_id, source_ip=request.client.host if request.client else "",
#           correlation_id=cid,
#           # context is redacted automatically; prefer pick_safe(...) to log
#           # only fields you intend to.
#       )
#       if not ok:
#           anomalies.record_failure(f"login:ip:{request.client.host if request.client else 'unknown'}")
#           log.warning("login_failed", extra={"correlation_id": cid})  # no creds
#           response.status_code = 401
#           return {"error": "invalid_credentials"}
#       log.info("login_ok", extra={"correlation_id": cid, "fields": {"userId": actor_id}})
#       return {"ok": True}
#
#   # Scheduled integrity check (e.g. a worker / cron):
#   #   result = await audit.verify()
#   #   if not result["ok"]:
#   #       log.error("AUDIT_CHAIN_BROKEN", extra={"fields": result})   # page someone
# ===========================================================================


__all__ = [
    "REDACTED", "redact", "pick_safe",
    "JsonRedactingFormatter", "get_logger",
    "new_correlation_id", "resolve_correlation_id", "CorrelationIdMiddleware",
    "AuditRecord", "AuditStore", "AuditTrail",
    "AUDIT_ACTIONS", "AUDIT_OUTCOMES",
    "AnomalyDetector",
]
