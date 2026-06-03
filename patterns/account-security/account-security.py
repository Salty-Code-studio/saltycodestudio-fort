"""
account-security.py — saltycodestudio-fort
-------------------------------------------------------------------------------
Hardened ACCOUNT-PROTECTION building blocks for Python, wired for FastAPI. The
core classes are framework-agnostic; an illustrative FastAPI router is at the
bottom. Mirrors account-security.ts feature-for-feature.

What this implements (defense-in-depth, secure-by-default, fail-closed):
  1. Login throttling + progressive lockout — per-account AND per-IP, so neither
     targeted brute force nor distributed credential stuffing wins.
  2. TOTP MFA (RFC 6238) with a constant-time, replay-resistant check, plus
     single-use hashed recovery codes.
  3. Device / session management — bind sessions to a device; list and revoke
     one or all (global sign-out) on demand or on detected compromise.
  4. Suspicious-login detection — score by new device, new geo, impossible
     travel, and Tor/known-bad IP, then allow / step-up / block.
  5. Secure password reset with NO user enumeration — identical responses and
     timing whether or not the account exists; single-use, hashed, short-lived
     tokens; full session revocation on reset.
  6. Email-change confirmation — double opt-in: verify the NEW address and
     notify the OLD one with an undo window before the change commits.

Security philosophy (see ../../PRINCIPLES.md):
  - Fail closed        : store/RNG/IO error on a sensitive path => DENY.
  - Never trust client : client IP is derived from a CONFIGURED trusted-proxy
                         hop count, never a raw forgeable X-Forwarded-For.
  - Least privilege     : tokens are single-purpose, single-use, short-lived.
  - Deny by default      : unknown/expired/used token => reject.
  - Validate at boundary : inputs normalized + checked before use.
  - No secrets in source : pepper/keys come from env / a secrets manager.

Mitigates (OWASP):
  - A07:2021 Identification and Authentication Failures (brute force, weak MFA,
    credential stuffing, account enumeration).
  - A04:2021 Insecure Design (lockout, step-up, undo windows as controls).
  - A01:2021 Broken Access Control (session/device revocation).
  - OWASP ASVS V2 (Authentication), V3 (Session Management).

Dependencies:
    pip install "redis>=5.0" "pyotp>=2.9" fastapi pydantic

Required environment (NEVER hardcode — read from a secrets manager / env):
    ACCOUNT_TOKEN_PEPPER  - HMAC key for token hashing. base64, >= 32 bytes.
                            Refuse to run a sensitive path without it.
    REDIS_URL             - throttle/session store, e.g. rediss://:pw@host:6379/0

HONEST FRAMING: hardened and raises the bar substantially. NOT "unhackable."
Layer with TLS everywhere, a strong CSP, a WAF/CDN edge limit, breached-password
checks, and monitoring/alerting on lockout and step-up spikes.

OWASP references:
  - Authentication Cheat Sheet
  - Forgot Password Cheat Sheet
  - Multifactor Authentication Cheat Sheet
  - Session Management Cheat Sheet
  - Credential Stuffing Prevention Cheat Sheet
-------------------------------------------------------------------------------
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import math
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional, Protocol

import pyotp

# ----------------------------------------------------------------------------
# 0. Shared crypto helpers — never trust input, always fail closed.
# ----------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TOTP_RE = re.compile(r"^\d{6,8}$")


def load_pepper() -> bytes:
    """Load the token pepper (HMAC key) from the environment.

    Reset / email / recovery tokens are HMAC'd before storage, so a leaked DB
    dump does not yield usable tokens. Fail closed: refuse to run without it.
    """
    raw = os.environ.get("ACCOUNT_TOKEN_PEPPER")
    if not raw:
        raise RuntimeError("ACCOUNT_TOKEN_PEPPER is not set; refusing to run insecurely.")
    key = base64.b64decode(raw)
    if len(key) < 32:
        raise RuntimeError("ACCOUNT_TOKEN_PEPPER must decode to >= 32 bytes.")
    return key


def generate_token(nbytes: int = 32) -> str:
    """High-entropy, URL-safe secret token (the value sent to the user)."""
    return secrets.token_urlsafe(nbytes)  # 256 bits of CSPRNG entropy


def hash_token(raw_token: str, pepper: bytes) -> str:
    """Derive the STORAGE key for a secret token via HMAC-SHA-256.

    Only this digest is persisted; verification re-derives and compares in
    constant time, so timing never leaks whether a token matched.
    """
    return hmac.new(pepper, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def timing_safe_equal(a: str, b: str) -> bool:
    """Constant-time string compare (hmac.compare_digest is constant-time)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def normalize_email(email: str) -> str:
    """Case-fold + trim for comparison/keys. Validate format separately."""
    return email.strip().lower()


def truncate_ip(ip: str) -> str:
    """Truncate an IP for display: /24 (IPv4) or /48 (IPv6); drop the rest."""
    if ":" in ip:
        return ":".join(ip.split(":")[:3]) + "::"
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.x" if len(parts) == 4 else "unknown"


def mask_email(email: str) -> str:
    """Mask an email for notifications: j***@example.com."""
    local, _, domain = email.partition("@")
    if not domain:
        return "***"
    return f"{local[:1]}{'*' * max(1, len(local) - 1)}@{domain}"


# ----------------------------------------------------------------------------
# 1. Login throttling + progressive lockout
#
# Defense-in-depth: limit per ACCOUNT (targeted brute force) AND per IP (one
# host spraying many accounts). Credential stuffing is distributed, so neither
# dimension alone suffices — enforce both. State lives in Redis with a TTL.
# Fail CLOSED: store unreachable => treat as locked (deny).
# ----------------------------------------------------------------------------


@dataclass(frozen=True)
class ThrottleConfig:
    max_account_failures: int = 5
    max_ip_failures: int = 50
    window_sec: int = 15 * 60
    base_lockout_sec: int = 60
    max_lockout_sec: int = 60 * 60


@dataclass
class ThrottleDecision:
    allowed: bool
    retry_after_sec: int
    reason: Optional[str] = None  # account_locked | ip_locked | store_error


class AsyncPipelineLike(Protocol):
    """Structural type for the subset of redis.asyncio pipeline methods we use.

    redis-py pipelines are chainable and queue commands; `execute()` runs them
    in one round trip (atomic when the pipeline is transactional, the default).
    """

    def incr(self, key: str) -> "AsyncPipelineLike": ...
    def expire(self, key: str, seconds: int) -> "AsyncPipelineLike": ...
    async def execute(self) -> list: ...


class AsyncRedisLike(Protocol):
    """Structural type for redis.asyncio.Redis methods we use."""

    async def ttl(self, key: str) -> int: ...
    async def get(self, key: str) -> Optional[bytes]: ...
    async def incr(self, key: str) -> int: ...
    async def expire(self, key: str, seconds: int) -> bool: ...
    async def set(self, key: str, value: str, ex: Optional[int] = None) -> Optional[bool]: ...
    async def delete(self, *keys: str) -> int: ...
    def pipeline(self, transaction: bool = True) -> AsyncPipelineLike: ...


class LoginThrottle:
    def __init__(self, redis: AsyncRedisLike, cfg: ThrottleConfig = ThrottleConfig(), prefix: str = "throttle"):
        self.redis = redis
        self.cfg = cfg
        self.prefix = prefix

    def _acc(self, account_id: str) -> str:
        return f"{self.prefix}:acc:{account_id}"

    def _acc_lock(self, account_id: str) -> str:
        return f"{self.prefix}:acclock:{account_id}"

    def _acc_locks(self, account_id: str) -> str:
        return f"{self.prefix}:acklocks:{account_id}"

    def _ip(self, ip: str) -> str:
        return f"{self.prefix}:ip:{ip}"

    async def check(self, account_id: str, ip: str) -> ThrottleDecision:
        """Call BEFORE verifying the password. Deny-by-default on store error."""
        try:
            lock_ttl = await self.redis.ttl(self._acc_lock(account_id))
            if lock_ttl > 0:
                return ThrottleDecision(False, lock_ttl, "account_locked")
            ip_raw = await self.redis.get(self._ip(ip))
            ip_count = int(ip_raw) if ip_raw is not None else 0
            if ip_count >= self.cfg.max_ip_failures:
                return ThrottleDecision(False, self.cfg.window_sec, "ip_locked")
            return ThrottleDecision(True, 0)
        except Exception:
            return ThrottleDecision(False, self.cfg.base_lockout_sec, "store_error")  # fail closed

    async def record_failure(self, account_id: str, ip: str) -> ThrottleDecision:
        """Record a FAILED login; engage exponential-backoff lock at threshold.

        The incr+expire pair is run in a single transactional pipeline so a key
        can never be left WITHOUT a TTL (an orphaned counter would otherwise lock
        a principal forever — a denial-of-service against the legitimate user).
        """
        try:
            pipe = self.redis.pipeline(transaction=True)
            pipe.incr(self._acc(account_id))
            pipe.expire(self._acc(account_id), self.cfg.window_sec)
            pipe.incr(self._ip(ip))
            pipe.expire(self._ip(ip), self.cfg.window_sec)
            res = await pipe.execute()
            acc_failures = int(res[0]) if res else 0

            if acc_failures >= self.cfg.max_account_failures:
                lock_times = await self.redis.incr(self._acc_locks(account_id))
                await self.redis.expire(self._acc_locks(account_id), self.cfg.max_lockout_sec)
                backoff = min(
                    self.cfg.base_lockout_sec * (2 ** (lock_times - 1)),
                    self.cfg.max_lockout_sec,
                )
                await self.redis.set(self._acc_lock(account_id), "1", ex=backoff)
                await self.redis.delete(self._acc(account_id))  # reset rolling counter
                return ThrottleDecision(False, backoff, "account_locked")
            return ThrottleDecision(True, 0)
        except Exception:
            return ThrottleDecision(False, self.cfg.base_lockout_sec, "store_error")

    async def record_success(self, account_id: str) -> None:
        """Call on SUCCESSFUL login: clear the account's failure state."""
        try:
            await self.redis.delete(
                self._acc(account_id), self._acc_lock(account_id), self._acc_locks(account_id)
            )
        except Exception:
            pass  # non-fatal: failing to clear only makes us stricter, never laxer


# ----------------------------------------------------------------------------
# 2. TOTP MFA (RFC 6238) + single-use recovery codes
#
# The TOTP secret and recovery-code HASHES live server-side. We verify with a
# ±1 step window (clock skew) and REJECT reused codes via a short-lived
# "consumed step" marker, so a sniffed code cannot be replayed within its
# validity window (OWASP MFA Cheat Sheet).
# ----------------------------------------------------------------------------


class MfaStepStore(Protocol):
    async def mark_totp_step_consumed(self, user_id: str, step: int, ttl_sec: int) -> bool:
        """Return True if this (user, step) was newly marked; False if reused."""
        ...


class TotpMfa:
    def __init__(self, store: MfaStepStore, issuer: str = "saltycodestudio", period_sec: int = 30, digits: int = 6):
        self.store = store
        self.issuer = issuer
        self.period_sec = period_sec
        self.digits = digits

    def provision(self, account_name: str) -> dict[str, str]:
        """Provision a new TOTP secret. Persist `secret_base32` encrypted."""
        secret = pyotp.random_base32()  # 160-bit secret
        totp = pyotp.TOTP(secret, digits=self.digits, interval=self.period_sec)
        uri = totp.provisioning_uri(name=account_name, issuer_name=self.issuer)
        return {"secret_base32": secret, "otpauth_uri": uri}

    async def verify(self, user_id: str, secret_base32: str, code: str) -> bool:
        """Verify a TOTP code: valid AND not yet consumed. Replay-resistant."""
        cleaned = re.sub(r"\s+", "", code)
        if not _TOTP_RE.match(cleaned):
            return False  # validate at the boundary

        totp = pyotp.TOTP(secret_base32, digits=self.digits, interval=self.period_sec)
        # valid_window=1 accepts the previous/next step for clock skew.
        if not totp.verify(cleaned, valid_window=1):
            return False

        # Determine the matched step to mark it consumed. Check the window
        # explicitly so we know which step to burn.
        now = int(time.time())
        matched_step: Optional[int] = None
        for offset in (-1, 0, 1):
            step = now // self.period_sec + offset
            if hmac.compare_digest(totp.at(step * self.period_sec), cleaned):
                matched_step = step
                break
        if matched_step is None:
            return False

        fresh = await self.store.mark_totp_step_consumed(user_id, matched_step, self.period_sec * 2)
        return fresh  # False => already used => reject replay

    def generate_recovery_codes(self, pepper: bytes, count: int = 10) -> dict[str, list[str]]:
        """Return PLAINTEXT codes (show once) plus hashes (store). Single-use."""
        codes: list[str] = []
        hashes: list[str] = []
        for _ in range(count):
            code = secrets.token_urlsafe(7)[:10].upper()  # ~50 bits, readable
            codes.append(code)
            hashes.append(hash_token(code, pepper))
        return {"codes": codes, "hashes": hashes}

    def verify_recovery_code(self, code: str, stored_hashes: list[str], pepper: bytes) -> Optional[str]:
        """Verify a recovery code (constant-time). Returns the matched hash or None."""
        candidate = hash_token(code.strip().upper(), pepper)
        matched: Optional[str] = None
        for h in stored_hashes:  # do not early-return; keep work constant
            if timing_safe_equal(candidate, h):
                matched = h
        return matched


# ----------------------------------------------------------------------------
# 3. Device / session management
#
# Sessions are opaque IDs (hashed before storage) bound to a device record.
# Users can list active devices and revoke one or all. On password reset /
# detected compromise the app calls revoke_all, which kills sessions server-side
# (the client cannot "keep" a session we deleted).
# ----------------------------------------------------------------------------


@dataclass
class DeviceSessionData:
    user_id: str
    device_label: str
    ip_prefix: str
    created_at: int
    last_seen_at: int


class SessionStore(Protocol):
    async def put(self, hashed_id: str, data: DeviceSessionData, ttl_sec: int) -> None: ...
    async def get(self, hashed_id: str) -> Optional[DeviceSessionData]: ...
    async def list_by_user(self, user_id: str) -> list[tuple[str, DeviceSessionData]]: ...
    async def delete(self, hashed_id: str) -> None: ...
    async def delete_all_for_user(self, user_id: str, except_hashed_id: Optional[str] = None) -> int: ...


class SessionManager:
    def __init__(self, store: SessionStore, pepper: bytes, ttl_sec: int = 8 * 60 * 60):
        self.store = store
        self.pepper = pepper
        self.ttl_sec = ttl_sec  # absolute cap

    async def create(self, user_id: str, device_label: str, ip: str) -> str:
        """Create a device-bound session. Returns the opaque ID for the cookie."""
        session_id = generate_token(32)
        now = int(time.time())
        await self.store.put(
            hash_token(session_id, self.pepper),
            DeviceSessionData(
                user_id=user_id,
                device_label=device_label[:120],
                ip_prefix=truncate_ip(ip),
                created_at=now,
                last_seen_at=now,
            ),
            self.ttl_sec,
        )
        return session_id  # store only the hash; the raw ID lives only in the cookie

    async def resolve(self, session_id: str) -> Optional[DeviceSessionData]:
        """Resolve a session cookie to its record, or None. Fail closed on error."""
        if not session_id:
            return None
        try:
            return await self.store.get(hash_token(session_id, self.pepper))
        except Exception:
            return None

    async def list(self, user_id: str) -> list[DeviceSessionData]:
        """List a user's active sessions for the 'your devices' screen."""
        rows = await self.store.list_by_user(user_id)
        return [data for _, data in rows]  # never expose stored hashes

    async def revoke(self, session_id: str) -> None:
        """Revoke a single session ('sign out this device')."""
        await self.store.delete(hash_token(session_id, self.pepper))

    async def revoke_all(self, user_id: str, keep_session_id: Optional[str] = None) -> int:
        """Global sign-out. Call on password reset, MFA change, or compromise."""
        except_id = hash_token(keep_session_id, self.pepper) if keep_session_id else None
        return await self.store.delete_all_for_user(user_id, except_id)


# ----------------------------------------------------------------------------
# 4. Suspicious-login detection (risk scoring -> allow / step-up / block)
#
# Independent heuristic signals -> a graded action. Risk-based authentication
# (OWASP MFA Cheat Sheet: adaptive / step-up).
# ----------------------------------------------------------------------------


@dataclass
class LastLogin:
    at: float
    country: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None


@dataclass
class LoginContext:
    user_id: str
    ip: str
    device_fingerprint: str
    known_device_fingerprints: list[str]
    country: Optional[str] = None
    asn: Optional[str] = None
    is_tor_or_known_bad_ip: bool = False
    last_login: Optional[LastLogin] = None
    cur_lat: Optional[float] = None
    cur_lon: Optional[float] = None


@dataclass
class RiskResult:
    score: int
    action: str  # allow | step_up | block
    signals: list[str] = field(default_factory=list)


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = math.sin(d_lat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(d_lon / 2) ** 2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def assess_login_risk(ctx: LoginContext) -> RiskResult:
    score = 0
    signals: list[str] = []

    if ctx.is_tor_or_known_bad_ip:
        score += 50
        signals.append("tor_or_known_bad_ip")
    if ctx.device_fingerprint not in ctx.known_device_fingerprints:
        score += 30
        signals.append("new_device")
    if ctx.last_login and ctx.last_login.country and ctx.country and ctx.last_login.country != ctx.country:
        score += 20
        signals.append("new_country")

    if (
        ctx.last_login
        and ctx.last_login.lat is not None
        and ctx.last_login.lon is not None
        and ctx.cur_lat is not None
        and ctx.cur_lon is not None
    ):
        km = _haversine_km(ctx.last_login.lat, ctx.last_login.lon, ctx.cur_lat, ctx.cur_lon)
        hours = max((time.time() - ctx.last_login.at) / 3600.0, 1 / 60)
        if km / hours > 1000:  # faster than a commercial flight
            score += 40
            signals.append("impossible_travel")

    score = min(100, score)
    action = "block" if score >= 70 else "step_up" if score >= 30 else "allow"
    return RiskResult(score=score, action=action, signals=signals)


# ----------------------------------------------------------------------------
# 5. Secure password reset — NO user enumeration
#
# Always return the same response + similar timing, account or not. Single-use,
# short-lived, HASHED tokens. Revoke ALL sessions when the password changes.
# (OWASP Forgot Password Cheat Sheet.)
# ----------------------------------------------------------------------------


class ResetTokenStore(Protocol):
    async def put(self, hashed_token: str, user_id: str, ttl_sec: int) -> None: ...
    async def consume(self, hashed_token: str) -> Optional[str]:
        """Atomically fetch AND delete (single-use). Returns user_id or None."""
        ...


class Mailer(Protocol):
    async def send(self, to: str, subject: str, body: str) -> None: ...


class AccountLookup(Protocol):
    async def find_by_email(self, email: str) -> Optional[str]:
        """Return user_id or None."""
        ...


async def _constant_time_busy_work() -> None:
    """Fixed-cost delay so non-existent-account paths match in timing."""
    await asyncio.sleep(0.025 + secrets.randbelow(25) / 1000.0)


class PasswordReset:
    def __init__(
        self,
        store: ResetTokenStore,
        mailer: Mailer,
        accounts: AccountLookup,
        pepper: bytes,
        ttl_sec: int = 30 * 60,
    ):
        self.store = store
        self.mailer = mailer
        self.accounts = accounts
        self.pepper = pepper
        self.ttl_sec = ttl_sec

    async def _deliver_reset(self, user_id: str, normalized_email: str, reset_url_base: str) -> None:
        """Persist the token hash and send the email. Errors are swallowed so they
        cannot change the enumeration (or error) profile. Run off the request path.
        """
        try:
            token = generate_token(32)
            await self.store.put(hash_token(token, self.pepper), user_id, self.ttl_sec)
            link = f"{reset_url_base}?token={token}"
            await self.mailer.send(
                normalized_email,
                "Reset your password",
                f"Use this link within {self.ttl_sec // 60} minutes: {link}\n"
                f"If you did not request this, you can ignore this email.",
            )
        except Exception:
            pass  # mail/store errors must not alter the enumeration profile

    async def request(self, email: str, reset_url_base: str) -> None:
        """Begin a reset. Same observable behavior whether or not the account exists.

        Timing-side-channel note: the dangerous enumeration leak is awaiting a
        variable-latency mailer (a network call) ONLY in the account-exists
        branch, which makes that branch observably slower. We defend two ways:
          1. Token write + email send are dispatched as a background task
             (fire-and-forget), so the existent branch does not block on
             mail/network latency.
          2. BOTH branches await the same fixed-cost busy-work, so observable
             request time is dominated by a constant, not by which branch ran.
        The caller MUST respond identically in both branches, e.g.:
          "If an account exists for that address, we've sent reset instructions."
        """
        normalized = normalize_email(email)
        try:
            user_id = await self.accounts.find_by_email(normalized)
        except Exception:
            user_id = None

        if user_id:
            # Dispatch off the request path; never await mail/network latency here.
            task = asyncio.create_task(self._deliver_reset(user_id, normalized, reset_url_base))
            # Avoid an "Task was destroyed but it is pending" warning / GC of the
            # task; the result is intentionally ignored.
            task.add_done_callback(lambda _t: None)
        # Burn the SAME fixed-cost work in BOTH branches so observable request
        # latency does not reveal whether the account exists.
        await _constant_time_busy_work()

    async def complete(
        self,
        raw_token: str,
        new_password: str,
        set_password: Callable[[str, str], Awaitable[None]],
        on_password_changed: Callable[[str], Awaitable[None]],
    ) -> bool:
        """Consume the token (single-use), set the password, revoke all sessions."""
        if not raw_token or len(new_password) < 12:
            return False  # boundary check
        try:
            user_id = await self.store.consume(hash_token(raw_token, self.pepper))
        except Exception:
            user_id = None
        if not user_id:
            return False  # unknown/expired/used => deny by default

        await set_password(user_id, new_password)
        await on_password_changed(user_id)  # revoke every session (possible compromise)
        return True


# ----------------------------------------------------------------------------
# 6. Email-change confirmation (double opt-in + undo window)
#
# Verify the NEW address (so a typo/attacker address can't stick) AND notify the
# OLD address with an undo link. The change does NOT commit until the new
# address is verified.
# ----------------------------------------------------------------------------


class EmailChangeStore(Protocol):
    async def put_pending(self, hashed_token: str, user_id: str, new_email: str, ttl_sec: int) -> None: ...
    async def consume(self, hashed_token: str) -> Optional[tuple[str, str]]:
        """Return (user_id, new_email) or None. Single-use."""
        ...
    async def put_undo(self, hashed_token: str, user_id: str, old_email: str, ttl_sec: int) -> None: ...
    async def consume_undo(self, hashed_token: str) -> Optional[tuple[str, str]]:
        """Return (user_id, old_email) or None. Single-use."""
        ...


class EmailChange:
    def __init__(
        self,
        store: EmailChangeStore,
        mailer: Mailer,
        pepper: bytes,
        confirm_ttl_sec: int = 60 * 60,
        undo_ttl_sec: int = 7 * 24 * 60 * 60,
    ):
        self.store = store
        self.mailer = mailer
        self.pepper = pepper
        self.confirm_ttl_sec = confirm_ttl_sec
        self.undo_ttl_sec = undo_ttl_sec

    async def request(
        self,
        user_id: str,
        new_email_raw: str,
        confirm_url_base: str,
        is_email_taken: Callable[[str, str], Awaitable[bool]],
    ) -> bool:
        """Step 1: send a confirm link to the NEW address.

        `is_email_taken(email, by_user_id)` MUST return True if the address
        already belongs to ANOTHER account. We refuse to start the flow for a
        taken address — both to stop two accounts colliding on one login identity
        (an account-takeover vector) and so we never mint a confirm token for an
        address we cannot grant. It must FAIL CLOSED (lookup error => "taken").
        """
        new_email = normalize_email(new_email_raw)
        if not _EMAIL_RE.match(new_email):
            raise ValueError("invalid email")  # validate at the boundary
        try:
            taken = await is_email_taken(new_email, user_id)
        except Exception:
            taken = True  # fail closed: a lookup error counts as taken, never free
        if taken:
            return False  # caller surfaces a neutral "couldn't start the change"
        token = generate_token(32)
        await self.store.put_pending(hash_token(token, self.pepper), user_id, new_email, self.confirm_ttl_sec)
        link = f"{confirm_url_base}?token={token}"
        await self.mailer.send(new_email, "Confirm your new email address", f"Confirm to finish the change: {link}")
        return True

    async def confirm(
        self,
        raw_token: str,
        get_old_email: Callable[[str], Awaitable[str]],
        commit_new_email: Callable[[str, str], Awaitable[bool]],
        undo_url_base: str,
    ) -> bool:
        """Step 2: commit the verified change, then notify the OLD address (undo).

        `commit_new_email` MUST commit atomically AND uniquely, re-checking
        uniqueness HERE (a TOCTOU window exists between request and confirm —
        another account may have claimed the address in between). It must return
        False (or raise) on collision/error; we then deny and issue no undo. The
        recommended implementation is a single statement guarded by a UNIQUE
        constraint on the normalized email, so the database is the source of truth.
        """
        try:
            pending = await self.store.consume(hash_token(raw_token, self.pepper))
        except Exception:
            pending = None
        if not pending:
            return False  # deny by default
        user_id, new_email = pending

        old_email = await get_old_email(user_id)
        try:
            committed = await commit_new_email(user_id, new_email)
        except Exception:
            committed = False
        if not committed:
            return False  # collision / store error => fail closed, no undo issued

        undo_token = generate_token(32)
        await self.store.put_undo(hash_token(undo_token, self.pepper), user_id, old_email, self.undo_ttl_sec)
        undo_link = f"{undo_url_base}?token={undo_token}"
        try:
            await self.mailer.send(
                old_email,
                "Your account email was changed",
                f"Your account email was changed to {mask_email(new_email)}.\n"
                f"If this wasn't you, revert it here within 7 days: {undo_link}",
            )
        except Exception:
            pass  # notification failure must not roll back a confirmed change
        return True

    async def undo(
        self,
        raw_token: str,
        revert_email: Callable[[str, str], Awaitable[None]],
        on_reverted: Callable[[str], Awaitable[None]],
    ) -> bool:
        """Step 3 (optional): the OLD owner reverts a malicious change."""
        try:
            undo = await self.store.consume_undo(hash_token(raw_token, self.pepper))
        except Exception:
            undo = None
        if not undo:
            return False
        user_id, old_email = undo
        await revert_email(user_id, old_email)
        await on_reverted(user_id)  # a malicious change implies compromise: kill sessions
        return True


# ----------------------------------------------------------------------------
# 7. Trusted client-IP resolution — NEVER trust a raw forwarded header.
#
# Behind N trusted proxies, the real client IP is the (N+1)-th from the right of
# X-Forwarded-For. Anything to the LEFT is attacker-controllable. Configure
# trusted_proxy_count to your infra; default 0 => use the socket peer.
# ----------------------------------------------------------------------------


def resolve_client_ip(
    x_forwarded_for: Optional[str],
    socket_remote_addr: Optional[str],
    trusted_proxy_count: int = 0,
) -> str:
    if trusted_proxy_count > 0 and x_forwarded_for:
        chain = [s.strip() for s in x_forwarded_for.split(",") if s.strip()]
        idx = len(chain) - trusted_proxy_count - 1
        if idx >= 0 and chain[idx]:
            return chain[idx]
    return socket_remote_addr or "unknown"


# ----------------------------------------------------------------------------
# 8. FastAPI glue (illustrative). The same core works in Starlette and any ASGI
#    app — adapt how you read IP/cookies and respond.
# ----------------------------------------------------------------------------

try:
    from fastapi import APIRouter, Request, Response
    from pydantic import BaseModel, EmailStr, Field

    class LoginBody(BaseModel):
        email: EmailStr
        password: str = Field(min_length=1, max_length=1024)

    def build_login_router(
        *,
        throttle: LoginThrottle,
        sessions: SessionManager,
        trusted_proxy_count: int,
        verify_password: Callable[[str, str], Awaitable[Optional[str]]],  # -> user_id | None
        build_risk_context: Callable[[str, str, Request], Awaitable[LoginContext]],
        require_step_up: Callable[[str, Request], Awaitable[bool]],
    ) -> "APIRouter":
        """Compose a /login route wiring throttle -> password -> risk -> MFA.

        Nothing is hardcoded; dependencies come from your composition root.
        """
        router = APIRouter()

        @router.post("/login")
        async def login(body: LoginBody, request: Request, response: Response) -> dict:
            ip = resolve_client_ip(
                request.headers.get("x-forwarded-for"),
                request.client.host if request.client else None,
                trusted_proxy_count,
            )
            email = normalize_email(str(body.email))

            # 1. Throttle (per-IP + per-account-surrogate) BEFORE password work.
            pre = await throttle.check(email, ip)
            if not pre.allowed:
                response.status_code = 429
                response.headers["Retry-After"] = str(pre.retry_after_sec)
                # Generic message — never reveal account existence or lock state.
                return {"error": "Too many attempts. Try again later."}

            # 2. Verify password (your store; hashing/parameterized queries elsewhere).
            try:
                user_id = await verify_password(email, body.password)
            except Exception:
                user_id = None
            if not user_id:
                await throttle.record_failure(email, ip)
                response.status_code = 401  # identical error for both failure modes
                return {"error": "Invalid email or password."}
            await throttle.record_success(email)

            # 3. Risk assessment -> step-up or block.
            risk = assess_login_risk(await build_risk_context(user_id, ip, request))
            if risk.action == "block":
                response.status_code = 403
                return {"error": "Sign-in blocked. Check your email to verify it was you."}
            if risk.action == "step_up" and not await require_step_up(user_id, request):
                response.status_code = 401
                return {"error": "Additional verification required.", "mfaRequired": True}

            # 4. Create a device-bound session in an HttpOnly, Secure cookie.
            device_label = request.headers.get("user-agent", "unknown")[:120]
            session_id = await sessions.create(user_id, device_label, ip)
            response.set_cookie(
                key="__Host-sid",
                value=session_id,
                httponly=True,
                secure=True,
                samesite="lax",
                path="/",
                max_age=8 * 60 * 60,
            )
            return {"ok": True}

        return router

except ImportError:  # pragma: no cover
    # FastAPI/pydantic not installed — the framework-agnostic core above still works.
    pass
