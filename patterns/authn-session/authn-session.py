"""
authn-session.py
==============================================================================
Hardened server-side session management for FastAPI (Python 3.10+).

Security philosophy applied here:
  - Defense-in-depth: cookie flags + server-side store + timeouts + rotation.
  - Secure-by-default: cookies are Secure/HttpOnly/SameSite; the store fails closed.
  - Least privilege: the cookie holds ONLY an opaque random ID, never identity
    or roles. All authority lives server-side and is re-checked each request.
  - Fail-closed: any store error, parse error, or ambiguous state => no session.
  - Validate at trust boundaries: every inbound cookie is treated as hostile.
  - Never trust client input: the client cannot set timeouts, roles, or IDs.

Threats addressed (see README.md for the full write-up + OWASP refs):
  - Session hijacking via theft of a guessable/long-lived token
    -> 256-bit CSPRNG IDs, HttpOnly + Secure + SameSite, short idle timeout.
  - Session fixation (OWASP) -> the ID is rotated on every privilege change,
    especially at login; a pre-auth ID can never become an authenticated one.
  - XSS-based token exfiltration -> HttpOnly (JS cannot read the cookie).
  - CSRF -> SameSite=Lax/Strict baseline (pair with anti-CSRF tokens for
    state-changing requests; see README).
  - Indefinite sessions -> absolute + idle timeouts enforced server-side.

This is a hardened, best-practice baseline that raises the bar for attackers.
It is not a guarantee of invulnerability; pair with TLS, CSP, rate limiting,
MFA, and monitoring.

The store interface is pluggable. The in-memory implementation is for
development/tests only; back production with Redis (TTL) or a DB with an
indexed expiry column. No secrets are hardcoded; parameterize the store in
your own integration and use parameterized queries only.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol


# ---------------------------------------------------------------------------
# Configuration (secure-by-default). Override in your app, never via client.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SessionConfig:
    # Cookie name. The "__Host-" prefix binds the cookie to the host and forces
    # Secure + Path=/ + no Domain — the browser rejects anything that violates
    # those, blocking a class of cookie-injection / subdomain-forcing attacks.
    cookie_name: str = "__Host-sid"
    # Absolute lifetime: destroyed this long after creation, regardless of use.
    absolute_timeout_s: int = 8 * 60 * 60  # 8 hours
    # Idle lifetime: destroyed this long after the last activity.
    idle_timeout_s: int = 30 * 60  # 30 minutes
    # SameSite policy. "lax" is a safe default; "strict" for high-value apps.
    same_site: str = "lax"  # "lax" | "strict" | "none"
    # Mark cookie Secure (HTTPS only). MUST be True in production.
    secure: bool = True
    # Cookie path. Keep narrow; "/" only if required.
    path: str = "/"

    def __post_init__(self) -> None:
        # Fail-closed validation at construction, not at request time.
        if self.idle_timeout_s <= 0 or self.absolute_timeout_s <= 0:
            raise ValueError("Session timeouts must be positive.")
        if self.same_site not in ("lax", "strict", "none"):
            raise ValueError("same_site must be lax, strict, or none.")
        if self.same_site == "none" and not self.secure:
            raise ValueError("SameSite=None requires Secure cookies.")
        if self.cookie_name.startswith("__Host-"):
            if not self.secure or self.path != "/":
                raise ValueError("__Host- cookie prefix requires Secure and Path=/.")


# ---------------------------------------------------------------------------
# Session record. Stored SERVER-SIDE only; never serialized to the client.
# ---------------------------------------------------------------------------


@dataclass
class SessionRecord:
    user_id: Optional[str]  # None for anonymous/pre-auth sessions
    privilege_level: int  # bumped on login/elevation to trigger rotation
    created_at: float  # epoch seconds (drives absolute timeout)
    last_seen_at: float  # epoch seconds (drives idle timeout)
    binding_hash: Optional[str] = None  # soft signal only, not a hard factor
    data: dict[str, Any] = field(default_factory=dict)  # keep minimal


# ---------------------------------------------------------------------------
# Pluggable server-side store. The (hashed) session ID is the key.
# ---------------------------------------------------------------------------


class SessionStore(Protocol):
    def get(self, key: str) -> Optional[SessionRecord]: ...
    def set(self, key: str, record: SessionRecord, ttl_s: float) -> None: ...
    def destroy(self, key: str) -> None: ...


class InMemorySessionStore:
    """Reference store for DEVELOPMENT/TESTS ONLY.

    Not shared across processes; loses state on restart. Use Redis (TTL) or a
    DB table with an indexed expiry column in production.
    """

    def __init__(self) -> None:
        self._map: dict[str, tuple[SessionRecord, float]] = {}

    def get(self, key: str) -> Optional[SessionRecord]:
        entry = self._map.get(key)
        if entry is None:
            return None
        record, expires_at = entry
        # Fail-closed: an expired entry is treated as absent and cleaned up.
        if time.time() >= expires_at:
            self._map.pop(key, None)
            return None
        return record

    def set(self, key: str, record: SessionRecord, ttl_s: float) -> None:
        self._map[key] = (record, time.time() + ttl_s)

    def destroy(self, key: str) -> None:
        self._map.pop(key, None)


# ---------------------------------------------------------------------------
# ID generation + lookup hashing
# ---------------------------------------------------------------------------

# Session IDs are base64url (token_urlsafe); restrict accepted chars/length.
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,512}$")


def _generate_session_id() -> str:
    # 32 bytes = 256 bits of entropy via the OS CSPRNG — far beyond OWASP's
    # 64-bit minimum, making guessing/brute force infeasible.
    return secrets.token_urlsafe(32)


def _store_key(raw_id: str) -> str:
    # Hash the ID before using it as the store key. If the store is ever
    # exposed (backup, dump), the raw replayable IDs are not. SHA-256 is fine
    # because the input already carries 256 bits of entropy (no slow KDF needed).
    return hashlib.sha256(raw_id.encode("ascii")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string compare (avoids leaking match position via timing)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# Cookie helpers. Framework-agnostic strings so this works with FastAPI's
# Response, Starlette, or any ASGI layer.
# ---------------------------------------------------------------------------


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def serialize_session_cookie(raw_id: str, cfg: SessionConfig) -> str:
    parts = [
        f"{cfg.cookie_name}={raw_id}",
        f"Path={cfg.path}",
        "HttpOnly",  # JS cannot read it -> mitigates XSS token theft
        f"SameSite={_cap(cfg.same_site)}",  # CSRF baseline
        # No Max-Age/Expires => a "session cookie": dropped when the browser
        # closes. Server-side timeouts remain the authoritative control.
    ]
    if cfg.secure:
        parts.append("Secure")  # HTTPS only; required for __Host-/SameSite=None
    return "; ".join(parts)


def clear_session_cookie(cfg: SessionConfig) -> str:
    parts = [
        f"{cfg.cookie_name}=",
        f"Path={cfg.path}",
        "HttpOnly",
        f"SameSite={_cap(cfg.same_site)}",
        "Max-Age=0",
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]
    if cfg.secure:
        parts.append("Secure")
    return "; ".join(parts)


def read_session_cookie(cookie_header: Optional[str], name: str) -> Optional[str]:
    """Parse one cookie value from a raw Cookie header. Hostile-input safe:
    bounded length, strict alphabet, returns None on anything malformed."""
    if not cookie_header or len(cookie_header) > 8192:  # bound input
        return None
    for pair in cookie_header.split(";"):
        if "=" not in pair:
            continue
        k, _, v = pair.partition("=")
        if k.strip() != name:
            continue
        v = v.strip()
        if not _ID_RE.match(v):
            return None
        return v
    return None


# ---------------------------------------------------------------------------
# SessionManager: the core API.
# ---------------------------------------------------------------------------


@dataclass
class IssuedSession:
    id: str
    set_cookie: str
    record: SessionRecord


@dataclass
class ResolvedSession:
    id: str
    record: SessionRecord


class SessionManager:
    def __init__(self, store: SessionStore, cfg: Optional[SessionConfig] = None) -> None:
        self._store = store
        self._cfg = cfg or SessionConfig()

    @property
    def config(self) -> SessionConfig:
        return self._cfg

    def get_cookie_value(self, cookie_header: Optional[str]) -> Optional[str]:
        return read_session_cookie(cookie_header, self._cfg.cookie_name)

    def resolve(self, cookie_header: Optional[str]) -> Optional[ResolvedSession]:
        """Validate an inbound request's session. Returns the live record or
        None. Enforces BOTH timeouts and slides the idle window on success.
        Anything ambiguous -> None (fail-closed)."""
        raw_id = read_session_cookie(cookie_header, self._cfg.cookie_name)
        if not raw_id:
            return None

        key = _store_key(raw_id)
        try:
            record = self._store.get(key)
        except Exception:
            # Store unreachable/erroring -> deny by default rather than guess.
            return None
        if record is None:
            return None

        now = time.time()

        # Absolute timeout: hard cap on total lifetime regardless of activity.
        if now - record.created_at >= self._cfg.absolute_timeout_s:
            self._safe_destroy(key)
            return None
        # Idle timeout: destroyed after a quiet period.
        if now - record.last_seen_at >= self._cfg.idle_timeout_s:
            self._safe_destroy(key)
            return None

        # Slide the idle window; persist with a TTL bounded by the absolute cap.
        record.last_seen_at = now
        try:
            self._store.set(key, record, self._remaining_ttl(record, now))
        except Exception:
            return None  # can't persist activity -> fail closed

        return ResolvedSession(id=raw_id, record=record)

    def create_anonymous(
        self,
        data: Optional[dict[str, Any]] = None,
        binding_hash: Optional[str] = None,
    ) -> IssuedSession:
        """Create a fresh anonymous (pre-auth) session, e.g. to hold a CSRF
        token or cart before login."""
        return self._issue(
            SessionRecord(
                user_id=None,
                privilege_level=0,
                created_at=time.time(),
                last_seen_at=time.time(),
                binding_hash=binding_hash,
                data=data or {},
            )
        )

    def login(
        self,
        old_cookie_header: Optional[str],
        user_id: str,
        privilege_level: int = 1,
        data: Optional[dict[str, Any]] = None,
        binding_hash: Optional[str] = None,
    ) -> IssuedSession:
        """Authenticate: bind a user to a session AND rotate the ID.

        SESSION FIXATION PREVENTION (OWASP ASVS): we never "upgrade" an existing
        pre-auth ID to an authenticated one. The old record is destroyed and a
        brand-new ID is minted. Even if an attacker planted a known pre-auth
        cookie in the victim's browser, that ID dies the instant the victim logs
        in and cannot be used to ride the authenticated session.

        Call AFTER credentials (and MFA, if any) are verified upstream.
        """
        old_raw = read_session_cookie(old_cookie_header, self._cfg.cookie_name)
        if old_raw:
            self._safe_destroy(_store_key(old_raw))  # fixation defense

        now = time.time()
        return self._issue(
            SessionRecord(
                user_id=user_id,
                privilege_level=privilege_level,
                created_at=now,
                last_seen_at=now,
                binding_hash=binding_hash,
                data=data or {},
            )
        )

    def rotate(
        self,
        current_raw_id: str,
        mutate: Callable[[SessionRecord], SessionRecord] = lambda r: r,
    ) -> Optional[IssuedSession]:
        """Rotate the session ID while preserving the (updated) record. Use on
        ANY privilege change: step-up auth, role grant, switching to an admin
        context, "remember me" -> full session, etc. Rotating the identifier
        ensures a token captured at a lower privilege cannot be replayed at the
        higher one."""
        old_key = _store_key(current_raw_id)
        try:
            record = self._store.get(old_key)
        except Exception:
            return None
        if record is None:
            return None

        # Copy so a mutate() exception cannot corrupt the live record.
        updated = mutate(
            SessionRecord(
                user_id=record.user_id,
                privilege_level=record.privilege_level,
                created_at=record.created_at,  # preserve original creation time
                last_seen_at=record.last_seen_at,
                binding_hash=record.binding_hash,
                data=dict(record.data),
            )
        )
        self._safe_destroy(old_key)  # old ID must not survive the rotation
        updated.last_seen_at = time.time()
        return self._issue(updated)

    def logout(self, current_raw_id: Optional[str]) -> str:
        """Explicit logout: destroy server-side state and return a clearing
        Set-Cookie value."""
        if current_raw_id:
            self._safe_destroy(_store_key(current_raw_id))
        return clear_session_cookie(self._cfg)

    # -- internals ----------------------------------------------------------

    def _issue(self, record: SessionRecord) -> IssuedSession:
        raw_id = _generate_session_id()
        ttl = self._remaining_ttl(record, time.time())
        # Guard against minting a record already past its absolute cap.
        if ttl <= 0:
            raise ValueError("Refusing to issue a session past its absolute timeout.")
        self._store.set(_store_key(raw_id), record, ttl)
        return IssuedSession(
            id=raw_id,
            set_cookie=serialize_session_cookie(raw_id, self._cfg),
            record=record,
        )

    def _remaining_ttl(self, record: SessionRecord, now: float) -> float:
        # Store TTL = min(idle window, remaining absolute lifetime).
        abs_remaining = record.created_at + self._cfg.absolute_timeout_s - now
        return max(0.0, min(float(self._cfg.idle_timeout_s), abs_remaining))

    def _safe_destroy(self, key: str) -> None:
        try:
            self._store.destroy(key)
        except Exception:
            # A failed destroy must not crash the request path; the store-side
            # TTL still guarantees the record expires (defense-in-depth).
            pass


# ---------------------------------------------------------------------------
# FastAPI integration example (illustrative — adapt to your app).
# ---------------------------------------------------------------------------
#
#   from fastapi import FastAPI, Request, Response, Depends, HTTPException
#
#   app = FastAPI()
#   manager = SessionManager(InMemorySessionStore())  # use Redis in prod
#
#   def current_session(request: Request) -> ResolvedSession:
#       """Deny-by-default dependency: 401 if there is no valid session."""
#       resolved = manager.resolve(request.headers.get("cookie"))
#       if resolved is None or resolved.record.user_id is None:
#           raise HTTPException(status_code=401, detail="Authentication required.")
#       return resolved
#
#   def require_privilege(min_level: int):
#       def dep(s: ResolvedSession = Depends(current_session)) -> ResolvedSession:
#           if s.record.privilege_level < min_level:  # least privilege
#               raise HTTPException(status_code=403, detail="Insufficient privileges.")
#           return s
#       return dep
#
#   @app.post("/login")
#   def login(request: Request, response: Response):
#       # ... verify credentials + MFA FIRST (never trust client input) ...
#       user_id = "verified-user-id"
#       issued = manager.login(request.headers.get("cookie"), user_id, privilege_level=1)
#       response.headers["Set-Cookie"] = issued.set_cookie
#       return {"ok": True}
#
#   @app.post("/elevate")
#   def elevate(request: Request, response: Response,
#               s: ResolvedSession = Depends(current_session)):
#       # ... re-verify a second factor before elevating ...
#       def bump(r: SessionRecord) -> SessionRecord:
#           r.privilege_level = 2
#           return r
#       issued = manager.rotate(s.id, bump)  # rotation on privilege change
#       if issued is None:
#           raise HTTPException(status_code=401, detail="Session expired.")
#       response.headers["Set-Cookie"] = issued.set_cookie
#       return {"ok": True}
#
#   @app.get("/admin")
#   def admin(s: ResolvedSession = Depends(require_privilege(2))):
#       return {"hello": s.record.user_id}
#
#   @app.post("/logout")
#   def logout(request: Request, response: Response):
#       raw = manager.get_cookie_value(request.headers.get("cookie"))
#       response.headers["Set-Cookie"] = manager.logout(raw)
#       return {"ok": True}
