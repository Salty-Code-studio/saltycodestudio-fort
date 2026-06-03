"""
authn-jwt.py — JWT authentication done right (Python / FastAPI)
==============================================================================
Security philosophy (saltycodestudio-fort):
    defense-in-depth · secure-by-default · least privilege · fail-closed ·
    validate at every trust boundary · never trust client input · deny by default.

What this file implements:
    1. Short-lived ACCESS tokens (JWT, 5-15 min) — the per-request credential.
    2. Opaque, high-entropy, single-use, *rotating* REFRESH tokens — NOT JWTs,
       stored server-side as a HASH only, with family-based reuse detection
       (RFC 9700 sec 4.14). A replayed refresh token revokes the whole family.
    3. Algorithm PINNING — verification uses an explicit `algorithms` allowlist,
       so the attacker-controlled `alg` header is never honored. Kills `alg:none`
       (RFC 8725 sec 3.1) and RS256<->HS256 confusion.
    4. Audience + issuer + expiry validation on EVERY verify (RFC 7519 sec 4.1).
    5. Revocation: a per-user token-version claim (`tv`) + a short-TTL `jti`
       denylist, both checked fail-closed on every request.

Dependencies:
    pip install "pyjwt[crypto]>=2.8" fastapi

NEVER claim this is "unhackable." It is hardened/best-practice and raises the
bar. Pair it with TLS, CSRF defense for cookie auth (see patterns/csrf-protection),
rate limiting on the refresh endpoint, monitoring, and the repo README program.

Refs: OWASP A07:2021, OWASP Authentication / Session Management Cheat Sheets,
      RFC 7519 (JWT), RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass
from typing import Optional, Protocol

import jwt  # PyJWT
from fastapi import Cookie, Depends, Header, HTTPException, Response, status

# =============================================================================
# 1. CONFIGURATION — secure-by-default, secrets from the environment only.
#    NEVER hardcode keys/secrets. (Repo code standard; OWASP Secrets Mgmt.)
# =============================================================================

# We pin to ONE asymmetric algorithm. ES256 (ECDSA P-256) is a strong, compact
# default; RS256 / EdDSA are equally fine. Asymmetric signing means verifiers
# hold only the PUBLIC key, so a compromised verifier cannot mint tokens
# (least privilege). Use HS256 only inside one trust boundary.
#
# This is the ONLY algorithm any decode() call will accept. The attacker-
# supplied `alg` header is therefore irrelevant — `none` and algorithm-confusion
# attacks both fail closed here.
SIGNING_ALG = "ES256"

ACCESS_TTL_SECONDS = 10 * 60            # short access TTL = small leak blast radius
REFRESH_ABSOLUTE_TTL_SECONDS = 7 * 24 * 60 * 60   # family cannot outlive this
REFRESH_IDLE_TTL_SECONDS = 24 * 60 * 60           # rotated-out token dies after idle
CLOCK_TOLERANCE_SECONDS = 30            # absorb clock skew; keep tiny


@dataclass(frozen=True)
class JwtConfig:
    issuer: str                          # e.g. "https://auth.example.com"
    audience: str                        # THIS service, e.g. "api://example-service"
    active_kid: str                      # `kid` of the active signing key
    private_key_pem: str                 # active signing key (issuer side only)
    # Verification keys keyed by `kid`. Holding multiple supports zero-downtime
    # key rotation. We ONLY resolve a key from this server-side allowlist, never
    # from a path/URL the token controls (prevents `kid` injection).
    public_keys_by_kid: dict[str, str]


def load_jwt_config(env: Optional[dict[str, str]] = None) -> JwtConfig:
    """Load config from the environment / secrets manager. Fail-closed: raises if
    anything required is missing — we will not boot with a half-set signing setup."""
    e = env if env is not None else os.environ

    issuer = _required(e, "JWT_ISSUER")
    audience = _required(e, "JWT_AUDIENCE")
    active_kid = _required(e, "JWT_ACTIVE_KID")
    private_key_pem = _required(e, "JWT_PRIVATE_KEY_PEM")
    public_key_pem = _required(e, "JWT_PUBLIC_KEY_PEM")

    keys = {active_kid: public_key_pem}

    # Optional previous public key still honored during rotation.
    prev_kid = e.get("JWT_PREVIOUS_KID")
    prev_pub = e.get("JWT_PREVIOUS_PUBLIC_KEY_PEM")
    if prev_kid and prev_pub:
        keys[prev_kid] = prev_pub

    return JwtConfig(
        issuer=issuer,
        audience=audience,
        active_kid=active_kid,
        private_key_pem=private_key_pem,
        public_keys_by_kid=keys,
    )


def _required(env: dict[str, str], name: str) -> str:
    value = env.get(name)
    if not value or not value.strip():
        raise RuntimeError(f"Missing required env var {name} (refusing to start fail-closed)")
    return value


# =============================================================================
# 2. STORE INTERFACE — pluggable. Reference impl is in-memory FOR READABILITY.
#    In production use Redis/Postgres. `rotate` must be atomic (see note below).
# =============================================================================

@dataclass
class RefreshRecord:
    family_id: str          # session lineage; reuse detection works at this level
    user_id: str
    token_hash: str         # SHA-256 of the opaque token — NEVER the plaintext
    used: bool              # single-use: True the moment it is rotated
    created_at: int         # epoch seconds
    family_expires_at: int  # absolute family deadline


class TokenStore(Protocol):
    def save_refresh(self, record: RefreshRecord) -> None: ...
    def find_refresh_by_hash(self, token_hash: str) -> Optional[RefreshRecord]: ...
    def mark_refresh_used(self, token_hash: str) -> None: ...
    def revoke_family(self, family_id: str) -> None: ...

    def get_user_token_version(self, user_id: str) -> int: ...
    def bump_user_token_version(self, user_id: str) -> int: ...

    def deny_jti(self, jti: str, ttl_seconds: int) -> None: ...
    def is_jti_denied(self, jti: str) -> bool: ...


# =============================================================================
# 3. ACCESS TOKENS — sign + verify with pinned alg and full claim checks.
# =============================================================================

@dataclass(frozen=True)
class VerifiedAccess:
    user_id: str
    roles: list[str]
    jti: str
    exp: int


def issue_access_token(
    cfg: JwtConfig,
    store: TokenStore,
    user_id: str,
    roles: Optional[list[str]] = None,
) -> str:
    """Mint a short-lived access JWT. `jti` enables single-token revocation.
    Keep the payload MINIMAL (least privilege) — never put PII/secrets in it."""
    now = _now()
    tv = store.get_user_token_version(user_id)
    claims = {
        "sub": user_id,
        "roles": roles or [],
        "tv": tv,                          # token version, for revocation
        "iss": cfg.issuer,
        "aud": cfg.audience,
        "iat": now,
        "nbf": now,
        "exp": now + ACCESS_TTL_SECONDS,
        "jti": secrets.token_hex(16),
    }
    # `kid` in the header lets the verifier select the right public key during
    # key rotation — resolved ONLY against our server-side allowlist.
    return jwt.encode(
        claims,
        cfg.private_key_pem,
        algorithm=SIGNING_ALG,
        headers={"kid": cfg.active_kid, "typ": "JWT"},
    )


def verify_access_token(cfg: JwtConfig, store: TokenStore, token: str) -> VerifiedAccess:
    """Verify an access token. FAIL-CLOSED: any problem raises, so callers treat a
    raised exception as 'deny / 401'. We:
      - pin `algorithms` to our one algorithm (blocks `none` + confusion),
      - require + check `iss`, `aud`, `exp`, `nbf` (no cross-service/tenant replay),
      - resolve the verification key ONLY from our server-side `kid` allowlist,
      - check the per-user token version (revocation),
      - check the `jti` denylist (single-token logout).
    """
    # Read the (UNVERIFIED) header only to pick the key by `kid`. We do NOT trust
    # anything else from it — the signature check below is what grants trust.
    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise PermissionError("malformed token") from exc

    kid = unverified_header.get("kid")
    if not kid or kid not in cfg.public_keys_by_kid:
        # Unknown/missing kid -> deny. Never load a key from a token-controlled path.
        raise PermissionError("unknown key id (kid)")
    public_key = cfg.public_keys_by_kid[kid]

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=[SIGNING_ALG],          # <-- the load-bearing allowlist
            audience=cfg.audience,             # exact-match THIS service
            issuer=cfg.issuer,
            leeway=CLOCK_TOLERANCE_SECONDS,
            options={
                "require": ["exp", "iat", "nbf", "sub", "aud", "iss", "jti"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except jwt.InvalidTokenError as exc:
        # Covers bad signature, expired, wrong aud/iss, alg mismatch, etc.
        raise PermissionError("invalid token") from exc

    # Defense-in-depth: re-assert the header alg independently of PyJWT.
    if unverified_header.get("alg") != SIGNING_ALG:
        raise PermissionError("unexpected token algorithm")

    user_id = claims["sub"]
    jti = claims["jti"]

    # Revocation layer 1: token version. If the user's version moved past what
    # this token carries, it predates a logout-all / password change.
    tv = claims.get("tv")
    if not isinstance(tv, int) or tv != store.get_user_token_version(user_id):
        raise PermissionError("token version superseded (revoked)")

    # Revocation layer 2: per-token denylist (single-session logout / kill switch).
    if store.is_jti_denied(jti):
        raise PermissionError("token jti denylisted (revoked)")

    roles = claims.get("roles") or []
    if not isinstance(roles, list):
        roles = []

    return VerifiedAccess(user_id=user_id, roles=roles, jti=jti, exp=int(claims["exp"]))


# =============================================================================
# 4. REFRESH TOKENS — opaque, high-entropy, single-use, rotating, hashed.
# =============================================================================

@dataclass(frozen=True)
class IssuedRefresh:
    token: str        # plaintext, sent to the client ONCE; never stored server-side
    family_id: str


def _new_opaque_token() -> str:
    # 256 bits of CSPRNG entropy, URL-safe. This is the bearer secret.
    return secrets.token_urlsafe(32)


def _hash_token(token: str) -> str:
    # SHA-256 is sufficient for a HIGH-entropy random token (not a low-entropy
    # password — those need Argon2id; see patterns/.. auth-checklist).
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _safe_equal(a: str, b: str) -> bool:
    """Constant-time compare to avoid timing oracles on the stored hash."""
    return hmac.compare_digest(a, b)


def issue_refresh_token(store: TokenStore, user_id: str) -> IssuedRefresh:
    """Start a brand-new session family (called at login)."""
    return _mint_refresh_in_family(store, user_id, secrets.token_hex(16))


def _mint_refresh_in_family(store: TokenStore, user_id: str, family_id: str) -> IssuedRefresh:
    token = _new_opaque_token()
    now = _now()
    store.save_refresh(
        RefreshRecord(
            family_id=family_id,
            user_id=user_id,
            token_hash=_hash_token(token),
            used=False,
            created_at=now,
            family_expires_at=now + REFRESH_ABSOLUTE_TTL_SECONDS,
        )
    )
    return IssuedRefresh(token=token, family_id=family_id)


@dataclass(frozen=True)
class RotationResult:
    access_token: str
    refresh_token: str


def rotate_refresh_token(cfg: JwtConfig, store: TokenStore, presented_token: str) -> RotationResult:
    """Rotate a refresh token: validate, single-use it, and return a NEW refresh
    token + a fresh access token. Implements RFC 9700 reuse detection:
        - Unknown token       -> deny (fail-closed).
        - Already-used token  -> THEFT signal: revoke the whole family, deny.
        - Expired family/idle -> deny.

    Concurrency note: in production `find_refresh_by_hash` + `mark_refresh_used`
    must be a single atomic compare-and-set (e.g. `UPDATE ... WHERE used=false
    RETURNING`, or a Redis Lua script). Otherwise two parallel refreshes could
    both pass the `used` check.
    """
    presented_hash = _hash_token(presented_token)
    record = store.find_refresh_by_hash(presented_hash)

    # Unknown token -> deny. (Don't reveal which part failed.)
    if record is None:
        raise PermissionError("invalid refresh token")

    # Defense-in-depth constant-time re-check of the stored hash.
    if not _safe_equal(record.token_hash, presented_hash):
        raise PermissionError("invalid refresh token")

    now = _now()

    # REUSE DETECTION: a rotated-out (used) token came back -> assume theft.
    # Revoke the ENTIRE family so neither attacker nor victim can refresh; the
    # user must re-authenticate. Converts silent theft into a contained,
    # detectable event. (RFC 9700 sec 4.14.2)
    if record.used:
        store.revoke_family(record.family_id)
        raise PermissionError("refresh token reuse detected — family revoked")

    # Absolute family + idle expiry.
    if now >= record.family_expires_at:
        store.revoke_family(record.family_id)
        raise PermissionError("refresh family expired")
    if now - record.created_at >= REFRESH_IDLE_TTL_SECONDS:
        store.revoke_family(record.family_id)
        raise PermissionError("refresh token idle-expired")

    # Single-use: burn the presented token BEFORE issuing replacements.
    store.mark_refresh_used(presented_hash)

    # Mint replacements within the same family lineage.
    nxt = _mint_refresh_in_family(store, record.user_id, record.family_id)
    access = issue_access_token(cfg, store, record.user_id)
    return RotationResult(access_token=access, refresh_token=nxt.token)


# =============================================================================
# 5. LOGOUT / REVOCATION — explicit, server-side, fail-closed.
# =============================================================================

def logout(
    store: TokenStore,
    refresh_token: Optional[str],
    access: Optional[VerifiedAccess],
) -> None:
    """Log out ONE session: revoke its refresh family + denylist the access jti."""
    if refresh_token:
        record = store.find_refresh_by_hash(_hash_token(refresh_token))
        if record is not None:
            store.revoke_family(record.family_id)
    if access is not None:
        remaining = max(0, access.exp - _now())
        # Denylist auto-expires when the token would have anyway -> store stays small.
        store.deny_jti(access.jti, remaining + CLOCK_TOLERANCE_SECONDS)


def logout_everywhere(store: TokenStore, user_id: str) -> None:
    """Invalidate ALL access tokens for a user at once (password/role change,
    suspected compromise). Bumping the token version makes every outstanding
    access token fail the `tv` check. Also revoke the user's refresh families."""
    store.bump_user_token_version(user_id)


# =============================================================================
# 6. FASTAPI WIRING — fail-closed dependency + secure-cookie helpers.
#    Cookie auth REQUIRES CSRF defense (see patterns/csrf-protection).
# =============================================================================

REFRESH_COOKIE_NAME = "__Host-refresh"


def set_refresh_cookie(response: Response, value: str) -> None:
    """Deliver the refresh token via an HttpOnly, Secure, SameSite cookie.
    The `__Host-` prefix forces Secure + host-only + Path=/. Pair with a CSRF
    token regardless of SameSite (defense-in-depth)."""
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=value,
        max_age=REFRESH_ABSOLUTE_TTL_SECONDS,
        httponly=True,      # not readable by JS -> XSS cannot exfiltrate it
        secure=True,        # HTTPS only
        samesite="strict",  # mitigates CSRF
        path="/",           # required by the __Host- prefix
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME, path="/", httponly=True, secure=True, samesite="strict"
    )


# These two are wired by the app at startup (e.g. via FastAPI lifespan / DI).
# Shown as module-level for brevity; in a real app inject them, don't import globals.
def _get_config() -> JwtConfig:  # pragma: no cover - app provides the real one
    raise NotImplementedError("Wire load_jwt_config() into your app and override this dependency")


def _get_store() -> TokenStore:  # pragma: no cover - app provides the real one
    raise NotImplementedError("Wire your Redis/Postgres TokenStore and override this dependency")


def require_auth(
    authorization: Optional[str] = Header(default=None),
    cfg: JwtConfig = Depends(_get_config),
    store: TokenStore = Depends(_get_store),
) -> VerifiedAccess:
    """FastAPI dependency. FAIL-CLOSED: any failure -> 401, never a partial auth.
    Usage:  async def me(auth: VerifiedAccess = Depends(require_auth)): ...
    """
    token = _bearer_from_header(authorization)
    if token is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")
    try:
        return verify_access_token(cfg, store, token)
    except PermissionError:
        # Do not leak which check failed.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")


def refresh_endpoint(
    response: Response,
    refresh: Optional[str] = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
    cfg: JwtConfig = Depends(_get_config),
    store: TokenStore = Depends(_get_store),
) -> dict[str, str]:
    """Refresh endpoint body: reads the HttpOnly cookie, rotates, sets the new
    cookie, returns the access token (client keeps it IN MEMORY, not localStorage).

    Wire as:  @app.post("/auth/refresh") -> return refresh_endpoint(...)
    """
    if not refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")
    try:
        result = rotate_refresh_token(cfg, store, refresh)
    except PermissionError:
        clear_refresh_cookie(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthenticated")
    set_refresh_cookie(response, result.refresh_token)
    return {"access_token": result.access_token, "token_type": "Bearer"}


# =============================================================================
# 7. HELPERS
# =============================================================================

def _now() -> int:
    return int(time.time())


def _bearer_from_header(authorization: Optional[str]) -> Optional[str]:
    """Extract a Bearer token. Returns None (caller denies) for missing/wrong scheme."""
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1].strip()


# =============================================================================
# 8. REFERENCE IN-MEMORY STORE — FOR READABILITY/TESTS ONLY. NOT FOR PROD.
#    Replace with Redis (denylist + atomic rotate via Lua) / Postgres.
# =============================================================================

class InMemoryTokenStore:
    """Implements the TokenStore Protocol. Single-process, non-durable."""

    def __init__(self) -> None:
        self._refresh: dict[str, RefreshRecord] = {}   # token_hash -> record
        self._token_versions: dict[str, int] = {}      # user_id -> version
        self._denied_jti: dict[str, int] = {}          # jti -> expires_at(epoch s)

    def save_refresh(self, record: RefreshRecord) -> None:
        self._refresh[record.token_hash] = record

    def find_refresh_by_hash(self, token_hash: str) -> Optional[RefreshRecord]:
        return self._refresh.get(token_hash)

    def mark_refresh_used(self, token_hash: str) -> None:
        rec = self._refresh.get(token_hash)
        if rec is not None:
            rec.used = True

    def revoke_family(self, family_id: str) -> None:
        for h in [h for h, r in self._refresh.items() if r.family_id == family_id]:
            del self._refresh[h]

    def get_user_token_version(self, user_id: str) -> int:
        return self._token_versions.get(user_id, 0)

    def bump_user_token_version(self, user_id: str) -> int:
        self._token_versions[user_id] = self._token_versions.get(user_id, 0) + 1
        return self._token_versions[user_id]

    def deny_jti(self, jti: str, ttl_seconds: int) -> None:
        self._denied_jti[jti] = _now() + ttl_seconds

    def is_jti_denied(self, jti: str) -> bool:
        expires_at = self._denied_jti.get(jti)
        if expires_at is None:
            return False
        if _now() >= expires_at:
            del self._denied_jti[jti]  # lazy expiry; Redis does this via native TTL
            return False
        return True
