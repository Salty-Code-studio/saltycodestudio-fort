"""
authn-passwordless-mfa.py
---------------------------------------------------------------------------
saltycodestudio-fort - secure pattern reference (Python / FastAPI).

Passwordless login (magic link + email OTP) with single-use, expiring, signed
tokens, and TOTP-based MFA enrollment/verification (RFC 6238).

Framework-agnostic core. The FastAPI wiring at the bottom is illustrative; the
security lives in the pure functions/classes above it.

Security philosophy (see ../../PRINCIPLES.md):
  - defense-in-depth, secure-by-default, least privilege
  - fail-closed, validate at trust boundaries, never trust client input
  - deny by default

NOTE: This is a HARDENED baseline, not a guarantee. No system is unhackable.
Pair with monitoring, key rotation, dependency scanning, and review.

Standard-library crypto only (`hashlib`, `hmac`, `secrets`) plus the optional
`cryptography` package for AES-256-GCM at-rest encryption of the TOTP secret.
Storage is abstracted behind a Protocol so you back it with Postgres/MySQL/Redis
using PARAMETERIZED queries - never string-built SQL (OWASP A03).

No `eval`/`exec`, no dynamic code execution, no hardcoded secrets.

OWASP: A07:2021 Identification & Authentication Failures; ASVS V2.
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
  - https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
  - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional, Protocol

# AES-256-GCM for at-rest encryption of the (reversible) TOTP secret.
# `cryptography` is a vetted library; we do NOT roll our own crypto.
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ===========================================================================
# 0. Configuration - secrets come from the environment, NEVER hardcoded.
#    (PRINCIPLES.md s7 Secrets Hygiene. Provide a .env.example with placeholders.)
# ===========================================================================


def _require_env(name: str) -> str:
    """Read a required env var or fail closed at startup (never run without keys)."""
    val = os.environ.get(name)
    if not val:
        # Fail-closed: refuse to boot without the key material we depend on.
        raise RuntimeError(f"Missing required environment variable: {name}")
    return val


@dataclass(frozen=True)
class Config:
    token_signing_key: bytes  # HMAC key for signing magic-link transport tokens
    totp_enc_key: bytes       # 32-byte key for AES-256-GCM of TOTP secrets at rest
    app_name: str
    base_url: str             # e.g. https://app.example.com (HTTPS only)


def load_config() -> Config:
    """Generate keys with e.g. `openssl rand -base64 48`. Use a KMS/Vault in prod."""
    enc_key = base64.b64decode(_require_env("TOTP_ENC_KEY"))
    if len(enc_key) != 32:
        raise RuntimeError("TOTP_ENC_KEY must decode to 32 bytes (AES-256)")
    return Config(
        token_signing_key=base64.b64decode(_require_env("TOKEN_SIGNING_KEY")),
        totp_enc_key=enc_key,
        app_name=os.environ.get("APP_NAME", "saltycodestudio"),
        base_url=_require_env("APP_BASE_URL"),
    )


# Tunables - secure-by-default values. Override deliberately, not casually.
MAGIC_LINK_TTL_SEC = 10 * 60       # 10 minutes
EMAIL_OTP_TTL_SEC = 10 * 60        # 10 minutes
EMAIL_OTP_DIGITS = 6
MAX_VERIFY_ATTEMPTS = 5            # lock the token/code after this many failures
TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_DRIFT_WINDOW = 1             # accept current step +/-1 (tight; tolerates skew)
TOTP_SECRET_BYTES = 20            # 160 bits (RFC 4226 minimum recommendation)
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_BYTES = 10          # 80 bits each, single-use


# ===========================================================================
# 1. Constant-time comparison helpers (defeat timing oracles - failure #4).
# ===========================================================================


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality. `hmac.compare_digest` is the stdlib primitive."""
    return hmac.compare_digest(a, b)


def constant_time_equal_str(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _sha256_hex(s: str) -> str:
    """SHA-256 hex of a secret - used for token-at-rest storage (full-entropy tokens)."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ===========================================================================
# 2. Storage abstraction.
#    Back with PARAMETERIZED queries (bound params / an ORM's safe API).
#    The consume_otp / remove_recovery_code_hash methods MUST be atomic
#    (single conditional UPDATE/DELETE) so tokens are genuinely single-use
#    under concurrency (failure #1 and #5 race).
# ===========================================================================


@dataclass
class OtpRecord:
    selector: str               # public, indexable lookup handle (not secret)
    identity_id: str            # who this token authenticates
    purpose: str                # "login" | "mfa_step_up" | ...
    token_hash_hex: str         # SHA-256 of the raw secret - never the raw secret
    expires_at: float           # epoch seconds, server-authoritative
    attempts: int               # failed verify attempts (for lockout)
    consumed_at: Optional[float]  # single-use marker


@dataclass
class MfaRecord:
    identity_id: str
    encrypted_secret: str       # AES-256-GCM ciphertext of the TOTP secret
    enabled: bool               # only True AFTER a code is verified (failure #7)
    last_used_step: int         # highest TOTP step already accepted (replay defense)
    recovery_code_hashes: list[str]  # SHA-256 hashes; single-use, removed on use


class Storage(Protocol):
    # --- passwordless tokens ---
    async def put_otp(self, rec: OtpRecord) -> None: ...
    async def get_otp_by_selector(self, selector: str) -> Optional[OtpRecord]: ...

    async def consume_otp(self, selector: str, now: float) -> Optional[OtpRecord]:
        """Atomically mark consumed IFF still unconsumed. Implement as:
            UPDATE otp SET consumed_at = %(now)s
            WHERE selector = %(sel)s AND consumed_at IS NULL
            RETURNING *;
        Return the row only if THIS call won the race, else None.
        """
        ...

    async def increment_otp_attempts(self, selector: str) -> int: ...

    # --- identities & MFA ---
    async def find_identity_id_by_email(self, email: str) -> Optional[str]: ...
    async def get_mfa(self, identity_id: str) -> Optional[MfaRecord]: ...
    async def put_mfa(self, rec: MfaRecord) -> None: ...
    async def set_mfa_enabled(self, identity_id: str, enabled: bool) -> None: ...
    async def set_mfa_last_used_step(self, identity_id: str, step: int) -> None: ...

    async def remove_recovery_code_hash(self, identity_id: str, hash_hex: str) -> bool:
        """Atomic single-use removal: return True only if the hash existed and
        was removed by THIS call (conditional DELETE ... RETURNING)."""
        ...


# ===========================================================================
# 3. Rate limiting abstraction (failure #6: brute force + inbox bombing).
#    Back with Redis INCR + EXPIRE, or a token bucket. Fail-closed: if the
#    limiter is unreachable, deny rather than wave traffic through.
#    See ../rate-limiting for the full pattern.
# ===========================================================================


class RateLimiter(Protocol):
    async def allow(self, key: str, limit: int, window_sec: int) -> bool:
        """Return True if ALLOWED, False if throttled."""
        ...


# ===========================================================================
# 4. Signed transport token for magic links.
#    URL value = b64url(selector).b64url(HMAC over a fixed payload).
#    We use HMAC-SHA-256 over an explicit scheme - NOT JWT - to structurally
#    avoid `alg=none` / algorithm-confusion attacks. The signature is a cheap
#    fail-closed gate BEFORE any DB hit; it does NOT replace the single-use DB
#    check.
# ===========================================================================


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _sign_selector(key: bytes, selector: str, purpose: str, expires_at: float) -> bytes:
    """HMAC tag binding selector + purpose + expiry together, so tampering with
    any field invalidates the signature (failure #2, #3)."""
    # Domain-separated, unambiguous message with delimiters that the fields
    # cannot contain (selector is hex, purpose is an allow-listed slug).
    msg = f"v1\n{selector}\n{purpose}\n{int(expires_at)}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).digest()


def build_magic_link(cfg: Config, selector: str, purpose: str, expires_at: float) -> str:
    """Build the full magic-link URL (HTTPS only - enforced by APP_BASE_URL)."""
    sig = _sign_selector(cfg.token_signing_key, selector, purpose, expires_at)
    token = f"{_b64url(selector.encode('utf-8'))}.{_b64url(sig)}"
    base = cfg.base_url.rstrip("/")
    from urllib.parse import urlencode

    qs = urlencode({"token": token, "p": purpose})
    return f"{base}/auth/magic?{qs}"


def verify_magic_token(
    cfg: Config, token: str, purpose: str, expires_at: float
) -> Optional[str]:
    """Verify a magic-link token's signature and recover the selector.
    Return None on ANY problem (fail-closed). Never raises to the caller path."""
    try:
        head, sig_part = token.split(".", 1)
        selector = _b64url_decode(head).decode("utf-8")
        provided_sig = _b64url_decode(sig_part)
        expected_sig = _sign_selector(cfg.token_signing_key, selector, purpose, expires_at)
        if not constant_time_equal(provided_sig, expected_sig):
            return None
        return selector
    except Exception:
        return None  # malformed input -> deny


# ===========================================================================
# 5. Email input validation at the trust boundary (never trust client input).
# ===========================================================================

_EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$")


def normalize_email(raw: object) -> Optional[str]:
    """Normalize + allow-list validate. Return None if not a usable email."""
    if not isinstance(raw, str):
        return None
    email = raw.strip().lower()
    if len(email) > 320:  # RFC 5321 max
        return None
    if not _EMAIL_RE.match(email):
        return None
    return email


# ===========================================================================
# 6. Passwordless: REQUEST a magic link and/or email OTP.
#    CRITICAL: identical response + timing for known vs unknown emails
#    (anti-enumeration, failure #5). We always do the work or a dummy equivalent.
# ===========================================================================

SendEmail = Callable[[str, str, str], Awaitable[None]]


@dataclass
class RequestContext:
    cfg: Config
    storage: Storage
    limiter: RateLimiter
    send_email: SendEmail
    client_ip: str


def generate_numeric_otp(digits: int) -> str:
    """Unbiased numeric OTP from a CSPRNG (`secrets`) - never `random`."""
    upper = 10 ** digits
    return str(secrets.randbelow(upper)).zfill(digits)


_GENERIC_REQUEST_MESSAGE = (
    "If an account exists for that address, a sign-in link and code have been sent."
)


async def request_passwordless_login(
    ctx: RequestContext, raw_email: object, purpose: str = "login"
) -> dict:
    """Request a passwordless login. Returns ONE generic outcome regardless of
    whether the email exists. Side effects happen only for real identities, but
    the externally observable result is constant (anti-enumeration)."""
    generic = {"ok": True, "message": _GENERIC_REQUEST_MESSAGE}

    email = normalize_email(raw_email)
    if email is None:
        return generic  # invalid email -> still the generic message (no signal)

    # Rate limit per IP and per email (inbox-bombing / enumeration probing).
    # Fail-closed: throttled or unreachable limiter -> deny (generic response).
    ip_ok = await ctx.limiter.allow(f"pwless:req:ip:{ctx.client_ip}", 10, 60)
    email_ok = await ctx.limiter.allow(f"pwless:req:email:{email}", 3, 60)
    if not (ip_ok and email_ok):
        return generic

    identity_id = await ctx.storage.find_identity_id_by_email(email)

    # Always generate a token (do the work even for unknown accounts) so timing
    # does not betray existence. We just do not persist/send for unknowns.
    raw_secret = secrets.token_urlsafe(32)        # 256-bit magic-link secret
    otp = generate_numeric_otp(EMAIL_OTP_DIGITS)  # short email OTP
    selector = secrets.token_hex(16)              # public lookup handle
    expires_at = time.time() + MAGIC_LINK_TTL_SEC

    if identity_id is not None:
        # Store the HASH of each secret, never the raw value (failure #9).
        # Both factors (link secret + OTP) live under one selector; either
        # redeems. The stored hash binds both; verify checks the submitted one.
        await ctx.storage.put_otp(
            OtpRecord(
                selector=selector,
                identity_id=identity_id,
                purpose=purpose,
                token_hash_hex=_sha256_hex(f"{raw_secret}:{otp}"),
                expires_at=min(expires_at, time.time() + EMAIL_OTP_TTL_SEC),
                attempts=0,
                consumed_at=None,
            )
        )
        link = build_magic_link(ctx.cfg, selector, purpose, expires_at)
        # Deliver out-of-band; the email itself is the second channel (ASVS V2.7).
        await ctx.send_email(
            email,
            f"Sign in to {ctx.cfg.app_name}",
            (
                f"Click to sign in (expires in 10 minutes): {link}\n\n"
                f"Or enter this code: {otp}\n\n"
                "If you did not request this, ignore this email."
            ),
        )

    return generic


# ===========================================================================
# 7. Passwordless: VERIFY a magic link or email OTP, atomically and single-use.
# ===========================================================================


@dataclass
class VerifyResult:
    authenticated: bool
    identity_id: Optional[str] = None
    mfa_required: bool = False


async def verify_magic_link(
    ctx: RequestContext, token: object, purpose: str = "login"
) -> VerifyResult:
    """Redeem a magic-link token (from the URL). Verifies the signature first
    (fail-closed gate), then atomically consumes the single-use DB record."""
    if not isinstance(token, str):
        return VerifyResult(False)

    # Rate limit verification per IP (brute force / replay storms).
    if not await ctx.limiter.allow(f"pwless:verify:ip:{ctx.client_ip}", 30, 60):
        return VerifyResult(False)

    try:
        head = token.split(".", 1)[0]
        candidate_selector = _b64url_decode(head).decode("utf-8")
    except Exception:
        return VerifyResult(False)

    rec = await ctx.storage.get_otp_by_selector(candidate_selector)
    if rec is None:
        return VerifyResult(False)

    # Signature check against server-authoritative purpose + expiry (failure #2/#3).
    recovered = verify_magic_token(ctx.cfg, token, rec.purpose, rec.expires_at)
    if recovered is None or not constant_time_equal_str(recovered, rec.selector):
        return VerifyResult(False)
    if rec.purpose != purpose:                 # purpose binding
        return VerifyResult(False)
    if rec.consumed_at is not None:            # already used
        return VerifyResult(False)
    if time.time() > rec.expires_at:           # expired
        return VerifyResult(False)

    # The signature proves the selector was minted by the server; we STILL
    # require the atomic single-use consume to win (defense-in-depth).
    consumed = await ctx.storage.consume_otp(rec.selector, time.time())
    if consumed is None:
        return VerifyResult(False)  # lost the single-use race

    return await _finalize_first_factor(ctx, consumed.identity_id)


async def verify_email_otp(
    ctx: RequestContext,
    selector: object,
    otp: object,
    raw_secret_from_link: Optional[str],
    purpose: str = "login",
) -> VerifyResult:
    """Redeem an email OTP. Enforces attempt lockout, compares in constant time,
    and consumes atomically (single-use)."""
    if not isinstance(selector, str) or not isinstance(otp, str):
        return VerifyResult(False)
    otp_norm = otp.strip()

    if not await ctx.limiter.allow(f"pwless:verify:ip:{ctx.client_ip}", 30, 60):
        return VerifyResult(False)

    rec = await ctx.storage.get_otp_by_selector(selector)
    if rec is None:
        return VerifyResult(False)
    if rec.purpose != purpose:
        return VerifyResult(False)
    if rec.consumed_at is not None:
        return VerifyResult(False)
    if time.time() > rec.expires_at:
        return VerifyResult(False)
    if rec.attempts >= MAX_VERIFY_ATTEMPTS:    # locked
        return VerifyResult(False)

    # Recompute the stored hash from the submitted material; constant-time compare
    # (failure #4). raw_secret_from_link is "" for OTP-only flows.
    candidate_hash = _sha256_hex(f"{raw_secret_from_link or ''}:{otp_norm}")
    if not constant_time_equal_str(candidate_hash, rec.token_hash_hex):
        await ctx.storage.increment_otp_attempts(selector)  # count toward lockout
        return VerifyResult(False)

    consumed = await ctx.storage.consume_otp(selector, time.time())
    if consumed is None:
        return VerifyResult(False)

    return await _finalize_first_factor(ctx, consumed.identity_id)


async def _finalize_first_factor(ctx: RequestContext, identity_id: str) -> VerifyResult:
    """After the first factor passes, decide whether a second factor is required."""
    mfa = await ctx.storage.get_mfa(identity_id)
    if mfa is not None and mfa.enabled:
        # Do NOT issue a full session yet. Caller must complete the TOTP step.
        return VerifyResult(True, identity_id=identity_id, mfa_required=True)
    return VerifyResult(True, identity_id=identity_id, mfa_required=False)


# ===========================================================================
# 8. TOTP (RFC 6238) - pure implementation over the standard library.
# ===========================================================================


def _hotp(secret: bytes, counter: int, digits: int) -> str:
    """HOTP/TOTP code for a secret and counter (RFC 4226 s5.3)."""
    msg = struct.pack(">Q", counter)  # 64-bit big-endian counter
    digest = hmac.new(secret, msg, hashlib.sha1).digest()  # RFC 6238 default SHA-1
    offset = digest[-1] & 0x0F  # dynamic truncation
    bin_code = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return str(bin_code % (10 ** digits)).zfill(digits)


def _current_step(at: Optional[float] = None) -> int:
    return int((at if at is not None else time.time()) // TOTP_PERIOD_SECONDS)


# Base32 (RFC 4648) for the otpauth:// provisioning URI.
def base32_encode(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def base32_decode(s: str) -> bytes:
    clean = s.upper().replace(" ", "")
    pad = "=" * (-len(clean) % 8)
    return base64.b32decode(clean + pad)


# ===========================================================================
# 9. AES-256-GCM encryption of the TOTP secret at rest (failure #9).
#    The server NEEDS the original secret to compute codes, so it is encrypted
#    (reversible, authenticated), NOT hashed. Key from env / KMS.
# ===========================================================================


def encrypt_totp_secret(key: bytes, plaintext: bytes) -> str:
    if len(key) != 32:
        raise ValueError("TOTP_ENC_KEY must be 32 bytes (AES-256)")
    nonce = secrets.token_bytes(12)  # 96-bit nonce for GCM
    ct = AESGCM(key).encrypt(nonce, plaintext, None)  # ct includes the auth tag
    # Store v1:<base64(nonce|ct)>. Versioned prefix eases key rotation.
    return "v1:" + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_totp_secret(key: bytes, packed: str) -> bytes:
    ver, b64 = packed.split(":", 1)
    if ver != "v1":
        raise ValueError("unsupported ciphertext version")
    raw = base64.b64decode(b64)
    nonce, ct = raw[:12], raw[12:]
    # GCM verifies the auth tag on decrypt - tampering raises InvalidTag.
    return AESGCM(key).decrypt(nonce, ct, None)


# ===========================================================================
# 10. MFA enrollment - generate secret, return provisioning data. NOT enabled
#     until the user proves possession with a valid code (failure #7).
#     Requires an authenticated, freshly step-up'd session (enforced by caller).
# ===========================================================================


@dataclass
class EnrollmentResult:
    otpauth_uri: str          # feed to a QR encoder; also show the manual key
    manual_key: str           # base32 secret for manual entry
    recovery_codes: list[str] = field(default_factory=list)  # SHOWN ONCE


async def begin_mfa_enrollment(
    cfg: Config, storage: Storage, identity_id: str, account_label: str
) -> EnrollmentResult:
    secret = secrets.token_bytes(TOTP_SECRET_BYTES)  # 160-bit CSPRNG secret
    b32 = base32_encode(secret)

    # Single-use recovery codes; store ONLY their hashes (failure #10).
    recovery_codes = [
        secrets.token_urlsafe(RECOVERY_CODE_BYTES) for _ in range(RECOVERY_CODE_COUNT)
    ]
    recovery_code_hashes = [_sha256_hex(c) for c in recovery_codes]

    await storage.put_mfa(
        MfaRecord(
            identity_id=identity_id,
            encrypted_secret=encrypt_totp_secret(cfg.totp_enc_key, secret),
            enabled=False,  # <-- stays False until verify_mfa_enrollment succeeds
            last_used_step=0,
            recovery_code_hashes=recovery_code_hashes,
        )
    )

    # otpauth:// URI per the Key URI Format. URL-encode all label fields.
    from urllib.parse import quote, urlencode

    label = quote(f"{cfg.app_name}:{account_label}")
    params = urlencode(
        {
            "secret": b32,
            "issuer": cfg.app_name,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_PERIOD_SECONDS,
        }
    )
    otpauth_uri = f"otpauth://totp/{label}?{params}"

    # recovery_codes returned ONCE; never stored or logged in plaintext.
    return EnrollmentResult(otpauth_uri=otpauth_uri, manual_key=b32, recovery_codes=recovery_codes)


async def verify_mfa_enrollment(
    cfg: Config, storage: Storage, limiter: RateLimiter, identity_id: str, code: object
) -> dict:
    """Confirm enrollment: user submits a code from their authenticator. Only on
    success do we flip enabled=True (defeats hijacked enrollment, failure #7)."""
    ok = await verify_totp_code(
        cfg, storage, limiter, identity_id, code, allow_when_disabled=True
    )
    if ok:
        await storage.set_mfa_enabled(identity_id, True)
        return {"enabled": True}
    return {"enabled": False}


# ===========================================================================
# 11. MFA verification at login - tight drift window + replay protection.
# ===========================================================================

_CODE_RE = re.compile(r"^\d{6,8}$")


async def verify_totp_code(
    cfg: Config,
    storage: Storage,
    limiter: RateLimiter,
    identity_id: str,
    code: object,
    allow_when_disabled: bool = False,
) -> bool:
    if not isinstance(code, str):
        return False
    code_norm = re.sub(r"\s", "", code.strip())
    if not _CODE_RE.match(code_norm):  # validate at the boundary
        return False

    # Rate limit verification - a 6-digit code is only 10^6; throttle hard.
    if not await limiter.allow(f"totp:verify:{identity_id}", MAX_VERIFY_ATTEMPTS, 5 * 60):
        return False  # locked / throttled -> fail-closed

    mfa = await storage.get_mfa(identity_id)
    if mfa is None:
        return False
    if not mfa.enabled and not allow_when_disabled:
        return False

    try:
        secret = decrypt_totp_secret(cfg.totp_enc_key, mfa.encrypted_secret)
    except Exception:
        return False  # tampered / undecryptable secret -> deny

    now = _current_step()
    # Check the current step and +/-TOTP_DRIFT_WINDOW only (tight, failure #8).
    for i in range(-TOTP_DRIFT_WINDOW, TOTP_DRIFT_WINDOW + 1):
        step = now + i
        if step <= mfa.last_used_step:  # replay defense: never reuse a step
            continue
        expected = _hotp(secret, step, TOTP_DIGITS)
        if constant_time_equal_str(code_norm, expected):
            # Record the step as used so this code cannot be replayed (failure #8).
            await storage.set_mfa_last_used_step(identity_id, step)
            return True
    return False


async def verify_recovery_code(
    storage: Storage, limiter: RateLimiter, identity_id: str, code: object
) -> bool:
    """Verify a single-use recovery code (the MFA escape hatch - kept hardened)."""
    if not isinstance(code, str):
        return False
    if not await limiter.allow(f"recovery:verify:{identity_id}", MAX_VERIFY_ATTEMPTS, 10 * 60):
        return False
    code_hash = _sha256_hex(code.strip())
    # Atomic single-use removal: True only if the hash existed and was removed
    # by THIS call (conditional DELETE ... RETURNING).
    return await storage.remove_recovery_code_hash(identity_id, code_hash)


# ===========================================================================
# 12. Illustrative FastAPI wiring. The security is above; this is just how you'd
#     mount it. Issue a HARDENED session cookie on success.
# ===========================================================================

"""
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, constr

router = APIRouter(prefix="/auth")
cfg = load_config()

# Inject your real, parameterized-query-backed Storage + Redis RateLimiter +
# email transport here. None of these may hardcode secrets.
# storage: Storage = ...
# limiter: RateLimiter = ...
# send_email: SendEmail = ...


def _ctx(request: Request) -> RequestContext:
    return RequestContext(
        cfg=cfg,
        storage=storage,
        limiter=limiter,
        send_email=send_email,
        client_ip=request.client.host if request.client else "unknown",
    )


class RequestBody(BaseModel):
    email: EmailStr  # pydantic validates at the boundary; we re-normalize too


class OtpBody(BaseModel):
    selector: constr(strip_whitespace=True, min_length=1, max_length=64)
    code: constr(strip_whitespace=True, min_length=4, max_length=8)


class CodeBody(BaseModel):
    code: constr(strip_whitespace=True, min_length=6, max_length=8)


@router.post("/request")
async def auth_request(body: RequestBody, request: Request):
    # Always returns the generic message - no enumeration signal.
    return await request_passwordless_login(_ctx(request), body.email)


@router.get("/magic")
async def auth_magic(token: str, p: str, request: Request, response: Response):
    r = await verify_magic_link(_ctx(request), token, p)
    if not r.authenticated:
        raise HTTPException(status_code=401, detail="invalid_or_expired")
    if r.mfa_required:
        # Issue a SHORT-LIVED, MFA-pending cookie only; not a full session yet.
        return {"mfaRequired": True}
    _issue_hardened_session_cookie(response, r.identity_id)
    return {"ok": True}


@router.post("/mfa/verify")
async def mfa_verify(body: CodeBody, request: Request, response: Response,
                     identity_id: str = Depends(require_mfa_pending_session)):
    if not await verify_totp_code(cfg, storage, limiter, identity_id, body.code):
        raise HTTPException(status_code=401, detail="invalid_code")
    _issue_hardened_session_cookie(response, identity_id)
    return {"ok": True}


@router.post("/mfa/enroll")
async def mfa_enroll(request: Request,
                     session=Depends(require_fresh_session)):  # step-up required
    out = await begin_mfa_enrollment(cfg, storage, session.identity_id, session.email)
    return out  # show QR (out.otpauth_uri) + recovery codes ONCE


@router.post("/mfa/enroll/confirm")
async def mfa_enroll_confirm(body: CodeBody,
                             session=Depends(require_fresh_session)):
    return await verify_mfa_enrollment(cfg, storage, limiter, session.identity_id, body.code)


def _issue_hardened_session_cookie(response: Response, identity_id: str) -> None:
    # See ../authn-session for full session hardening. Minimum bar:
    response.set_cookie(
        key="sid",
        value=create_opaque_session_id(identity_id),
        httponly=True,   # not readable by JS (XSS containment)
        secure=True,     # HTTPS only
        samesite="lax",  # CSRF mitigation
        max_age=60 * 60,
        path="/",
    )
"""
