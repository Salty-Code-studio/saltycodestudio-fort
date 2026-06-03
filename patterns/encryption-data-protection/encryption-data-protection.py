"""
encryption-data-protection.py — saltycodestudio-fort
-------------------------------------------------------------------------------
Data protection primitives for Python (FastAPI-friendly, framework-agnostic core).

Scope of this file (defense-in-depth, secure-by-default):
  1. TLS everywhere — guidance + a hardened ``ssl.SSLContext`` factory for the
     "data in transit" layer, plus an HSTS middleware. (Prefer terminating TLS
     at a managed LB/ingress; keep internal hops on TLS too — zero trust.)
  2. Authenticated encryption at the application layer — AES-256-GCM via a
     versioned envelope, using ENVELOPE ENCRYPTION:
       - a Key Encryption Key (KEK) held in a KMS/secrets manager, and
       - per-record Data Encryption Keys (DEKs),
     so the KEK can rotate without re-encrypting every row.
  3. Field-level encryption for sensitive PII with a deterministic blind index,
     so you can look a value up without decrypting the whole table.
  4. Key management / rotation — keys carry a ``key_id``; ciphertext records
     remember which key wrote them, so multiple key versions coexist during
     rotation and old data still decrypts. Cheap re-wrap of DEKs to rotate.
  5. Hashing vs encryption vs tokenization — three DISTINCT operations with
     three distinct purposes, contrasted inline so callers pick the right tool.

Threat model (STRIDE: Information disclosure / Tampering):
  - Attacker who exfiltrates the database must NOT get usable plaintext PII:
    envelope encryption + a KEK kept OUT of the DB means stolen rows are
    ciphertext + wrapped DEKs the attacker cannot unwrap.
  - Attacker on the network must NOT read or tamper with data in transit:
    TLS 1.2+ (prefer 1.3) + HSTS; AES-GCM is authenticated, so tampered
    ciphertext fails to decrypt (fail-closed) rather than returning garbage.

Honest framing: this is HARDENED, not "unhackable." It raises the cost of
attack and shrinks blast radius. Pair with least-privilege DB accounts, a real
KMS/HSM, key rotation, logging, and TLS termination you control.

OWASP references:
  - Cryptographic Storage Cheat Sheet
    https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
  - Transport Layer Security Cheat Sheet
    https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
  - HTTP Strict Transport Security Cheat Sheet
    https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
  - Key Management Cheat Sheet
    https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html
  - OWASP Top 10 A02:2021 Cryptographic Failures.

Dependencies:
    pip install cryptography          # vetted AEAD primitives (AES-GCM)
    pip install fastapi pydantic      # only for the example router at the end
  TLS uses the standard library ``ssl`` module. Do NOT roll your own crypto.
  In production, replace LocalKekProvider with a cloud KMS client (AWS KMS, GCP
  KMS, Azure Key Vault, Vault Transit) so the KEK never lives as raw bytes in
  application memory.

Required environment (NEVER hardcode — read from a secrets manager / KMS):
  DATA_KEK_BASE64        - DEV/local ONLY fallback Key Encryption Key, 32 bytes
                           base64 (AES-256). In production prefer a real KMS and
                           do NOT set this. Used only by LocalKekProvider.
  BLIND_INDEX_KEY_BASE64 - HMAC key (>= 32 bytes base64) for deterministic blind
                           indexes. Kept out of the DB; rotating it requires
                           reindexing, so version it like any other key.
-------------------------------------------------------------------------------
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import ssl
import unicodedata
from dataclasses import dataclass
from typing import Optional, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# =============================================================================
# SECTION 0 — Hashing vs Encryption vs Tokenization (pick the right tool)
# =============================================================================
#
# These are NOT interchangeable. Choosing wrong is the #1 crypto-storage bug.
#
#   HASHING (one-way):
#     - Purpose: prove you know a value WITHOUT being able to recover it
#       (passwords) or to produce a stable fingerprint / blind index.
#     - Property: irreversible.
#     - Passwords => SLOW, memory-hard hash (Argon2id) — see the
#       `password-hashing` pattern, NOT this file. Plain SHA-256 is for
#       integrity/lookup keys ONLY, never for passwords.
#
#   ENCRYPTION (two-way):
#     - Purpose: store data you MUST read back later (PII, tokens, documents).
#     - Property: reversible WITH the key. Protect the key like crown jewels.
#     - This file uses AES-256-GCM (authenticated) via envelope encryption.
#
#   TOKENIZATION (substitution / mapping):
#     - Purpose: remove sensitive data from systems entirely by swapping it for
#       a non-sensitive surrogate token, keeping the real value in a small,
#       tightly controlled vault (or a payments provider). Shrinks PCI/PII scope.
#     - Property: token has no mathematical relationship to the value.
#
# Rule of thumb:
#   - Need to verify, not read?            -> HASH (Argon2id for passwords).
#   - Need to read it back?                -> ENCRYPT (AES-GCM, envelope).
#   - Want most systems to never see it?   -> TOKENIZE (vault / provider).
# =============================================================================


# =============================================================================
# SECTION 1 — TLS everywhere (data in transit)
# =============================================================================
def hardened_server_ssl_context(
    certfile: str,
    keyfile: str,
    *,
    cafile: Optional[str] = None,
) -> ssl.SSLContext:
    """Build a hardened server-side ``SSLContext``.

    Secure-by-default: TLS 1.2 floor (prefer 1.3), legacy protocols disabled,
    compression off (CRIME). In most deployments TLS is terminated at a managed
    LB/ingress; even then enforce TLS 1.2+ there, set HSTS, and keep internal
    service-to-service hops on TLS ("the LAN is hostile" — zero trust).

    ``certfile``/``keyfile`` are paths supplied by the caller and mounted from a
    secret — NEVER hardcode key material.
    """
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=cafile)
    # Floor at TLS 1.2; allow 1.3. Refuse SSLv3 / TLS 1.0 / 1.1 (broken).
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION  # mitigate CRIME
    ctx.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3
    ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def hardened_client_ssl_context(*, cafile: Optional[str] = None) -> ssl.SSLContext:
    """Hardened client-side context for OUTBOUND TLS.

    Certificate verification and hostname checking are ON and stay ON. NEVER set
    ``check_hostname = False`` or ``verify_mode = CERT_NONE`` — that turns TLS
    into theater (silent MITM). For a private CA, pass ``cafile`` instead.
    """
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def hsts_header_value(
    *,
    max_age_seconds: int = 63072000,  # 2 years
    include_subdomains: bool = True,
    preload: bool = False,
) -> str:
    """Value for the ``Strict-Transport-Security`` header.

    Tells browsers to ONLY ever use HTTPS for this host. Enable ``preload`` only
    when every subdomain is HTTPS-ready (it is hard to undo).
    """
    value = f"max-age={max_age_seconds}"
    if include_subdomains:
        value += "; includeSubDomains"
    if preload:
        value += "; preload"
    return value


# =============================================================================
# SECTION 2 — Key management: KEK provider + envelope encryption
# =============================================================================
class KekProvider(Protocol):
    """Abstracts WHERE the Key Encryption Key lives and HOW wrapping happens.

    In production this is your cloud KMS — the raw KEK never leaves the KMS/HSM;
    you ask it to wrap/unwrap a DEK. Application memory then only ever holds
    short-lived DEKs (the point of envelope encryption).
    """

    def current_key_id(self) -> str:
        """Identifier of the *current* key version (e.g. a version tag or ARN)."""
        ...

    def wrap_dek(self, key_id: str, dek: bytes) -> bytes:
        """Wrap (encrypt) a raw DEK under the named KEK; returns opaque bytes."""
        ...

    def unwrap_dek(self, key_id: str, wrapped: bytes) -> bytes:
        """Unwrap (decrypt) a wrapped DEK under the named KEK."""
        ...


class LocalKekProvider:
    """DEV / self-hosted fallback KEK provider. NOT a substitute for a KMS.

    Loads KEK(s) from env and wraps DEKs with AES-256-GCM locally. Keeps the KEK
    out of the database but NOT out of application memory, so it is weaker than a
    managed KMS/HSM. Prefer a real KMS in production; this exists so the pattern
    is runnable and so air-gapped deployments have an honest option.

    Multiple KEK versions are supported for rotation: keep older keys readable
    (for unwrap) while writing new data under the newest key.
    """

    def __init__(self, keyring: dict[str, bytes], current_key_id: str) -> None:
        if not keyring:
            raise ValueError("KEK keyring is empty (fail-closed).")
        for kid, key in keyring.items():
            if len(key) != 32:
                raise ValueError(
                    f'KEK "{kid}" must be exactly 32 bytes (AES-256). Refusing to start.'
                )
        if current_key_id not in keyring:
            raise ValueError(
                f'current_key_id "{current_key_id}" is not in the keyring (fail-closed).'
            )
        self._keys = dict(keyring)
        self._current = current_key_id

    @classmethod
    def from_env(cls) -> "LocalKekProvider":
        """Build from ``DATA_KEK_BASE64``. DEV/local only.

        Fails CLOSED if the key is missing/malformed rather than silently
        running with weak/no encryption.
        """
        b64 = os.environ.get("DATA_KEK_BASE64")
        if not b64:
            raise RuntimeError(
                "DATA_KEK_BASE64 is not set. Set a 32-byte base64 KEK (dev) or "
                "wire a real KMS provider (prod). Fail-closed."
            )
        key = base64.b64decode(b64)
        if len(key) != 32:
            raise RuntimeError(
                "DATA_KEK_BASE64 must decode to exactly 32 bytes (AES-256). Fail-closed."
            )
        key_id = "local-kek:" + hashlib.sha256(key).hexdigest()[:12]
        return cls({key_id: key}, key_id)

    def current_key_id(self) -> str:
        return self._current

    def wrap_dek(self, key_id: str, dek: bytes) -> bytes:
        kek = self._require_key(key_id)
        nonce = secrets.token_bytes(12)  # 96-bit nonce for GCM
        ct = AESGCM(kek).encrypt(nonce, dek, None)  # ct includes the GCM tag
        return nonce + ct

    def unwrap_dek(self, key_id: str, wrapped: bytes) -> bytes:
        kek = self._require_key(key_id)
        if len(wrapped) < 12 + 16:
            raise ValueError("Wrapped DEK is too short.")
        nonce, ct = wrapped[:12], wrapped[12:]
        # Tampered wrapped DEK -> InvalidTag raised by AESGCM.decrypt (fail-closed).
        return AESGCM(kek).decrypt(nonce, ct, None)

    def _require_key(self, key_id: str) -> bytes:
        key = self._keys.get(key_id)
        if key is None:
            # Unknown key_id (e.g. a retired key not in the ring) must FAIL.
            raise KeyError(f'Unknown KEK key_id "{key_id}" (fail-closed).')
        return key


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Self-describing encrypted value. Decryptable across key rotations.

    Persist as JSON / columns — your choice — but keep ALL fields together.
    All binary fields are base64-encoded so the envelope is text-safe.
    """

    v: int            # format version (1)
    alg: str          # algorithm marker; only AEAD allowed ("AES-256-GCM")
    key_id: str       # which KEK version wrapped the DEK
    wrapped_dek: str  # DEK wrapped by the KEK (base64)
    nonce: str        # 96-bit data-cipher nonce/IV (base64); unique per encrypt
    ciphertext: str   # AES-GCM output incl. tag, of the plaintext (base64)
    aad: Optional[str] = None  # authenticated (not encrypted) context, for audit

    def to_dict(self) -> dict:
        d = {
            "v": self.v,
            "alg": self.alg,
            "key_id": self.key_id,
            "wrapped_dek": self.wrapped_dek,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
        }
        if self.aad is not None:
            d["aad"] = self.aad
        return d

    @staticmethod
    def from_dict(d: dict) -> "EncryptedEnvelope":
        return EncryptedEnvelope(
            v=int(d["v"]),
            alg=str(d["alg"]),
            key_id=str(d["key_id"]),
            wrapped_dek=str(d["wrapped_dek"]),
            nonce=str(d["nonce"]),
            ciphertext=str(d["ciphertext"]),
            aad=d.get("aad"),
        )


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


def encrypt_value(
    kek: KekProvider,
    plaintext: bytes | str,
    *,
    aad: Optional[str] = None,
) -> EncryptedEnvelope:
    """Encrypt a value using envelope encryption.

    Steps:
      1. Generate a fresh random 256-bit DEK.
      2. AES-256-GCM-encrypt the plaintext under the DEK (+ optional AAD).
      3. Wrap the DEK under the current KEK (via KMS/provider).
      4. Emit a self-describing envelope.

    Per-record DEKs mean KEK rotation only re-wraps small DEKs (not terabytes),
    and a single leaked DEK exposes one record, not the whole store.
    """
    key_id = kek.current_key_id()
    dek = secrets.token_bytes(32)  # 256-bit Data Encryption Key
    nonce = secrets.token_bytes(12)
    pt = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    aad_bytes = aad.encode("utf-8") if aad is not None else None
    ct = AESGCM(dek).encrypt(nonce, pt, aad_bytes)  # ct includes the GCM tag
    wrapped = kek.wrap_dek(key_id, dek)
    return EncryptedEnvelope(
        v=1,
        alg="AES-256-GCM",
        key_id=key_id,
        wrapped_dek=_b64e(wrapped),
        nonce=_b64e(nonce),
        ciphertext=_b64e(ct),
        aad=aad,
    )


def decrypt_value(
    kek: KekProvider,
    env: EncryptedEnvelope,
    *,
    aad: Optional[str] = None,
) -> bytes:
    """Decrypt an envelope.

    Unwraps the DEK under the KEK named in the envelope (so rotated/older data
    still decrypts), then AES-GCM-decrypts. If the ciphertext, tag, nonce, AAD,
    or wrapped DEK were tampered with, decryption RAISES (fail-closed) — we never
    return partial/garbage data. The AAD must match what was used at encryption.
    """
    if env.v != 1 or env.alg != "AES-256-GCM":
        raise ValueError(f"Unsupported envelope (v={env.v}, alg={env.alg}). Fail-closed.")
    dek = kek.unwrap_dek(env.key_id, _b64d(env.wrapped_dek))
    aad_value = aad if aad is not None else env.aad
    aad_bytes = aad_value.encode("utf-8") if aad_value is not None else None
    return AESGCM(dek).decrypt(_b64d(env.nonce), _b64d(env.ciphertext), aad_bytes)


def decrypt_to_str(
    kek: KekProvider,
    env: EncryptedEnvelope,
    *,
    aad: Optional[str] = None,
) -> str:
    """Convenience: decrypt to a UTF-8 string."""
    return decrypt_value(kek, env, aad=aad).decode("utf-8")


def rewrap_envelope(kek: KekProvider, env: EncryptedEnvelope) -> EncryptedEnvelope:
    """Re-wrap an envelope's DEK under the CURRENT KEK without touching the data
    ciphertext. This is how KEK rotation works at scale: cheap, touches only the
    tiny wrapped DEK. Run lazily (on read/write) or as a background sweep.

    Returns the same envelope if already current (no-op), else a new envelope
    with updated ``key_id`` + ``wrapped_dek``.
    """
    current = kek.current_key_id()
    if env.key_id == current:
        return env
    dek = kek.unwrap_dek(env.key_id, _b64d(env.wrapped_dek))
    rewrapped = kek.wrap_dek(current, dek)
    return EncryptedEnvelope(
        v=env.v,
        alg=env.alg,
        key_id=current,
        wrapped_dek=_b64e(rewrapped),
        nonce=env.nonce,
        ciphertext=env.ciphertext,
        aad=env.aad,
    )


# =============================================================================
# SECTION 3 — Field-level encryption for sensitive PII + blind index
# =============================================================================
def blind_index(hmac_key: bytes, value: str) -> str:
    """Keyed, deterministic HMAC of a NORMALIZED value, for exact-match lookups
    without decrypting the column.

    Trade-off (be honest): determinism leaks equality — identical inputs map to
    the same index, revealing duplicates/frequency. Use only where exact-match
    lookup is required (email, national ID). The HMAC key lives OUTSIDE the DB;
    without it the index is opaque. Rotating the key requires reindexing.

    This is NOT a password hash and NOT a substitute for encryption — it sits
    NEXT TO the encrypted value.
    """
    if len(hmac_key) < 32:
        raise ValueError("Blind-index HMAC key must be >= 32 bytes. Fail-closed.")
    # Normalize so "Foo@Bar.com " and "foo@bar.com" index the same. Adjust per
    # field (e.g. don't lowercase a case-sensitive identifier).
    normalized = unicodedata.normalize("NFKC", value.strip().lower())
    return hmac.new(hmac_key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def blind_index_key_from_env() -> bytes:
    """Load the blind-index HMAC key from env. Fails CLOSED if missing/short."""
    b64 = os.environ.get("BLIND_INDEX_KEY_BASE64")
    if not b64:
        raise RuntimeError("BLIND_INDEX_KEY_BASE64 is not set. Fail-closed.")
    key = base64.b64decode(b64)
    if len(key) < 32:
        raise RuntimeError("BLIND_INDEX_KEY_BASE64 must be >= 32 bytes. Fail-closed.")
    return key


@dataclass(frozen=True)
class ProtectedPiiField:
    """Randomized authenticated ciphertext (same input encrypts differently each
    time — no equality leak from the ciphertext) PLUS a deterministic blind
    index for lookups."""

    envelope: EncryptedEnvelope
    bidx: str


def protect_pii(
    kek: KekProvider,
    blind_key: bytes,
    value: str,
    aad_context: str,
) -> ProtectedPiiField:
    """Encrypt a PII value AND compute its blind index in one step.

    Bind the ciphertext to a stable context via AAD (e.g. ``f"{table}:{owner}:{field}"``)
    so a row cannot be silently swapped between records.
    """
    env = encrypt_value(kek, value, aad=aad_context)
    return ProtectedPiiField(envelope=env, bidx=blind_index(blind_key, value))


def lookup_index(blind_key: bytes, value: str) -> str:
    """Compute the blind index to query by. ALWAYS use parameterized queries —
    never string-concat user input into SQL.

    Example (psycopg / SQLAlchemy ``text()`` with bound params):
        idx = lookup_index(blind_key, user_supplied_email)
        cur.execute(
            "SELECT id, email_ct FROM users WHERE email_bidx = %s LIMIT 1",
            (idx,),
        )
    """
    return blind_index(blind_key, value)


# =============================================================================
# SECTION 4 — Tokenization (vault-style surrogate)
# =============================================================================
class TokenVaultStore(Protocol):
    """Persistence for the token vault. In production this is a separate,
    locked-down, audited datastore/service (or an outsourced provider)."""

    def put(self, token: str, env: EncryptedEnvelope) -> None: ...
    def get(self, token: str) -> Optional[EncryptedEnvelope]: ...
    def delete(self, token: str) -> None: ...


class TokenVault:
    """Minimal tokenization vault.

    Most of your system stores a random ``token`` and never the real value. Only
    the vault can map token -> real value, storing the real value ENCRYPTED. A
    token is RANDOM, not derived from the value — there is no way to reverse it
    without the vault. Outsourcing tokenization (e.g. a payments provider for
    card numbers) keeps real values off your servers entirely, shrinking scope.
    """

    def __init__(self, store: TokenVaultStore, kek: KekProvider) -> None:
        self._store = store
        self._kek = kek

    def tokenize(self, value: str, aad_context: str) -> str:
        """Store the encrypted value, return a random surrogate token."""
        token = "tok_" + secrets.token_urlsafe(24)  # no relationship to value
        env = encrypt_value(self._kek, value, aad=f"vault:{token}:{aad_context}")
        self._store.put(token, env)
        return token

    def detokenize(self, token: str, aad_context: str) -> Optional[str]:
        """Only callers with vault access recover the real value."""
        env = self._store.get(token)
        if env is None:
            return None  # unknown token -> no value (fail-closed, no guess)
        return decrypt_to_str(self._kek, env, aad=f"vault:{token}:{aad_context}")

    def revoke(self, token: str) -> None:
        self._store.delete(token)


# =============================================================================
# SECTION 5 — Hashing for integrity / equality (NOT for passwords)
# =============================================================================
def sha256_hex(data: bytes | str) -> str:
    """SHA-256 fingerprint for integrity checks, dedup keys, cache keys.

    IMPORTANT: this is a FAST hash — correct for integrity/lookups and WRONG for
    passwords (use Argon2id — see the `password-hashing` pattern).
    """
    b = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(b).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    """Constant-time comparison for secrets/MACs. Use this, never ``==``, to
    avoid timing side-channels. ``hmac.compare_digest`` handles equal-length
    inputs in constant time."""
    return hmac.compare_digest(a, b)


# =============================================================================
# SECTION 6 — Example FastAPI router
# =============================================================================
# Run TLS: terminate at a managed LB/ingress, OR for local/self-hosted pass the
# hardened context to your ASGI server, e.g. uvicorn:
#   uvicorn app:app --ssl-keyfile $TLS_KEY_PATH --ssl-certfile $TLS_CERT_PATH \
#       --ssl-version 17   # TLSv1.2+ ; prefer terminating at the edge instead
#
# The router validates input at the boundary (Pydantic), encrypts PII with a
# blind index, and never logs plaintext.
try:
    from fastapi import APIRouter, FastAPI, Request, Response
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, Field
    from starlette.middleware.base import BaseHTTPMiddleware

    class HstsMiddleware(BaseHTTPMiddleware):
        """Set HSTS (and rely on the secure-headers pattern for CSP etc.)."""

        async def dispatch(self, request: Request, call_next):
            response = await call_next(request)
            response.headers["Strict-Transport-Security"] = hsts_header_value()
            return response

    class SsnIn(BaseModel):
        # Validate at the trust boundary: never trust client input.
        ssn: str = Field(min_length=9, max_length=9, pattern=r"^\d{9}$")

    def build_router(
        kek: KekProvider,
        blind_key: bytes,
        *,
        # Inject your data layer; these are placeholders for the example. Real
        # implementations MUST use parameterized queries (see injection pattern).
        save_ssn,        # (owner_id, envelope_json: str, bidx: str) -> None
        load_by_bidx,    # (bidx: str) -> Optional[tuple[str, str]]  (id, env_json)
    ) -> "APIRouter":
        router = APIRouter()

        @router.post("/profile/{owner_id}/ssn", status_code=204)
        async def store_ssn(owner_id: str, body: SsnIn) -> Response:
            # AAD binds the ciphertext to this owner+field (anti-swap).
            aad = f"users:{owner_id}:ssn"
            field = protect_pii(kek, blind_key, body.ssn, aad)
            import json
            save_ssn(owner_id, json.dumps(field.envelope.to_dict()), field.bidx)
            return Response(status_code=204)

        @router.post("/profile/find-by-ssn")
        async def find_by_ssn(body: SsnIn) -> JSONResponse:
            idx = lookup_index(blind_key, body.ssn)
            row = load_by_bidx(idx)
            if row is None:
                return JSONResponse({"found": False}, status_code=404)
            import json
            owner_id, env_json = row
            env = EncryptedEnvelope.from_dict(json.loads(env_json))
            ssn = decrypt_to_str(kek, env, aad=f"users:{owner_id}:ssn")
            # Minimize exposure: never return the full value if you don't have to.
            return JSONResponse({"found": True, "id": owner_id, "last4": ssn[-4:]})

        return router

    def build_app() -> "FastAPI":
        app = FastAPI()
        app.add_middleware(HstsMiddleware)
        # Wire your real KMS provider + data layer here in production.
        # kek = LocalKekProvider.from_env()
        # blind_key = blind_index_key_from_env()
        # app.include_router(build_router(kek, blind_key, save_ssn=..., load_by_bidx=...))
        return app

except ImportError:
    # FastAPI/Pydantic are optional — the crypto core above runs without them.
    pass
