"""
secrets-management.py — saltycodestudio-fort
---------------------------------------------------------------------------
Hardened secrets/config handling for Python / FastAPI.

Provides:
    - Boot-time config validation        -> `load_config()` (pydantic-settings)
    - A pluggable secret manager access   -> `SecretProvider` protocol
        * `EnvSecretProvider`   (local dev / orchestrator-injected env)
        * `AwsSecretsProvider`  (AWS Secrets Manager reference impl)
        * `CachingSecretProvider` (short-TTL cache for rotation awareness)
    - Safe-in-memory helpers               -> `redact()`, `safe_equal()`
    - FastAPI wiring example               (lifespan + dependency)

Security posture (see ./README.md and ../../PRINCIPLES.md):
    - Validate at boot : ALL config is parsed against a strict schema at
                         startup. Missing / malformed / placeholder values make
                         the process REFUSE TO START (fail closed). The config
                         store is an untrusted input until proven valid.
    - No hardcoding    : every secret comes from the environment or a secret
                         manager at runtime. Zero secret literals here. Insecure
                         default fallbacks are rejected in production.
    - Secret manager   : `SecretProvider` abstracts AWS Secrets Manager / GCP
                         Secret Manager / Vault. Env provider for local dev; an
                         AWS reference impl for prod. Swap freely.
    - Rotation-aware   : secrets are cached with a short TTL and re-fetched, so
                         a rotation in the manager propagates WITHOUT a redeploy.
    - Least privilege  : the provider fetches only the named secret it needs;
                         give each service its own narrowly-scoped IAM role.
    - Safe in memory   : `redact()` keeps secrets out of logs/errors;
                         `safe_equal()` compares tokens in constant time
                         (hmac.compare_digest).

Mitigates (OWASP / CWE):
    - A05:2021 Security Misconfiguration (no default/empty creds, fail closed)
    - A07:2021 Identification and Authentication Failures (no weak/shared creds)
    - A02:2021 Cryptographic Failures (no hardcoded keys; rotation supported)
    - A04:2021 Insecure Design (rotation + least privilege by design)
    - CWE-798 Hard-coded Credentials / CWE-321 Hard-coded Crypto Key
    - CWE-532 Sensitive Info in Logs (redaction)

Dependencies:
    pip install "pydantic-settings>=2" fastapi
    pip install boto3        # only if you use AwsSecretsProvider

Config / secrets come from the environment or a secret manager — NEVER source:
    APP_ENV=production
    DATABASE_URL=postgresql://user:pass@host:5432/db   (require TLS in prod)
    JWT_SIGNING_KEY=<>=32 random bytes, base64/hex>    (or fetched from manager)
    SECRET_PROVIDER=env | aws
    AWS_REGION=eu-west-1                               (for the aws provider)

Keep a `.env.example` with DUMMY values in git; keep real `.env` OUT of git
(this repo's .gitignore already ignores .env / .env.* and keeps .env.example).

NOTE: This raises the bar. It is not "unhackable." Pair with secret scanning
(gitleaks/trufflehog) pre-commit and in CI, least-privilege IAM, automated
rotation, environment separation, and monitoring on secret access.
"""

from __future__ import annotations

import hashlib
import hmac
import sys
import time
from contextlib import asynccontextmanager
from typing import Optional, Protocol

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# ===========================================================================
# 1) BOOT-TIME CONFIG VALIDATION (fail closed)
# ===========================================================================
# Define one settings model for everything the app needs. Instantiate it ONCE
# at startup; if anything is missing/malformed, construction raises and we exit
# non-zero. This is `validate-at-the-trust-boundary` for config: env/secret-
# store input is untrusted until it passes this schema.

# Common dev placeholders that sometimes survive into production. We refuse them
# for any secret. Comparison is case-insensitive.
_PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "change-me",
        "secret",
        "password",
        "placeholder",
        "your-key-here",
        "your-secret-here",
        "todo",
        "xxx",
        "xxxx",
        "example",
        "test",
        "dev-secret",
        "undefined",
        "null",
    }
)


def _validate_secret(value: str, *, min_len: int = 32, label: str = "secret") -> str:
    """Reject empty / placeholder / low-entropy secrets. Never echoes the value.

    `min_len` defaults to 32 (signing/encryption keys). Relax it for non-key
    secrets where the provider mandates a shorter token.
    """
    v = (value or "").strip()
    if not v:
        raise ValueError(f"{label} must not be empty")
    if v.lower() in _PLACEHOLDER_VALUES:
        raise ValueError(f"{label} looks like a placeholder/default — set a real value")
    if len(v) < min_len:
        raise ValueError(
            f"{label} must be at least {min_len} characters (use a high-entropy value)"
        )
    return v


class AppConfig(BaseSettings):
    """Strict, validated application config.

    Notes:
      - No DEFAULT values for secrets — defaults for secrets are backdoors.
        Defaults are only for genuinely non-sensitive operational knobs.
      - `extra="ignore"` so unrelated env vars don't break startup; required
        fields with no default still fail closed if absent.
    """

    model_config = SettingsConfigDict(
        # Local dev convenience only; real `.env` stays out of git.
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Operational (non-secret) — defaults are fine here.
    app_env: str = "development"  # development | test | production
    port: int = 3000
    log_level: str = "info"  # debug | info | warn | error

    # Which secret backend to use. Default to env for local dev.
    secret_provider: str = "env"  # env | aws
    # NOTE: pydantic evaluates field annotations at class-definition time, so we
    # use typing.Optional here (works on Python 3.8+); the `X | None` syntax in
    # function signatures elsewhere is fine under `from __future__ import
    # annotations`.
    aws_region: Optional[str] = None

    # Secrets — NO defaults, validated as real secrets.
    database_url: str
    jwt_signing_key: str

    @field_validator("app_env")
    @classmethod
    def _check_env(cls, v: str) -> str:
        allowed = {"development", "test", "production"}
        if v not in allowed:
            raise ValueError(f"app_env must be one of {sorted(allowed)}")
        return v

    @field_validator("log_level")
    @classmethod
    def _check_log_level(cls, v: str) -> str:
        allowed = {"debug", "info", "warn", "error"}
        if v not in allowed:
            raise ValueError(f"log_level must be one of {sorted(allowed)}")
        return v

    @field_validator("secret_provider")
    @classmethod
    def _check_provider(cls, v: str) -> str:
        allowed = {"env", "aws"}
        if v not in allowed:
            raise ValueError(f"secret_provider must be one of {sorted(allowed)}")
        return v

    @field_validator("port")
    @classmethod
    def _check_port(cls, v: int) -> int:
        if not (1 <= v <= 65535):
            raise ValueError("port must be 1..65535")
        return v

    @field_validator("database_url")
    @classmethod
    def _check_database_url(cls, v: str) -> str:
        v = (v or "").strip()
        if not v.startswith(("postgres://", "postgresql://")):
            raise ValueError("database_url must be a postgres:// / postgresql:// URL")
        return v

    @field_validator("jwt_signing_key")
    @classmethod
    def _check_jwt_key(cls, v: str) -> str:
        return _validate_secret(v, min_len=32, label="jwt_signing_key")

    def assert_production_hardening(self) -> None:
        """Cross-field production checks (fail closed)."""
        if self.app_env == "production":
            if self.secret_provider == "aws" and not self.aws_region:
                raise ValueError("aws_region is required when secret_provider=aws")
            if self.secret_provider == "env":
                # Permitted only if a trusted orchestrator injects env values
                # from a secret manager (e.g. ECS/K8s secrets), not a committed
                # file. Flip to `raise` if your policy mandates a manager in prod.
                print(
                    "[config] WARNING: SECRET_PROVIDER=env in production — ensure "
                    "values are injected by a trusted orchestrator, not a file.",
                    file=sys.stderr,
                )


_cached_config: AppConfig | None = None


def load_config() -> AppConfig:
    """Load + validate config once, at boot. Fails closed on any problem.

    On failure we print WHICH fields failed and WHY (pydantic messages are about
    shape, not value) but NEVER the offending value, then re-raise so the
    process exits non-zero. Do not swallow this — a misconfigured app must not
    start.
    """
    global _cached_config
    if _cached_config is not None:
        return _cached_config
    try:
        cfg = AppConfig()  # reads env (+ optional .env); raises if invalid
        cfg.assert_production_hardening()
    except Exception as exc:  # noqa: BLE001 — we want to fail closed on anything
        # `exc` from pydantic contains field names + reasons, not secret values.
        print(
            f"Invalid configuration — refusing to start (fail closed):\n{exc}",
            file=sys.stderr,
        )
        raise
    _cached_config = cfg
    return cfg


# ===========================================================================
# 2) SECRET PROVIDER (pluggable secret manager / KMS access)
# ===========================================================================
# Abstraction so app code never cares WHERE a secret comes from. Pick the impl
# at boot based on config.secret_provider.
#
# Rotation: `get_secret` caches with a short TTL, so a secret rotated in the
# manager is picked up within `ttl_seconds` — no redeploy required.
# `force_refresh=True` busts the cache.


class SecretProvider(Protocol):
    """Fetch a single named secret. Implementations must fail closed."""

    async def get_secret(self, name: str, *, force_refresh: bool = False) -> str: ...


class CachingSecretProvider:
    """Wraps any provider with a short-TTL in-memory cache (rotation aware)."""

    def __init__(self, inner: SecretProvider, ttl_seconds: float = 300.0) -> None:
        self._inner = inner
        self._ttl = ttl_seconds  # 5 minutes: short enough for rotation.
        self._cache: dict[str, tuple[str, float]] = {}

    async def get_secret(self, name: str, *, force_refresh: bool = False) -> str:
        now = time.monotonic()
        hit = self._cache.get(name)
        if not force_refresh and hit is not None and (now - hit[1]) < self._ttl:
            return hit[0]
        value = await self._inner.get_secret(name, force_refresh=force_refresh)
        self._cache[name] = (value, now)
        return value


class EnvSecretProvider:
    """Environment-backed provider.

    Appropriate for LOCAL DEVELOPMENT, or for production only when a trusted
    orchestrator injects values from a real manager (e.g. ECS/K8s secret
    mounts). Never reads from a committed file.

    Maps a logical secret name -> env var via a whitelist, so an attacker who
    controls `name` cannot read arbitrary environment variables (deny by
    default).
    """

    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = dict(mapping)

    async def get_secret(self, name: str, *, force_refresh: bool = False) -> str:
        import os

        env_var = self._mapping.get(name)
        if env_var is None:
            # Deny-by-default: only explicitly-mapped names are allowed.
            raise KeyError(f'Unknown secret "{name}" (not in env mapping).')
        raw = os.environ.get(env_var)
        try:
            # Fail closed: never return undefined/empty/placeholder secrets.
            return _validate_secret(raw or "", min_len=1, label=f'secret "{name}"')
        except ValueError as exc:
            raise ValueError(f'{exc} (env {env_var})') from exc


class AwsSecretsProvider:
    """AWS Secrets Manager reference implementation.

    Least privilege: the IAM role for this process should grant
    `secretsmanager:GetSecretValue` on ONLY the specific secret ARNs this
    service needs — not "*". Use a separate role per service/environment.

    boto3 is imported lazily so it's only required when this provider is used.
    """

    def __init__(self, region: str) -> None:
        self._region = region

    async def get_secret(self, name: str, *, force_refresh: bool = False) -> str:
        import asyncio

        # boto3 is synchronous; run it in a thread so we don't block the event
        # loop. (For high throughput, prefer aioboto3.)
        def _fetch() -> str:
            import boto3  # lazy import keeps boto3 optional

            client = boto3.client("secretsmanager", region_name=self._region)
            # Request AWSCURRENT explicitly; during rotation AWS keeps both
            # AWSCURRENT and AWSPENDING for a zero-downtime switchover.
            resp = client.get_secret_value(SecretId=name, VersionStage="AWSCURRENT")
            value = resp.get("SecretString")
            if not value:
                # We don't handle binary secrets here; fail closed otherwise.
                raise ValueError(f'Secret "{name}" has no string value.')
            return value

        return await asyncio.to_thread(_fetch)


def build_secret_provider(cfg: AppConfig) -> SecretProvider:
    """Build the configured provider, wrapped in the rotation-aware cache."""
    inner: SecretProvider
    if cfg.secret_provider == "aws":
        if not cfg.aws_region:
            raise ValueError("aws_region is required for the AWS secret provider.")
        inner = AwsSecretsProvider(cfg.aws_region)
    else:  # "env"
        # Map only the logical secrets this service is allowed to read.
        inner = EnvSecretProvider(
            {
                "app/jwt-signing-key": "JWT_SIGNING_KEY",
                "app/database-url": "DATABASE_URL",
            }
        )
    return CachingSecretProvider(inner)


# ===========================================================================
# 3) SAFE-IN-MEMORY HELPERS (don't leak secrets; compare in constant time)
# ===========================================================================


def redact(secret: str | None) -> str:
    """Redact a secret for logging/telemetry (CWE-532).

    Shows only a short prefix + a hash fingerprint so you can correlate "which
    key" without ever logging the value. Use everywhere a secret might hit a
    log/error/trace.
    """
    if not secret:
        return "<empty>"
    fingerprint = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    prefix = secret[:2]
    return f"{prefix}***<sha256:{fingerprint}> (len={len(secret)})"


_SENSITIVE_KEY_TOKENS = (
    "pass",
    "secret",
    "token",
    "key",
    "auth",
    "cred",
    "cookie",
    "session",
    "signature",
)


def redact_mapping(obj: dict) -> dict:
    """Strip secret-looking fields from a dict before logging.

    Defense-in-depth backstop, not a license to log config objects.
    """
    out: dict = {}
    for k, v in obj.items():
        key_l = str(k).lower()
        if any(tok in key_l for tok in _SENSITIVE_KEY_TOKENS):
            out[k] = redact(v) if isinstance(v, str) else "<redacted>"
        elif isinstance(v, dict):
            out[k] = redact_mapping(v)
        else:
            out[k] = v
    return out


def safe_equal(a: str, b: str) -> bool:
    """Constant-time comparison for secret/token/signature equality.

    Prevents timing side channels that `==` leaks. We hash both inputs to
    fixed-length digests first so length differences don't leak via early exit.
    """
    ha = hashlib.sha256(a.encode("utf-8")).digest()
    hb = hashlib.sha256(b.encode("utf-8")).digest()
    return hmac.compare_digest(ha, hb)


# ===========================================================================
# 4) FASTAPI WIRING (illustrative — do not run as-is)
# ===========================================================================
#
#   from fastapi import Depends, FastAPI, Request
#
#   @asynccontextmanager
#   async def lifespan(app: FastAPI):
#       # Validate config at boot; FAIL CLOSED before serving any traffic.
#       cfg = load_config()
#       app.state.config = cfg
#       app.state.secrets = build_secret_provider(cfg)
#       yield
#       # (teardown if needed)
#
#   app = FastAPI(lifespan=lifespan)
#
#   async def get_secrets(request: Request) -> SecretProvider:
#       return request.app.state.secrets
#
#   @app.post("/webhooks/stripe")
#   async def stripe_webhook(request: Request, secrets: SecretProvider = Depends(get_secrets)):
#       webhook_secret = await secrets.get_secret("app/stripe-webhook-secret")
#       expected = compute_hmac(await request.body(), webhook_secret)
#       sig = request.headers.get("Stripe-Signature", "")
#       if not safe_equal(sig, expected):
#           # Fail closed: reject unverified webhooks.
#           raise HTTPException(status_code=400, detail="invalid signature")
#       ...  # handle the event
#
#   # Log safely:
#   #   logger.info("connecting db=%s", redact(cfg.database_url))
#   #   logger.debug("config=%s", redact_mapping(cfg.model_dump()))
#
# The same load_config()/build_secret_provider() pattern works under Starlette
# directly, or any ASGI app — just call them once at startup.
#
# If run directly, validate config and exit non-zero on failure (fail closed).
if __name__ == "__main__":
    cfg = load_config()
    print(f"config OK: app_env={cfg.app_env} provider={cfg.secret_provider}")
    print(f"  database_url={redact(cfg.database_url)}")
    print(f"  jwt_signing_key={redact(cfg.jwt_signing_key)}")
