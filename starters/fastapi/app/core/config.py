"""Environment schema validation at boot — fail-closed configuration.

Security philosophy applied here:
- validate at trust boundaries: the process environment is a trust boundary.
- fail-closed: if config is missing/insecure, raise at import/boot, never start.
- secure-by-default: safe defaults for cookies, CORS deny-by-default, short TTLs.
- least privilege: secrets are typed as SecretStr so they don't leak in repr/logs.

OWASP refs: A05:2021 Security Misconfiguration, A02:2021 Cryptographic Failures.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Placeholder fragments shipped in .env.example. If any of these survive into a
# running config we treat it as a misconfiguration and refuse to boot.
_INSECURE_MARKERS = ("change_me", "changeme", "example", "placeholder", "secret_here")

_MIN_SECRET_LEN = 32


class Settings(BaseSettings):
    """Strongly-typed, validated application settings.

    Reads from process environment and an optional `.env` file. Unknown env vars
    are ignored; all declared fields are required unless a default is given.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    environment: Literal["development", "staging", "production"] = "development"

    # --- Secrets (SecretStr prevents accidental logging/serialization) ---
    jwt_secret: SecretStr
    session_secret: SecretStr
    csrf_secret: SecretStr

    # --- Token / session lifetimes ---
    access_token_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    refresh_token_ttl_seconds: int = Field(default=1_209_600, ge=3600)
    session_ttl_seconds: int = Field(default=86_400, ge=300)

    # --- CORS: deny-by-default. Empty list = no cross-origin allowed. ---
    # NoDecode disables pydantic-settings' implicit JSON parsing of the raw env
    # string so our `_split_csv` validator can accept a comma-separated value
    # (e.g. "https://a.com,https://b.com"). Without this, a non-JSON env value
    # raises SettingsError at boot — a fail-OPEN footgun where the documented
    # config crashes the app.
    cors_allow_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # --- Cookies ---
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    # --- Database ---
    database_url: str = "sqlite:///./fort.db"

    # --- Rate limiting ---
    rate_limit_default: str = "100/minute"
    rate_limit_auth: str = "5/minute"

    # --- Server ---
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    # --- Trusted hosts (Host header allow-list) ---
    trusted_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1"]
    )

    # --- Logging ---
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "console"] = "console"

    # --- Derived convenience flag ---
    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    # ---- Field-level coercion: allow comma-separated env strings -> lists ----
    @field_validator("cors_allow_origins", "trusted_hosts", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("jwt_secret", "session_secret", "csrf_secret")
    @classmethod
    def _secret_strength(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if len(raw) < _MIN_SECRET_LEN:
            raise ValueError(
                f"secret must be at least {_MIN_SECRET_LEN} characters "
                "(use `python -c \"import secrets; print(secrets.token_urlsafe(64))\"`)"
            )
        lowered = raw.lower()
        if any(marker in lowered for marker in _INSECURE_MARKERS):
            raise ValueError(
                "secret contains a placeholder value from .env.example — "
                "replace it with a real random secret"
            )
        return value

    # ---- Cross-field, environment-aware hardening (fail-closed in prod) ----
    @model_validator(mode="after")
    def _enforce_invariants(self) -> Settings:
        # Key separation: the three secrets must be distinct.
        secrets = {
            self.jwt_secret.get_secret_value(),
            self.session_secret.get_secret_value(),
            self.csrf_secret.get_secret_value(),
        }
        if len(secrets) != 3:
            raise ValueError("JWT_SECRET, SESSION_SECRET, and CSRF_SECRET must all differ")

        # SameSite=None requires Secure (browsers reject otherwise; also a CSRF risk).
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("COOKIE_SAMESITE=none requires COOKIE_SECURE=true")

        if self.is_production:
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true in production (HTTPS only)")
            if any(origin == "*" for origin in self.cors_allow_origins):
                raise ValueError("wildcard CORS origin '*' is forbidden in production")

        # TrustedHostMiddleware Host-header allow-list. Enforce for EVERY non-dev
        # environment (staging AND production): the localhost default makes
        # TrustedHostMiddleware 400 every real request, so a staging deploy that
        # forgets TRUSTED_HOSTS fails closed at boot with a clear error instead
        # of silently 400ing in production-like traffic.
        if self.environment != "development":
            if not self.trusted_hosts:
                raise ValueError(
                    f"TRUSTED_HOSTS must be set in {self.environment} "
                    "(comma-separated real hostnames, e.g. api.example.com)"
                )
            if set(self.trusted_hosts) <= {"localhost", "127.0.0.1", "::1"}:
                raise ValueError(
                    f"TRUSTED_HOSTS still uses the localhost default in "
                    f"{self.environment}; set it to the real public hostname(s) "
                    "(comma-separated, e.g. api.example.com) — otherwise "
                    "TrustedHostMiddleware rejects every real request with 400"
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the validated singleton settings.

    Raising here (at first access / app boot) is intentional: misconfiguration
    must prevent startup rather than degrade silently.
    """
    return Settings()  # type: ignore[call-arg]  # values come from env/.env
