"""Structured logging with secret redaction.

Security philosophy:
- never log secrets: a processor scrubs known-sensitive keys and bearer tokens.
- structured: machine-parseable JSON in prod for tamper-evident, queryable logs.

OWASP refs: A09:2021 Security Logging and Monitoring Failures.
Note: do NOT log raw request bodies, Authorization headers, cookies, passwords,
or tokens. The redactor is a safety net, not a license to log secrets.
"""

from __future__ import annotations

import logging
import re
import sys
from typing import Any

import structlog

# Keys whose values must never be emitted in logs.
_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "csrf",
        "csrf_token",
        "session",
        "api_key",
        "apikey",
    }
)

# Catch bearer tokens / JWT-looking strings that leak into free-text fields.
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9._\-]{10,}\b")

_REDACTED = "***REDACTED***"


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        value = _BEARER_RE.sub("Bearer " + _REDACTED, value)
        value = _JWT_RE.sub(_REDACTED, value)
        return value
    if isinstance(value, dict):
        return {k: (_REDACTED if k.lower() in _SENSITIVE_KEYS else _scrub(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_scrub(v) for v in value)
    return value


def _redact_processor(_logger: object, _name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    """structlog processor: redact sensitive keys/values from every event."""
    return {
        key: (_REDACTED if key.lower() in _SENSITIVE_KEYS else _scrub(val))
        for key, val in event_dict.items()
    }


def configure_logging(level: str = "INFO", fmt: str = "console") -> None:
    """Configure structlog + stdlib logging. Idempotent."""
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, level, logging.INFO),
    )

    shared = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _redact_processor,
        structlog.processors.StackInfoRenderer(),
    ]

    renderer = (
        structlog.processors.JSONRenderer()
        if fmt == "json"
        else structlog.dev.ConsoleRenderer(colors=False)
    )

    structlog.configure(
        processors=[*shared, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level, logging.INFO)),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
