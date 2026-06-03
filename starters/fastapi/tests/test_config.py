"""Tests for the fail-closed config validator."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings

_STRONG_A = "A" * 40 + "alpha"
_STRONG_B = "B" * 40 + "bravo"
_STRONG_C = "C" * 40 + "charlie"


def test_rejects_short_secret():
    with pytest.raises(ValidationError):
        Settings(
            jwt_secret="too-short",
            session_secret=_STRONG_B,
            csrf_secret=_STRONG_C,
        )


def test_rejects_placeholder_secret():
    with pytest.raises(ValidationError):
        Settings(
            jwt_secret="CHANGE_ME_" + "x" * 40,
            session_secret=_STRONG_B,
            csrf_secret=_STRONG_C,
        )


def test_rejects_duplicate_secrets():
    with pytest.raises(ValidationError):
        Settings(jwt_secret=_STRONG_A, session_secret=_STRONG_A, csrf_secret=_STRONG_C)


def test_production_requires_secure_cookie():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            jwt_secret=_STRONG_A,
            session_secret=_STRONG_B,
            csrf_secret=_STRONG_C,
            cookie_secure=False,
            trusted_hosts="api.example.com",
        )


def test_production_rejects_wildcard_cors():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            jwt_secret=_STRONG_A,
            session_secret=_STRONG_B,
            csrf_secret=_STRONG_C,
            cookie_secure=True,
            cors_allow_origins="*",
            trusted_hosts="api.example.com",
        )


def test_samesite_none_requires_secure():
    with pytest.raises(ValidationError):
        Settings(
            jwt_secret=_STRONG_A,
            session_secret=_STRONG_B,
            csrf_secret=_STRONG_C,
            cookie_samesite="none",
            cookie_secure=False,
        )


def test_valid_dev_config():
    s = Settings(
        jwt_secret=_STRONG_A,
        session_secret=_STRONG_B,
        csrf_secret=_STRONG_C,
        cors_allow_origins="http://localhost:3000",
    )
    assert s.cors_allow_origins == ["http://localhost:3000"]
    assert not s.is_production
