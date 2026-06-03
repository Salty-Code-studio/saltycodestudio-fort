"""Test fixtures. Sets safe, non-secret env BEFORE importing the app so the
fail-closed config validator passes with throwaway test secrets."""

from __future__ import annotations

import os
import secrets

import pytest

# Provide distinct, strong, non-placeholder secrets for the test process.
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("SESSION_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("CSRF_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_fort.db")
os.environ.setdefault("CORS_ALLOW_ORIGINS", "http://localhost:3000")
# Starlette's TestClient sends Host: testserver; it must be in the allow-list or
# TrustedHostMiddleware returns 400 before any route runs.
os.environ.setdefault("TRUSTED_HOSTS", "testserver,localhost,127.0.0.1")
# Generous limits so functional tests don't trip the rate limiter.
os.environ.setdefault("RATE_LIMIT_DEFAULT", "1000/minute")
os.environ.setdefault("RATE_LIMIT_AUTH", "1000/minute")

from fastapi.testclient import TestClient  # noqa: E402

from app.db.session import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c
