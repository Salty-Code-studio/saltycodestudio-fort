"""SQLAlchemy engine/session wiring.

Security philosophy:
- parameterized queries ONLY. We use the SQLAlchemy ORM / Core, which binds
  parameters and never string-concatenates user input into SQL (prevents
  SQL injection — OWASP A03:2021 Injection). NEVER use raw f-string SQL.
- the DB session is a per-request dependency and is always closed (no leaks).
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

settings = get_settings()

# check_same_thread is a SQLite-only flag; harmless to compute conditionally.
_connect_args = (
    {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
)

engine = create_engine(
    settings.database_url,
    connect_args=_connect_args,
    pool_pre_ping=True,
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    """Declarative base for ORM models."""


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields a scoped DB session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables. In production use Alembic migrations instead of create_all."""
    # Import models so they are registered on Base.metadata before create_all.
    from app.models import user as _user  # noqa: F401
    from app.models import note as _note  # noqa: F401

    Base.metadata.create_all(bind=engine)
