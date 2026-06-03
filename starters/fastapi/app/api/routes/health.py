"""Liveness / readiness endpoints.

/health is intentionally minimal and unauthenticated: it returns a static OK so
load balancers can probe it without exposing version/build/internal state
(avoid information disclosure). /ready verifies a DB round-trip.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health", status_code=status.HTTP_200_OK)
def health() -> dict[str, str]:
    """Liveness probe. No internal details leaked."""
    return {"status": "ok"}


@router.get("/ready", status_code=status.HTTP_200_OK)
def ready(db: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness probe: confirm the DB is reachable via a parameter-free ping."""
    db.execute(text("SELECT 1"))
    return {"status": "ready"}
