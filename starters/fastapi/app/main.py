"""Application factory + ASGI app.

Wires every defense-in-depth layer in a deliberate order:
  request context (correlation id) -> security headers -> trusted hosts ->
  CORS -> rate limiting -> routers -> centralized error handlers.

Includes a lifespan handler that performs startup init and GRACEFUL SHUTDOWN
(disposes the DB connection pool). Uvicorn handles SIGTERM/SIGINT and drains
in-flight requests before the lifespan shutdown runs.

OWASP refs throughout: A01, A02, A03, A04, A05, A07, A09:2021.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.routes import auth as auth_routes
from app.api.routes import health as health_routes
from app.api.routes import notes as notes_routes
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit import limiter
from app.db.session import engine, init_db
from app.middleware.request_context import RequestContextMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    log = get_logger("lifespan")
    log.info("startup", environment=settings.environment)
    # In production, prefer Alembic migrations over create_all.
    init_db()
    try:
        yield
    finally:
        # GRACEFUL SHUTDOWN: release the DB connection pool cleanly.
        log.info("shutdown")
        engine.dispose()


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(level=settings.log_level, fmt=settings.log_format)

    # Disable interactive docs in production (reduce attack surface / info leak).
    docs_url = None if settings.is_production else "/docs"
    redoc_url = None if settings.is_production else "/redoc"
    openapi_url = None if settings.is_production else "/openapi.json"

    app = FastAPI(
        title="saltycodestudio fort — FastAPI",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )

    # --- Rate limiting (slowapi) ---
    app.state.limiter = limiter

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limit_handler(request, exc):  # type: ignore[no-untyped-def]
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"error": {"message": "rate limit exceeded"}},
        )

    # --- Middleware ---
    # Starlette applies middleware in REVERSE order of registration, so the LAST
    # added runs FIRST (outermost). We add inner-to-outer here.
    app.add_middleware(SlowAPIMiddleware)

    # CORS: strict allow-list. allow_credentials with an explicit origin list
    # ONLY (never "*" with credentials — the browser/spec forbids it and it is
    # a security footgun). Empty list => effectively deny cross-origin.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allow_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
        expose_headers=["X-Correlation-Id", "X-CSRF-Token"],
        max_age=600,
    )

    # Host header allow-list (Host header injection / cache poisoning defense).
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)

    # Security headers (HSTS only when HTTPS/prod).
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_production)

    # Correlation id + access log — OUTERMOST so every response gets the id.
    app.add_middleware(RequestContextMiddleware)

    # --- Centralized error handlers (no internal leakage) ---
    register_exception_handlers(app)

    # --- Routers ---
    app.include_router(health_routes.router)
    app.include_router(auth_routes.router)
    app.include_router(notes_routes.router)

    return app


app = create_app()
