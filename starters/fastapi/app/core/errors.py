"""Centralized error handling that never leaks internals.

Security philosophy:
- fail-closed: unexpected exceptions return a generic 500 with NO stack trace,
  message, or internal detail in the response body.
- a correlation id is attached so operators can find the full detail in logs
  (which DO capture the exception server-side), without exposing it to clients.

OWASP refs: A05:2021 Security Misconfiguration (verbose errors), A09:2021
Logging/Monitoring. Avoids information disclosure (CWE-209).
"""

from __future__ import annotations

import uuid

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger

log = get_logger("errors")


class AppError(Exception):
    """Domain error with a client-safe message and explicit status code."""

    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _error_body(message: str, correlation_id: str, errors: object | None = None) -> dict:
    body: dict = {"error": {"message": message, "correlation_id": correlation_id}}
    if errors is not None:
        body["error"]["details"] = errors
    return body


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        cid = getattr(request.state, "correlation_id", uuid.uuid4().hex)
        # Domain errors are intentionally surfaced (they are client-safe).
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(exc.message, cid),
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        cid = getattr(request.state, "correlation_id", uuid.uuid4().hex)
        # Pydantic validation errors are safe to relay (field-level), but we
        # strip any echoed input value to avoid reflecting attacker payloads.
        safe = [
            {"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")}
            for e in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=_error_body("request validation failed", cid, errors=safe),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        cid = getattr(request.state, "correlation_id", uuid.uuid4().hex)
        # Use the framework-provided (already generic) message; do not enrich.
        message = exc.detail if isinstance(exc.detail, str) else "request failed"
        return JSONResponse(status_code=exc.status_code, content=_error_body(message, cid))

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        cid = getattr(request.state, "correlation_id", uuid.uuid4().hex)
        # Full detail goes to logs ONLY. Client gets a generic message.
        log.error(
            "unhandled_exception",
            correlation_id=cid,
            exc_type=type(exc).__name__,
            path=request.url.path,
            method=request.method,
            exc_info=True,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_body("internal server error", cid),
        )
