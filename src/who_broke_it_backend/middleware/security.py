"""Phase 7: Security middleware.

Provides security headers, CORS configuration, and error handling.
"""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


def setup_security_middleware(app: FastAPI):
    """Configure security middleware for the application.

    Args:
        app: FastAPI application
    """
    # CORS configuration
    allowed_origins = [
        origin.strip()
        for origin in os.environ.get(
            "ALLOWED_ORIGINS",
            "http://localhost:8080,http://localhost:5173,http://localhost:3000,"
            "http://127.0.0.1:8080,http://127.0.0.1:5173,http://127.0.0.1:3000",
        ).split(",")
    ]

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,  # Cache preflight for 10 minutes
    )

    # Security headers middleware
    app.add_middleware(SecurityHeadersMiddleware)

    # Rate limiting middleware
    from who_broke_it_backend.middleware.rate_limit import RateLimitMiddleware

    app.add_middleware(RateLimitMiddleware)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Middleware to add security headers to responses."""

    async def dispatch(self, request: Request, call_next):
        """Add security headers to response.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response with security headers
        """
        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=()"
        )

        # Remove server identification headers (ignore if not present)
        try:
            del response.headers["Server"]
        except KeyError:
            pass
        try:
            del response.headers["X-Powered-By"]
        except KeyError:
            pass

        return response


async def generic_error_handler(request: Request, call_next):
    """Handle errors with generic responses.

    This prevents leaking internal error details to clients.

    Args:
        request: Incoming request
        call_next: Next middleware/handler

    Returns:
        Response or error response
    """
    import logging

    logger = logging.getLogger(__name__)

    try:
        return await call_next(request)
    except Exception:
        # Log the full error internally (would use proper logging in prod)
        logger.exception("Unhandled exception")

        # Return generic error to client
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal error occurred. Please try again later.",
                "error_code": "INTERNAL_ERROR",
            },
        )


def setup_error_handlers(app: FastAPI):
    """Configure error handlers for the application.

    Args:
        app: FastAPI application
    """
    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException as StarletteHTTPException

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        """Handle HTTP exceptions with generic messages."""
        # Don't expose internal details
        if exc.status_code >= 500:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "detail": "An internal error occurred.",
                    "error_code": "INTERNAL_ERROR",
                },
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ):
        """Handle validation errors with generic messages."""
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Request validation failed.",
                "error_code": "VALIDATION_ERROR",
            },
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        """Handle all other exceptions with generic messages."""
        import logging

        logger = logging.getLogger(__name__)
        logger.exception("Unhandled exception")
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal error occurred. Please try again later.",
                "error_code": "INTERNAL_ERROR",
            },
        )


# Import os at module level for CORS setup
import os
