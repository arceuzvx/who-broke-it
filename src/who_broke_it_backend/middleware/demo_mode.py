"""Demo mode middleware: rate limiting + replay mode."""

from __future__ import annotations

import time
from collections import defaultdict

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from who_broke_it_backend.config import settings


class RateLimiter:
    """Simple in-memory rate limiter per IP."""

    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: dict[str, list[float]] = defaultdict(list)

    def is_allowed(self, ip: str) -> bool:
        now = time.time()
        # Clean old entries
        self.requests[ip] = [
            ts for ts in self.requests[ip] if now - ts < self.window_seconds
        ]
        if len(self.requests[ip]) >= self.max_requests:
            return False
        self.requests[ip].append(now)
        return True


_rate_limiter = RateLimiter(
    max_requests=settings.rate_limit_per_ip,
    window_seconds=settings.rate_limit_window_seconds,
)


async def demo_mode_middleware(request: Request, call_next):
    """Apply demo mode restrictions: rate limiting, upload caps."""
    # Get client IP
    client_ip = request.client.host if request.client else "unknown"

    # Rate limiting on investigate and chat endpoints
    if (
        request.url.path
        in (
            "/investigate",
            "/chat",
        )
        or "/investigate" in request.url.path
    ):
        if not _rate_limiter.is_allowed(client_ip):
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Please wait before making more requests."
                },
            )

    # Upload caps on evidence upload
    if request.url.path == "/evidence/upload" and request.method == "POST":
        content_length = request.headers.get("content-length")
        if content_length:
            max_bytes = settings.max_upload_size_mb * 1024 * 1024
            if int(content_length) > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": f"Upload exceeds maximum size of {settings.max_upload_size_mb}MB"
                    },
                )

    return await call_next(request)


def setup_demo_mode_middleware(app: FastAPI):
    """Add demo mode middleware if enabled."""
    if settings.demo_mode:
        app.middleware("http")(demo_mode_middleware)
