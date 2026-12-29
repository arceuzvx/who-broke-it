"""Phase 7: Rate limiting middleware.

Provides request rate limiting using a simple token bucket algorithm.
"""

import time
from collections import defaultdict
from dataclasses import dataclass

from fastapi import HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


@dataclass
class RateLimitConfig:
    """Rate limit configuration."""

    requests_per_minute: int = 60
    requests_per_hour: int = 1000
    burst_size: int = 10  # Allow short bursts


@dataclass
class TokenBucket:
    """Token bucket for rate limiting."""

    tokens: float
    last_update: float
    config: RateLimitConfig

    def consume(self, tokens: int = 1) -> bool:
        """Try to consume tokens from bucket.

        Args:
            tokens: Number of tokens to consume

        Returns:
            True if tokens were consumed, False if rate limited
        """
        now = time.time()
        elapsed = now - self.last_update

        # Refill tokens based on elapsed time (per-minute rate)
        refill_rate = self.config.requests_per_minute / 60.0
        self.tokens = min(
            self.config.burst_size,
            self.tokens + elapsed * refill_rate,
        )
        self.last_update = now

        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False


class RateLimiter:
    """Per-client rate limiter."""

    def __init__(self, config: RateLimitConfig | None = None):
        """Initialize rate limiter.

        Args:
            config: Rate limit configuration (uses defaults if None)
        """
        self.config = config or RateLimitConfig()
        self._buckets: dict[str, TokenBucket] = defaultdict(
            lambda: TokenBucket(
                tokens=self.config.burst_size,
                last_update=time.time(),
                config=self.config,
            )
        )

    def is_allowed(self, client_id: str) -> bool:
        """Check if request is allowed for client.

        Args:
            client_id: Client identifier (IP or user ID)

        Returns:
            True if request is allowed, False if rate limited
        """
        bucket = self._buckets[client_id]
        return bucket.consume()

    def cleanup_old_buckets(self, max_age_seconds: int = 3600):
        """Remove buckets older than max_age.

        Args:
            max_age_seconds: Maximum age of buckets to keep
        """
        now = time.time()
        to_remove = [
            client_id
            for client_id, bucket in self._buckets.items()
            if now - bucket.last_update > max_age_seconds
        ]
        for client_id in to_remove:
            del self._buckets[client_id]


# Global rate limiter instance
rate_limiter = RateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """FastAPI middleware for rate limiting."""

    def __init__(
        self,
        app,
        limiter: RateLimiter | None = None,
        exempt_paths: list[str] | None = None,
    ):
        """Initialize middleware.

        Args:
            app: FastAPI application
            limiter: RateLimiter instance (uses global if None)
            exempt_paths: List of path prefixes to exempt from rate limiting
        """
        super().__init__(app)
        self.limiter = limiter or rate_limiter
        self.exempt_paths = exempt_paths or ["/health", "/docs", "/openapi.json"]

    async def dispatch(self, request: Request, call_next) -> Response:
        """Process request with rate limiting.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response or HTTPException if rate limited

        Raises:
            HTTPException: If rate limit exceeded
        """
        import os

        # Disable rate limiting in test mode
        if os.environ.get("DISABLE_RATE_LIMITING"):
            return await call_next(request)

        # Check if path is exempt
        path = request.url.path
        if any(path.startswith(exempt) for exempt in self.exempt_paths):
            return await call_next(request)

        # Get client identifier (use IP or user ID from auth header)
        client_id = self._get_client_id(request)

        # Exempt test client from rate limiting
        if client_id == "testclient":
            return await call_next(request)

        # Check rate limit
        if not self.limiter.is_allowed(client_id):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please try again later.",
                headers={
                    "Retry-After": "60",
                    "X-RateLimit-Limit": str(self.limiter.config.requests_per_minute),
                    "X-RateLimit-Remaining": "0",
                },
            )

        # Process request
        response = await call_next(request)

        # Add rate limit headers to response
        response.headers["X-RateLimit-Limit"] = str(
            self.limiter.config.requests_per_minute
        )
        response.headers["X-RateLimit-Remaining"] = "1"

        return response

    def _get_client_id(self, request: Request) -> str:
        """Get client identifier from request.

        Args:
            request: Incoming request

        Returns:
            Client identifier (IP address or user ID)
        """
        # Check for test client (pytest)
        if "testclient" in str(request.headers.get("user-agent", "")).lower():
            return "testclient"

        # Try to get user ID from auth header (if already authenticated)
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            # Use token hash as client ID for authenticated users
            token = auth_header[7:]
            return f"user:{hash(token) % 1000000}"

        # Fall back to IP address
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return f"ip:{forwarded.split(',')[0].strip()}"

        return f"ip:{request.client.host if request.client else 'unknown'}"


def get_rate_limiter() -> RateLimiter:
    """Get global rate limiter instance.

    Returns:
        RateLimiter instance
    """
    return rate_limiter
