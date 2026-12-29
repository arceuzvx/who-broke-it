from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from who_broke_it_backend.api.routes import (
    agents,
    auth,
    cases,
    chat,
    correlation,
    evidence,
    graph,
    health,
    jobs,
    reports,
    schema_mappings,
)
from who_broke_it_backend.config import settings
from who_broke_it_backend.database import get_db  # noqa: F401 - Import for dependency registration
from who_broke_it_backend.middleware import (
    setup_error_handlers,
    setup_security_middleware,
)

# Maximum request body size: 10 MB
MAX_REQUEST_SIZE_BYTES = 10 * 1024 * 1024


async def request_size_middleware(request: Request, call_next):
    """
    Middleware to enforce maximum request body size.

    Returns HTTP 413 Content Too Large if:
    - Content-Length header exceeds limit, OR
    - Actual body bytes read exceed limit (for chunked/missing Content-Length)

    For requests without Content-Length, the body is read and counted.
    If it exceeds the limit, a 413 response is returned before processing.
    """
    content_length = request.headers.get("content-length")

    # Fast path: check Content-Length if present
    if content_length is not None:
        try:
            content_length_int = int(content_length)
            if content_length_int > MAX_REQUEST_SIZE_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": f"Request body exceeds maximum size of {MAX_REQUEST_SIZE_BYTES} bytes"
                    },
                )
        except ValueError:
            # Invalid Content-Length header - will be caught by body counting below
            pass

    # For requests without Content-Length or with invalid value,
    # we need to receive the body and count bytes
    # This handles chunked transfer encoding and missing headers
    try:
        # Receive body with limit enforcement
        body = await request.body()
        if len(body) > MAX_REQUEST_SIZE_BYTES:
            return JSONResponse(
                status_code=413,
                content={
                    "detail": f"Request body exceeds maximum size of {MAX_REQUEST_SIZE_BYTES} bytes"
                },
            )

        # Store body for downstream handlers (Starlette/FastAPI pattern)
        async def receive_override():
            return {"type": "http.request", "body": body}

        request._receive = receive_override
    except (RuntimeError, OSError):
        # If body reception fails due to network/connection issues,
        # let downstream error handling deal with it
        pass

    return await call_next(request)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    from contextlib import asynccontextmanager

    from who_broke_it_backend.database.session import get_async_session_factory
    from who_broke_it_backend.services.job_worker import InvestigationJobWorker

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Start/stop the in-process background job worker and seed demo case."""

        import os

        worker = None
        if not os.environ.get("DISABLE_JOB_WORKER"):
            worker = InvestigationJobWorker(get_async_session_factory())
            worker.start()
            app.state.job_worker = worker
        else:
            app.state.job_worker = None

        # Seed demo case if DEMO_MODE=1
        if settings.demo_mode:
            import asyncio

            from scripts.seed_demo_case import seed_demo_case

            asyncio.create_task(seed_demo_case(settings.database_url))

        try:
            yield
        finally:
            if worker is not None:
                await worker.stop()

    app = FastAPI(
        title=settings.app_name,
        description="Cybersecurity incident investigation platform",
        version="0.1.0",
        debug=settings.debug,
        lifespan=lifespan,
    )

    # Add request size middleware
    app.middleware("http")(request_size_middleware)

    # Add security middleware (CORS, security headers, rate limiting)
    setup_security_middleware(app)

    # Add demo mode middleware (rate limiting, upload caps)
    from who_broke_it_backend.middleware.demo_mode import setup_demo_mode_middleware

    setup_demo_mode_middleware(app)

    # Add error handlers
    setup_error_handlers(app)

    # Include routers
    app.include_router(health.router)
    app.include_router(evidence.router)
    app.include_router(correlation.router)
    app.include_router(graph.router)
    app.include_router(agents.router)
    app.include_router(reports.router)
    app.include_router(chat.router)
    app.include_router(auth.router)
    app.include_router(cases.router)
    app.include_router(schema_mappings.router)
    app.include_router(jobs.router)

    return app


app = create_app()


@app.get("/")
def root() -> dict:
    """Root endpoint returning basic application info."""
    return {
        "name": settings.app_name,
        "version": "0.1.0",
        "status": "running",
    }
