import uvicorn

from who_broke_it_backend.config import settings


def main() -> None:
    """Run the application with uvicorn."""
    uvicorn.run(
        "who_broke_it_backend.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
    )
