from collections.abc import AsyncIterator, Generator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from who_broke_it_backend.config import settings
from who_broke_it_backend.database.connection import SessionLocal


def get_db() -> Generator[Session, None, None]:
    """
    Dependency for getting a database session.

    Yields a session and ensures it is closed after use.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Type alias for dependency injection
DbSession = Annotated[Session, Depends(get_db)]


def _async_database_url() -> str:
    url = settings.database_url
    # Plain sqlite:// URLs are sync-only; async sessions need aiosqlite.
    if url.startswith("sqlite://"):
        return url.replace("sqlite://", "sqlite+aiosqlite://", 1)
    # psycopg3 serves both sync and async SQLAlchemy dialects.
    return url


_async_engine = create_async_engine(_async_database_url(), pool_pre_ping=True)

# Register SQLite custom function for now() to support PostgreSQL-style server_default
if "sqlite" in _async_database_url():

    @event.listens_for(_async_engine.sync_engine, "connect")
    def register_sqlite_now(dbapi_connection, connection_record):
        """Register now() function for SQLite to support func.now() server defaults."""

        def now_fn():
            return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")

        dbapi_connection.create_function("now", 0, now_fn)


_async_session_maker = async_sessionmaker(
    _async_engine, class_=AsyncSession, expire_on_commit=False
)


# Public accessor: tools and background flows that must NOT share the
# request-scoped session (concurrent operations on one AsyncSession raise
# "provisioning a new connection") open short-lived sessions from this.
def get_async_session_factory() -> async_sessionmaker:
    return _async_session_maker


async def get_async_db() -> AsyncIterator[AsyncSession]:
    """
    Dependency for async database sessions.

    The correlation engine and agent orchestrator are async-session-native
    (they ``await`` session operations, matching the service-level tests);
    async routes must use this dependency, not the sync one.
    """
    async with _async_session_maker() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


AsyncDbSession = Annotated[AsyncSession, Depends(get_async_db)]
