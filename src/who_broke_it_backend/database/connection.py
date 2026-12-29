from datetime import UTC, datetime

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from who_broke_it_backend.config import settings

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
)

# Register SQLite custom function for now() to support PostgreSQL-style server_default
if "sqlite" in settings.database_url:

    @event.listens_for(engine, "connect")
    def register_sqlite_now(dbapi_connection, connection_record):
        """Register now() function for SQLite to support func.now() server defaults."""

        def now_fn():
            return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")

        dbapi_connection.create_function("now", 0, now_fn)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


def check_database_connection() -> bool:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    return True
