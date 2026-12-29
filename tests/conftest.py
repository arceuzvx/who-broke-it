import os

import pytest

# Set test DATABASE_URL before importing app (which creates async engine)
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"

# Disable rate limiting in tests
os.environ["DISABLE_RATE_LIMITING"] = "1"
os.environ["DISABLE_JOB_WORKER"] = "1"

# Set test auth secret before importing app (which imports auth module)
os.environ["AUTH_SECRET_KEY"] = "test-secret-key-for-testing-only"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from who_broke_it_backend import models  # noqa: F401 - Import models
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.main import app


@pytest.fixture(scope="session")
def test_engine():
    """Create an in-memory SQLite database for testing."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session(test_engine):
    """Create a test database session."""
    TestingSessionLocal = sessionmaker(
        bind=test_engine,
        autoflush=False,
        expire_on_commit=False,
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
async def async_session():
    """Create an async database session for async tests."""
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async_session_maker = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    async with async_session_maker() as session:
        yield session

    await engine.dispose()


@pytest.fixture
def client(db_session):
    """Create a test client with database dependency override."""

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    from who_broke_it_backend.database.session import get_db

    app.dependency_overrides = {get_db: override_get_db}
    yield TestClient(app)
    app.dependency_overrides = {}


@pytest.fixture(scope="session", autouse=True)
def _app_async_db_schema():
    """Create the schema on the app's default async engine too.

    Async routes (chat, correlation, agents) use get_async_db, whose engine
    points at settings.database_url - separate from the sync test engine.
    Without this, async routes see a database without tables.
    """
    import asyncio

    from who_broke_it_backend.database import session as db_session_mod
    from who_broke_it_backend.database.connection import Base

    engine = db_session_mod._async_engine

    async def _create():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_create())


@pytest.fixture
async def async_client(async_session, test_engine):
    """Create an async test client with database dependency override."""
    from httpx import ASGITransport, AsyncClient
    from sqlalchemy.orm import sessionmaker

    from who_broke_it_backend.database.connection import Base
    from who_broke_it_backend.database.session import get_async_db, get_db
    from who_broke_it_backend.main import app

    # Create tables for sync engine too
    Base.metadata.create_all(bind=test_engine)

    # Override sync session
    TestSessionLocal = sessionmaker(bind=test_engine, class_=Session)

    def override_get_db():
        session = TestSessionLocal()
        try:
            yield session
        finally:
            session.close()

    # Override async session
    def override_get_async_db():
        try:
            yield async_session
        finally:
            pass

    app.dependency_overrides = {
        get_db: override_get_db,
        get_async_db: override_get_async_db,
    }

    # Use the app's async database
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides = {}


@pytest.fixture
async def case_factory(async_session):
    """Factory to create cases with optional events."""
    from who_broke_it_backend.models.case import Case

    async def _create_case(
        name="Test Case", description="Test case", status="open", owner_id="test-user"
    ):
        case = Case(
            name=name, description=description, status=status, owner_id=owner_id
        )
        async_session.add(case)
        await async_session.commit()
        return case

    return _create_case
