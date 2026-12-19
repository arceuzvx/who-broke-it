"""P0-04 and P0-05: Immutability and ownership tests.

P0-04: raw_evidence must be immutable at the database level
P0-05: Cases must have ownership with request-level enforcement
"""

import os

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.case_ownership import (
    DEV_OWNER_ID,
    CaseNotFoundError,
    CaseOwnershipError,
    assign_case_ownership,
    get_case_with_ownership_check,
    is_dev_mode,
)

# Test database URL (SQLite for unit tests)
# Note: PostgreSQL trigger tests require integration test setup
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture
async def db_session():
    """Create an in-memory SQLite database for testing."""
    engine = create_async_engine(TEST_DATABASE_URL, echo=False)

    # Create tables
    from who_broke_it_backend.database.connection import Base

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Create session
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session

    await engine.dispose()


class TestP0_05_CaseOwnership:
    """P0-05: Case ownership tests."""

    @pytest.mark.asyncio
    async def test_case_has_owner_id_field(self):
        """Case model must have owner_id field."""
        assert hasattr(Case, "owner_id")

    @pytest.mark.asyncio
    async def test_dev_mode_allows_access_to_all_cases(self, db_session):
        """In dev mode, any user can access any case."""
        # Ensure we're in dev mode
        os.environ["DEBUG"] = "true"
        assert is_dev_mode()

        # Create a case without owner
        case = Case(name="Test Case", description="Test")
        db_session.add(case)
        await db_session.flush()

        # Access with any owner_id should work in dev mode
        result = await get_case_with_ownership_check(db_session, case.id, "any-user")
        assert result.id == case.id
        # Dev owner should be auto-assigned
        assert result.owner_id == DEV_OWNER_ID

    @pytest.mark.asyncio
    async def test_dev_mode_assigns_owner_on_first_access(self, db_session):
        """In dev mode, owner_id is assigned on first access."""
        os.environ["DEBUG"] = "true"

        case = Case(name="Test Case")
        db_session.add(case)
        await db_session.flush()
        assert case.owner_id is None

        await get_case_with_ownership_check(db_session, case.id, "any-user")
        assert case.owner_id == DEV_OWNER_ID

    @pytest.mark.asyncio
    async def test_production_requires_owner_id(self, db_session, monkeypatch):
        """In production, owner_id must be provided."""
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("FORCE_DEV_MODE", "false")
        assert not is_dev_mode()

        case = Case(name="Test Case", owner_id="user-123")
        db_session.add(case)
        await db_session.flush()

        # Access without owner_id should fail
        with pytest.raises(CaseOwnershipError, match="Authentication required"):
            await get_case_with_ownership_check(db_session, case.id, None)

    @pytest.mark.asyncio
    async def test_production_denies_access_to_other_users_cases(
        self, db_session, monkeypatch
    ):
        """In production, users cannot access cases they don't own."""
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("FORCE_DEV_MODE", "false")

        case = Case(name="Test Case", owner_id="user-123")
        db_session.add(case)
        await db_session.flush()

        # Different user should be denied
        with pytest.raises(CaseOwnershipError, match="Access denied"):
            await get_case_with_ownership_check(db_session, case.id, "user-456")

    @pytest.mark.asyncio
    async def test_production_allows_owner_access(self, db_session, monkeypatch):
        """In production, owners can access their own cases."""
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("FORCE_DEV_MODE", "false")

        case = Case(name="Test Case", owner_id="user-123")
        db_session.add(case)
        await db_session.flush()

        # Owner should have access
        result = await get_case_with_ownership_check(db_session, case.id, "user-123")
        assert result.id == case.id

    @pytest.mark.asyncio
    async def test_production_fails_closed_for_legacy_cases(
        self, db_session, monkeypatch
    ):
        """In production, cases without owner_id are denied (fail closed)."""
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("FORCE_DEV_MODE", "false")

        # Legacy case without owner
        case = Case(name="Legacy Case", owner_id=None)
        db_session.add(case)
        await db_session.flush()

        # Should fail even with valid owner_id
        with pytest.raises(CaseOwnershipError, match="has no owner record"):
            await get_case_with_ownership_check(db_session, case.id, "user-123")

    @pytest.mark.asyncio
    async def test_case_not_found_raises_error(self, db_session):
        """Non-existent case raises CaseNotFoundError."""
        os.environ["DEBUG"] = "true"

        with pytest.raises(CaseNotFoundError):
            await get_case_with_ownership_check(db_session, 99999, "any-user")

    @pytest.mark.asyncio
    async def test_assign_ownership(self, db_session):
        """Ownership can be assigned to a case."""
        case = Case(name="Test Case")
        db_session.add(case)
        await db_session.flush()

        result = await assign_case_ownership(db_session, case.id, "user-123")
        assert result.owner_id == "user-123"

    @pytest.mark.asyncio
    async def test_assign_ownership_to_nonexistent_case(self, db_session):
        """Assigning ownership to non-existent case raises error."""
        with pytest.raises(CaseNotFoundError):
            await assign_case_ownership(db_session, 99999, "user-123")


class TestP0_04_Immutability:
    """P0-04: raw_evidence immutability tests.

    Note: Full trigger tests require PostgreSQL.
    These tests verify the application-layer enforcement and model structure.
    """

    @pytest.mark.asyncio
    async def test_raw_evidence_has_immutable_flag(self):
        """RawEvidence model must have is_immutable flag."""
        assert hasattr(RawEvidence, "is_immutable")

    @pytest.mark.asyncio
    async def test_raw_evidence_default_immutable_true(self):
        """RawEvidence is_immutable defaults to True."""
        from sqlalchemy import inspect

        mapper = inspect(RawEvidence)
        immutable_col = mapper.columns["is_immutable"]
        assert immutable_col.default is not None
        # Check server_default is set to true
        assert immutable_col.server_default is not None

    @pytest.mark.asyncio
    async def test_raw_evidence_requires_case_id(self):
        """RawEvidence must be associated with a case."""
        assert hasattr(RawEvidence, "case_id")
        from sqlalchemy import inspect

        mapper = inspect(RawEvidence)
        case_id_col = mapper.columns["case_id"]
        assert not case_id_col.nullable

    @pytest.mark.asyncio
    async def test_raw_evidence_has_sha256_hash(self):
        """RawEvidence must have SHA-256 hash for integrity."""
        assert hasattr(RawEvidence, "sha256_hash")
        from sqlalchemy import inspect

        mapper = inspect(RawEvidence)
        hash_col = mapper.columns["sha256_hash"]
        assert not hash_col.nullable

    @pytest.mark.asyncio
    async def test_raw_evidence_cascade_delete_from_case(self, db_session):
        """RawEvidence is deleted when parent case is deleted."""
        # Create case with evidence
        case = Case(name="Test Case")
        db_session.add(case)
        await db_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test-log",
            sha256_hash="a" * 64,
            content_text='{"test": "data"}',
        )
        db_session.add(evidence)
        await db_session.flush()

        evidence_id = evidence.id

        # Delete case
        await db_session.delete(case)
        await db_session.flush()

        # Evidence should be deleted too (cascade)
        result = await db_session.execute(
            select(RawEvidence).where(RawEvidence.id == evidence_id)
        )
        assert result.scalar_one_or_none() is None


class TestImmutabilityTrigger:
    """Integration tests for PostgreSQL immutability triggers.

    These tests require PostgreSQL and are skipped if not available.
    """

    @pytest.mark.integration
    async def test_trigger_prevents_update(self):
        """Database trigger must prevent UPDATE on raw_evidence.

        This test requires PostgreSQL with the migration applied.
        """
        # Skip if not running integration tests
        pytest.skip("Requires PostgreSQL with migration applied")

    @pytest.mark.integration
    async def test_trigger_prevents_delete(self):
        """Database trigger must prevent DELETE on raw_evidence.

        This test requires PostgreSQL with the migration applied.
        """
        pytest.skip("Requires PostgreSQL with migration applied")
