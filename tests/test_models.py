"""Tests for database models."""

from datetime import UTC, datetime

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.entity import Entity
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


def test_create_case(db_session):
    """Test creating a case."""
    case = Case(
        name="Test Investigation",
        description="Test case for investigation",
        status="open",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    assert case.id is not None
    assert case.name == "Test Investigation"
    assert case.status == "open"
    assert case.created_at is not None


def test_create_raw_evidence(db_session):
    """Test creating immutable raw evidence."""
    case = Case(name="Evidence Test Case")
    db_session.add(case)
    db_session.commit()

    evidence = RawEvidence(
        case_id=case.id,
        source_type="log_file",
        source_id="/var/log/auth.log",
        sha256_hash="a" * 64,  # 64 character hash
        content_text="Sample log content",
        content_size_bytes=18,
        is_immutable=True,
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    assert evidence.id is not None
    assert evidence.case_id == case.id
    assert evidence.is_immutable is True
    assert evidence.ingested_at is not None


def test_create_event_with_raw_evidence_reference(db_session):
    """Test that events reference their originating raw evidence."""
    case = Case(name="Event Test Case")
    db_session.add(case)
    db_session.commit()

    evidence = RawEvidence(
        case_id=case.id,
        source_type="log_file",
        source_id="/var/log/auth.log",
        sha256_hash="b" * 64,
        content_text="Log entry",
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    event = Event(
        case_id=case.id,
        raw_evidence_id=evidence.id,
        timestamp=datetime(2026, 11, 22, 10, 0, 0, tzinfo=UTC),
        event_type="login",
        summary="User login detected",
        confidence=0.95,
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    assert event.id is not None
    assert event.raw_evidence_id == evidence.id
    assert event.raw_evidence == evidence
    assert event.case_id == case.id


def test_create_entity(db_session):
    """Test creating an entity."""
    case = Case(name="Entity Test Case")
    db_session.add(case)
    db_session.commit()

    entity = Entity(
        case_id=case.id,
        entity_type="user",
        name="admin",
        attributes={"uid": 0, "shell": "/bin/bash"},
    )
    db_session.add(entity)
    db_session.commit()
    db_session.refresh(entity)

    assert entity.id is not None
    assert entity.entity_type == "user"
    assert entity.name == "admin"
    assert entity.attributes == {"uid": 0, "shell": "/bin/bash"}


def test_raw_evidence_immutable_flag(db_session):
    """Test that raw evidence is marked as immutable by default."""
    case = Case(name="Immutable Test")
    db_session.add(case)
    db_session.commit()

    evidence = RawEvidence(
        case_id=case.id,
        source_type="config",
        source_id="/etc/passwd",
        sha256_hash="c" * 64,
        content_text="root:x:0:0:root:/root:/bin/bash",
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    # Verify immutable flag is set by default
    assert evidence.is_immutable is True
