"""Phase 3 correlation tests.

Tests for:
- P3-01: Timeline ordering with timestamp fields
- P3-04: Versioned sequence rules
- P3-05: Determinism (input hash → same output)
- P3-06: Claim type enum
"""

import pytest
from sqlalchemy import select

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.finding import Finding
from who_broke_it_backend.models.sequence_rule import SequenceRule
from who_broke_it_backend.services.correlation.sequence_detector import (
    RuntimeSequenceRule,
    SequenceDetectorService,
    SeverityLevel,
)
from who_broke_it_backend.services.correlation.timeline import TimelineService


class TestP3_01_TimelineOrdering:
    """P3-01: Timeline ordering with multiple timestamp fields."""

    @pytest.mark.asyncio
    async def test_event_has_three_timestamp_fields(self, async_session):
        """Event model must have timestamp, original_timestamp, and ingest_timestamp."""
        assert hasattr(Event, "timestamp")
        assert hasattr(Event, "original_timestamp")
        assert hasattr(Event, "ingest_timestamp")

    @pytest.mark.asyncio
    async def test_timeline_uses_documented_ordering(self, async_session):
        """Timeline orders by timestamp, then ingest_timestamp, then id."""
        # Create case
        case = Case(name="Timeline Test Case")
        async_session.add(case)
        await async_session.flush()

        # Create events with same timestamp but different ingest times
        from datetime import UTC, datetime, timedelta

        base_time = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)

        # Event 1: earliest ingest
        event1 = Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="authentication",
            summary="Event 1",
        )
        async_session.add(event1)
        await async_session.flush()

        # Event 2: later ingest
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=2,
            timestamp=base_time,  # Same timestamp
            ingest_timestamp=base_time + timedelta(seconds=1),
            event_type="login",
            summary="Event 2",
        )
        async_session.add(event2)
        await async_session.flush()

        # Event 3: different timestamp (later)
        event3 = Event(
            case_id=case.id,
            raw_evidence_id=3,
            timestamp=base_time + timedelta(seconds=10),
            ingest_timestamp=base_time + timedelta(seconds=2),
            event_type="resource_access",
            summary="Event 3",
        )
        async_session.add(event3)
        await async_session.flush()

        # Reconstruct timeline
        timeline_service = TimelineService(async_session)
        result = await timeline_service.reconstruct_timeline(
            case.id
        )  # Service methods are async

        # Verify ordering: event1, event2, event3
        assert len(result.events) == 3
        assert result.events[0].event_id == event1.id
        assert result.events[1].event_id == event2.id
        assert result.events[2].event_id == event3.id

    @pytest.mark.asyncio
    async def test_timeline_handles_gaps(self, async_session):
        """Timeline detects gaps larger than threshold."""
        from datetime import UTC, datetime, timedelta

        case = Case(name="Gap Test Case")
        async_session.add(case)
        await async_session.flush()

        base_time = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)

        # Event 1
        event1 = Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="authentication",
            summary="Event 1",
        )
        async_session.add(event1)
        await async_session.flush()

        # Event 2: 10 minutes later (gap > 5 minute threshold)
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=2,
            timestamp=base_time + timedelta(minutes=10),
            ingest_timestamp=base_time + timedelta(minutes=10),
            event_type="login",
            summary="Event 2",
        )
        async_session.add(event2)
        await async_session.flush()

        timeline_service = TimelineService(async_session, gap_threshold_seconds=300)
        result = await timeline_service.reconstruct_timeline(case.id)

        # Should detect 1 gap
        assert len(result.gaps) == 1
        gap = result.gaps[0]
        assert gap.duration_seconds == 600  # 10 minutes


class TestP3_04_SequenceRules:
    """P3-04: Versioned sequence rules stored as data."""

    @pytest.mark.asyncio
    async def test_sequence_rule_model_exists(self, async_session):
        """SequenceRule model must exist with required fields."""
        assert hasattr(SequenceRule, "rule_id")
        assert hasattr(SequenceRule, "version")
        assert hasattr(SequenceRule, "pattern")
        assert hasattr(SequenceRule, "time_window_seconds")
        assert hasattr(SequenceRule, "is_active")

    @pytest.mark.asyncio
    async def test_sequence_rules_are_versioned(self, async_session):
        """Sequence rules must have version field."""
        rule = SequenceRule(
            rule_id="TEST-001",
            version="1.0.0",
            name="Test Rule",
            description="Test description",
            pattern=["event1", "event2"],
            time_window_seconds=300,
            severity="medium",
        )
        async_session.add(rule)
        await async_session.flush()

        assert rule.version == "1.0.0"

    @pytest.mark.asyncio
    async def test_sequence_rules_can_be_enabled_disabled(self, async_session):
        """Sequence rules can be enabled/disabled without deletion."""
        rule = SequenceRule(
            rule_id="TEST-002",
            version="1.0.0",
            name="Test Rule 2",
            description="Test",
            pattern=["event1"],
            time_window_seconds=300,
            severity="low",
            is_active=True,
        )
        async_session.add(rule)
        await async_session.flush()

        assert rule.is_active is True

        # Disable rule
        rule.is_active = False
        await async_session.flush()

        # Verify still exists but inactive
        result = await async_session.execute(
            select(SequenceRule).where(SequenceRule.rule_id == "TEST-002")
        )
        loaded_rule = result.scalar_one()
        assert loaded_rule.is_active is False

    @pytest.mark.asyncio
    async def test_detector_loads_rules_from_db(self, async_session):
        """Sequence detector loads rules from database, not hardcoded."""
        # Create test rule
        rule = SequenceRule(
            rule_id="DB-TEST-001",
            version="1.0.0",
            name="DB Test Rule",
            description="Loaded from DB",
            pattern=["authentication", "privilege_escalation"],
            time_window_seconds=600,
            severity="high",
            mitre_attack=["T1078"],
            is_active=True,
        )
        async_session.add(rule)
        await async_session.flush()

        # Create detector (should load from DB)
        detector = SequenceDetectorService(async_session, load_from_db=True)
        rules = await detector._load_rules_from_db()

        # Should include our test rule
        assert len(rules) > 0
        assert any(r.rule_id == "DB-TEST-001" for r in rules)

    @pytest.mark.asyncio
    async def test_detector_uses_runtime_rule_format(self, async_session):
        """Detector converts DB models to RuntimeSequenceRule."""
        rule = SequenceRule(
            rule_id="CONVERT-TEST",
            version="2.0.0",
            name="Conversion Test",
            description="Test conversion",
            pattern=["event1", "event2", "event3"],
            time_window_seconds=900,
            severity="critical",
            mitre_attack=["T1078", "T1098"],
            min_events=3,
            is_active=True,
        )
        async_session.add(rule)
        await async_session.flush()

        # Convert to runtime format
        runtime_rule = RuntimeSequenceRule.from_model(rule)

        assert runtime_rule.rule_id == "CONVERT-TEST"
        assert runtime_rule.pattern == ["event1", "event2", "event3"]
        assert runtime_rule.time_window_seconds == 900
        assert runtime_rule.severity == SeverityLevel.CRITICAL
        assert runtime_rule.mitre_attack == ["T1078", "T1098"]
        assert runtime_rule.min_events == 3


class TestP3_06_ClaimTypes:
    """P3-06: Claim type enum for epistemic clarity."""

    @pytest.mark.asyncio
    async def test_finding_has_claim_type_field(self, async_session):
        """Finding model must have claim_type field."""
        assert hasattr(Finding, "claim_type")

    @pytest.mark.asyncio
    async def test_finding_has_alternatives_field(self, async_session):
        """Finding model must have alternatives field."""
        assert hasattr(Finding, "alternatives")

    @pytest.mark.asyncio
    async def test_claim_types_are_valid(self, async_session):
        """Claim types must be one of: observation, correlation, inference, hypothesis."""
        case = Case(name="Claim Type Test")
        async_session.add(case)
        await async_session.flush()

        valid_claim_types = ["observation", "correlation", "inference", "hypothesis"]

        for claim_type in valid_claim_types:
            finding = Finding(
                case_id=case.id,
                finding_type="test",
                claim_type=claim_type,
                description=f"Test finding with {claim_type} claim",
            )
            async_session.add(finding)

        await async_session.flush()

        # Verify all were saved
        result = await async_session.execute(
            select(Finding).where(Finding.case_id == case.id)
        )
        findings = result.scalars().all()
        assert len(findings) == 4


class TestP3_05_Determinism:
    """P3-05: Deterministic correlation (same input → same output)."""

    @pytest.mark.asyncio
    async def test_correlation_run_has_input_hash_field(self, async_session):
        """CorrelationRun must have input_hash field for determinism tracking."""
        from who_broke_it_backend.models.correlation_run import CorrelationRun

        assert hasattr(CorrelationRun, "input_hash")

    @pytest.mark.asyncio
    async def test_same_events_produce_same_order(self, async_session):
        """Same events always produce same timeline order."""
        from datetime import datetime, timedelta

        case = Case(name="Determinism Test")
        async_session.add(case)
        await async_session.flush()

        # Use naive datetimes (SQLite doesn't preserve timezone)
        base_time = datetime(2026, 12, 20, 12, 0, 0)

        # Create events in random order
        events_data = [
            ("event_c", base_time + timedelta(seconds=2)),
            ("event_a", base_time),
            ("event_b", base_time + timedelta(seconds=1)),
        ]

        for summary, offset in events_data:
            event = Event(
                case_id=case.id,
                raw_evidence_id=hash(summary) % 1000,
                timestamp=offset,
                ingest_timestamp=offset,  # Same as timestamp for this test
                event_type="test",
                summary=summary,
            )
            async_session.add(event)

        await async_session.flush()

        # Reconstruct timeline twice
        timeline_service = TimelineService(async_session)
        result1 = await timeline_service.reconstruct_timeline(case.id)
        result2 = await timeline_service.reconstruct_timeline(case.id)

        # Results must be identical
        assert len(result1.events) == len(result2.events)
        for i in range(len(result1.events)):
            assert result1.events[i].event_id == result2.events[i].event_id
            assert result1.events[i].summary == result2.events[i].summary
