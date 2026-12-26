"""P3-03: Typed correlations with evidence links.

Tests for:
- Correlation types (temporal, entity, causal, sequential, identity_chain)
- Evidence links required (no ID arrays)
- Identity chain correlations
"""

import pytest
from sqlalchemy import select

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.correlation_evidence_link import (
    CorrelationEvidenceLink,
)
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.event_correlation import EventCorrelation
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.correlation.event_linker import (
    EventLinkerService,
)


class TestP3_03_TypedCorrelations:
    """P3-03: Correlations are typed and cite evidence via link rows."""

    @pytest.mark.asyncio
    async def test_correlation_types_enum_exists(self, async_session):
        """EventCorrelation must support typed correlations."""
        valid_types = ["temporal", "entity", "causal", "sequential", "identity_chain"]

        case = Case(name="Typed Correlation Test")
        async_session.add(case)
        await async_session.flush()

        # Create test events
        from datetime import datetime

        base_time = datetime(2026, 12, 20, 12, 0, 0)

        for i, event_type in enumerate(["auth", "login"]):
            event = Event(
                case_id=case.id,
                raw_evidence_id=i + 1,
                timestamp=base_time,
                ingest_timestamp=base_time,
                event_type=event_type,
                summary=f"Event {i}",
            )
            async_session.add(event)

        await async_session.flush()

        # Create correlations with different types
        for corr_type in valid_types:
            correlation = EventCorrelation(
                case_id=case.id,
                event_id_1=1,
                event_id_2=2,
                correlation_type=corr_type,
                correlation_strength=0.8,
                reasoning_text=f"Test {corr_type} correlation",
            )
            async_session.add(correlation)

        await async_session.flush()

        # Verify all types were saved
        result = await async_session.execute(
            select(EventCorrelation).where(EventCorrelation.case_id == case.id)
        )
        correlations = result.scalars().all()
        assert len(correlations) == 5
        assert {c.correlation_type for c in correlations} == set(valid_types)

    @pytest.mark.asyncio
    async def test_correlation_requires_evidence_links(self, async_session):
        """P3-03: Correlations must have evidence links, not ID arrays."""
        case = Case(name="Evidence Link Test")
        async_session.add(case)
        await async_session.flush()

        # Create raw evidence
        evidence1 = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test-1",
            content_text="Test evidence 1",
            sha256_hash="abc123",
        )
        evidence2 = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test-2",
            content_text="Test evidence 2",
            sha256_hash="def456",
        )
        async_session.add_all([evidence1, evidence2])
        await async_session.flush()

        # Create events
        from datetime import datetime

        base_time = datetime(2026, 12, 20, 12, 0, 0)

        event1 = Event(
            case_id=case.id,
            raw_evidence_id=evidence1.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="auth",
            summary="Event 1",
        )
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=evidence2.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="login",
            summary="Event 2",
        )
        async_session.add_all([event1, event2])
        await async_session.flush()

        # Create correlation
        correlation = EventCorrelation(
            case_id=case.id,
            event_id_1=event1.id,
            event_id_2=event2.id,
            correlation_type="temporal",
            correlation_strength=0.8,
            reasoning_text="Events occurred together",
        )
        async_session.add(correlation)
        await async_session.flush()

        # Create evidence links (P3-03 requirement)
        link1 = CorrelationEvidenceLink(
            event_correlation_id=correlation.id,
            raw_evidence_id=evidence1.id,
            relevance_score=0.8,
        )
        link2 = CorrelationEvidenceLink(
            event_correlation_id=correlation.id,
            raw_evidence_id=evidence2.id,
            relevance_score=0.8,
        )
        async_session.add_all([link1, link2])
        await async_session.flush()

        # Verify correlation has evidence links
        result = await async_session.execute(
            select(CorrelationEvidenceLink).where(
                CorrelationEvidenceLink.event_correlation_id == correlation.id
            )
        )
        links = result.scalars().all()
        assert len(links) == 2
        assert {l.raw_evidence_id for l in links} == {evidence1.id, evidence2.id}

    @pytest.mark.asyncio
    async def test_service_enforces_evidence_links(self, async_session):
        """EventLinkerService must enforce P3-03: no correlation without evidence."""
        from who_broke_it_backend.services.correlation.event_linker import (
            EventCorrelationResult,
        )

        case = Case(name="Service Enforcement Test")
        async_session.add(case)
        await async_session.flush()

        linker = EventLinkerService(async_session)

        # Try to save correlation without evidence - should fail
        correlation_no_evidence = EventCorrelationResult(
            event_id_1=1,
            event_id_2=2,
            correlation_type="temporal",
            correlation_strength=0.8,
            reasoning_text="No evidence",
            supporting_evidence_ids=[],  # Empty!
        )

        with pytest.raises(ValueError, match="P3-03 violation"):
            await linker.save_correlation(case.id, correlation_no_evidence)

    @pytest.mark.asyncio
    async def test_service_creates_evidence_links_automatically(self, async_session):
        """EventLinkerService automatically creates evidence links when saving."""
        from who_broke_it_backend.services.correlation.event_linker import (
            EventCorrelationResult,
        )

        case = Case(name="Auto Link Test")
        async_session.add(case)
        await async_session.flush()

        # Create raw evidence
        evidence1 = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test-evidence-1",
            content_text="Evidence 1",
            sha256_hash="hash1",
        )
        evidence2 = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test-evidence-2",
            content_text="Evidence 2",
            sha256_hash="hash2",
        )
        async_session.add_all([evidence1, evidence2])
        await async_session.flush()

        # Create events
        from datetime import datetime

        base_time = datetime(2026, 12, 20, 12, 0, 0)

        event1 = Event(
            case_id=case.id,
            raw_evidence_id=evidence1.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="auth",
            summary="Event 1",
        )
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=evidence2.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="login",
            summary="Event 2",
        )
        async_session.add_all([event1, event2])
        await async_session.flush()

        linker = EventLinkerService(async_session)

        # Save correlation with evidence
        correlation_result = EventCorrelationResult(
            event_id_1=event1.id,
            event_id_2=event2.id,
            correlation_type="entity",
            correlation_strength=0.85,
            reasoning_text="Shared entity",
            supporting_evidence_ids=[evidence1.id, evidence2.id],
        )

        saved_correlation = await linker.save_correlation(case.id, correlation_result)

        # Verify evidence links were created automatically
        result = await async_session.execute(
            select(CorrelationEvidenceLink).where(
                CorrelationEvidenceLink.event_correlation_id == saved_correlation.id
            )
        )
        links = result.scalars().all()
        assert len(links) == 2
        assert {l.raw_evidence_id for l in links} == {evidence1.id, evidence2.id}
        # Verify relevance scores match correlation strength
        for link in links:
            assert link.relevance_score == 0.85


class TestP3_03_IdentityChain:
    """P3-03: Identity chain correlations for AWS identity resolution."""

    @pytest.mark.asyncio
    async def test_identity_chain_correlation_type(self, async_session):
        """Identity chain is a valid correlation type."""
        case = Case(name="Identity Chain Test")
        async_session.add(case)
        await async_session.flush()

        # Create raw evidence
        evidence = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="cloudtrail-1",
            content_text='{"userIdentity": {"type": "AssumedRole"}}',
            sha256_hash="chain123",
        )
        async_session.add(evidence)
        await async_session.flush()

        # Create events
        from datetime import datetime

        base_time = datetime(2026, 12, 20, 12, 0, 0)

        event1 = Event(
            case_id=case.id,
            raw_evidence_id=evidence.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="iam_user_login",
            summary="Bob logged in",
        )
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=evidence.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="role_assumption",
            summary="Assumed AdminRole",
        )
        async_session.add_all([event1, event2])
        await async_session.flush()

        # Create identity chain correlation
        correlation = EventCorrelation(
            case_id=case.id,
            event_id_1=event1.id,
            event_id_2=event2.id,
            correlation_type="identity_chain",
            correlation_strength=0.9,
            reasoning_text="IAM user bob → role/AdminRole → access key",
        )
        async_session.add(correlation)
        await async_session.flush()

        # Verify
        assert correlation.correlation_type == "identity_chain"
        assert correlation.correlation_strength == 0.9

    @pytest.mark.asyncio
    async def test_service_creates_identity_chain_correlation(self, async_session):
        """EventLinkerService can create identity chain correlations."""
        case = Case(name="Service Identity Chain Test")
        async_session.add(case)
        await async_session.flush()

        # Create raw evidence
        evidence1 = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="cloudtrail-user",
            content_text='{"userIdentity": {"type": "IAMUser"}}',
            sha256_hash="user123",
        )
        evidence2 = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="cloudtrail-role",
            content_text='{"userIdentity": {"type": "AssumedRole"}}',
            sha256_hash="role456",
        )
        async_session.add_all([evidence1, evidence2])
        await async_session.flush()

        # Create events
        from datetime import datetime

        base_time = datetime(2026, 12, 20, 12, 0, 0)

        event1 = Event(
            case_id=case.id,
            raw_evidence_id=evidence1.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="iam_user_login",
            summary="User login",
        )
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=evidence2.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="role_assumption",
            summary="Role assumption",
        )
        event3 = Event(
            case_id=case.id,
            raw_evidence_id=evidence2.id,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="api_call",
            summary="API call with assumed role",
        )
        async_session.add_all([event1, event2, event3])
        await async_session.flush()

        linker = EventLinkerService(async_session)

        # Create identity chain correlation
        chain_correlation = await linker.create_identity_chain_correlation(
            case_id=case.id,
            event_ids=[event1.id, event2.id, event3.id],
            evidence_ids=[evidence1.id, evidence2.id],
            identity_chain="user/bob → role/AdminRole → key/AKIAIOSFODNN7",
        )

        # Verify
        assert chain_correlation.correlation_type == "identity_chain"
        assert chain_correlation.event_id_1 == event1.id
        assert chain_correlation.event_id_2 == event3.id
        assert "user/bob" in chain_correlation.reasoning_text

        # Verify evidence links were created
        result = await async_session.execute(
            select(CorrelationEvidenceLink).where(
                CorrelationEvidenceLink.event_correlation_id == chain_correlation.id
            )
        )
        links = result.scalars().all()
        assert len(links) == 2

    @pytest.mark.asyncio
    async def test_identity_chain_requires_minimum_events(self, async_session):
        """Identity chain requires at least 2 events."""
        case = Case(name="Min Events Test")
        async_session.add(case)
        await async_session.flush()

        linker = EventLinkerService(async_session)

        # Try to create chain with only 1 event - should fail
        with pytest.raises(ValueError, match="at least 2 events"):
            await linker.create_identity_chain_correlation(
                case_id=case.id,
                event_ids=[1],  # Only 1 event!
                evidence_ids=[1],
                identity_chain="user/bob",
            )

    @pytest.mark.asyncio
    async def test_identity_chain_requires_evidence(self, async_session):
        """Identity chain must have evidence links (P3-03)."""
        case = Case(name="Chain Evidence Test")
        async_session.add(case)
        await async_session.flush()

        linker = EventLinkerService(async_session)

        # Try to create chain without evidence - should fail
        with pytest.raises(ValueError, match="P3-03 violation"):
            await linker.create_identity_chain_correlation(
                case_id=case.id,
                event_ids=[1, 2],
                evidence_ids=[],  # No evidence!
                identity_chain="user/bob → role/Admin",
            )
