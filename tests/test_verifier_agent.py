"""Tests for Verifier Agent — Code-based validation gate.

P4-03: Verifier gate (code) sets verified/unsupported/contradicted;
no LLM can set verified.

These tests verify:
1. Evidence citation validation
2. Banned attribution patterns
3. Exfiltration claims require transfer events
4. Inference/hypothesis require alternatives
5. Support score cap enforcement
"""

import pytest

from who_broke_it_backend.agents.verifier_agent import Verdict, VerifierAgent
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


class TestVerifierEvidenceValidation:
    """Test evidence citation validation."""

    @pytest.mark.asyncio
    async def test_no_evidence_unsupported(self, async_session):
        """Claims without evidence are unsupported."""
        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=1,
            claim_type="observation",
            statement="Test claim",
            evidence_ids=[],
            alternatives=[],
            support_score=0.5,
        )

        assert verdict.status == "unsupported"
        assert "No evidence" in verdict.reason

    @pytest.mark.asyncio
    async def test_invalid_evidence_ids_unsupported(self, async_session):
        """Non-existent evidence IDs are unsupported."""
        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=1,
            claim_type="observation",
            statement="Test claim",
            evidence_ids=[99999],  # Doesn't exist
            alternatives=[],
            support_score=0.5,
        )

        assert verdict.status == "unsupported"
        assert "does not exist" in verdict.reason

    @pytest.mark.asyncio
    async def test_valid_evidence_passes(self, async_session):
        """Valid evidence passes initial check."""
        # Create test case and evidence
        case = Case(name="Verifier Test Case")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test-evidence",
            content_text="Test evidence content",
            sha256_hash="abc123",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="observation",
            statement="Test claim",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.5,
        )

        # Should pass evidence validation (may fail other checks)
        assert verdict.evidence_checked == 1


class TestVerifierAttribution:
    """Test banned attribution patterns."""

    @pytest.mark.asyncio
    async def test_attacker_attribution_banned(self, async_session):
        """Attribution to 'attacker' is banned."""
        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=1,
            claim_type="inference",
            statement="The attacker compromised credentials",
            evidence_ids=[1],  # Will fail evidence check first
            alternatives=["Legitimate user activity"],
            support_score=0.5,
        )

        # Create evidence to pass that check
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="test",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="inference",
            statement="The attacker compromised credentials",
            evidence_ids=[evidence.id],
            alternatives=["Legitimate user activity"],
            support_score=0.5,
        )

        assert verdict.status == "contradicted"
        assert "attribution" in verdict.reason.lower()

    @pytest.mark.asyncio
    async def test_threat_actor_attribution_banned(self, async_session):
        """Attribution to 'threat actor' is banned."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="test",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="inference",
            statement="Threat actor T1078 performed the attack",
            evidence_ids=[evidence.id],
            alternatives=["Benign explanation"],
            support_score=0.5,
        )

        assert verdict.status == "contradicted"
        assert "attribution" in verdict.reason.lower()

    @pytest.mark.asyncio
    async def test_principal_language_allowed(self, async_session):
        """Principal-based language is allowed (not attribution)."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="Principal assumed role and performed action",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="observation",
            statement="Principal assumed role and performed action",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.5,
        )

        # Should not be banned (may fail other checks)
        assert "attribution" not in verdict.reason.lower()


class TestVerifierExfiltration:
    """Test exfiltration claim validation."""

    @pytest.mark.asyncio
    async def test_exfil_without_transfer_contradicted(self, async_session):
        """Exfiltration claims without transfer events are contradicted."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="Data was exfiltrated",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="inference",
            statement="Data exfiltration occurred",
            evidence_ids=[evidence.id],
            alternatives=["Legitimate backup"],
            support_score=0.5,
        )

        assert verdict.status == "contradicted"
        assert "transfer" in verdict.reason.lower()

    @pytest.mark.asyncio
    async def test_exfil_with_transfer_allowed(self, async_session):
        """Exfiltration claims with transfer events can pass."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="Large outbound transfer",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        # Create transfer event
        from datetime import UTC, datetime

        event = Event(
            case_id=case.id,
            raw_evidence_id=evidence.id,
            event_type="outbound_connection",
            timestamp=datetime.now(UTC),
            summary="Outbound connection detected",
        )
        async_session.add(event)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="inference",
            statement="Data exfiltration via outbound connection",
            evidence_ids=[evidence.id],
            alternatives=["Legitimate sync"],
            support_score=0.5,
        )

        # Should not be contradicted on transfer grounds
        assert "transfer" not in verdict.reason.lower()


class TestVerifierAlternatives:
    """Test inference/hypothesis alternatives requirement."""

    @pytest.mark.asyncio
    async def test_inference_without_alternatives_unsupported(self, async_session):
        """Inference claims require alternatives."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="test",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="inference",
            statement="This is an inference",
            evidence_ids=[evidence.id],
            alternatives=[],  # Empty!
            support_score=0.5,
        )

        assert verdict.status == "unsupported"
        assert "alternative" in verdict.reason.lower()

    @pytest.mark.asyncio
    async def test_hypothesis_without_alternatives_unsupported(self, async_session):
        """Hypothesis claims require alternatives."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="test",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="hypothesis",
            statement="This is a hypothesis",
            evidence_ids=[evidence.id],
            alternatives=[],  # Empty!
            support_score=0.5,
        )

        assert verdict.status == "unsupported"
        assert "alternative" in verdict.reason.lower()

    @pytest.mark.asyncio
    async def test_observation_no_alternatives_needed(self, async_session):
        """Observation claims don't require alternatives."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="Test observation content",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="observation",
            statement="Test observation",
            evidence_ids=[evidence.id],
            alternatives=[],  # OK for observation
            support_score=0.5,
        )

        # Should not fail on alternatives
        assert "alternatives" not in verdict.reason.lower()


class TestVerifierSupportScore:
    """Test support score cap enforcement."""

    @pytest.mark.asyncio
    async def test_support_score_capped_at_0_9(self, async_session):
        """Support scores > 0.9 are rejected."""
        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=1,
            claim_type="observation",
            statement="Test",
            evidence_ids=[],
            alternatives=[],
            support_score=0.95,  # Too high!
        )

        assert verdict.status == "unsupported"
        assert "support_score" in verdict.reason
        assert "0.9" in verdict.reason

    @pytest.mark.asyncio
    async def test_support_score_0_9_allowed(self, async_session):
        """Support score of exactly 0.9 is allowed."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="test",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier._verify_finding(
            case_id=case.id,
            claim_type="observation",
            statement="Test",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.9,  # Exactly at cap
        )

        # Should not fail on support score
        assert "support_score" not in verdict.reason


class TestVerifierDirectAPI:
    """Test direct verification API."""

    @pytest.mark.asyncio
    async def test_verify_finding_direct(self, async_session):
        """Direct verification API works."""
        case = Case(name="Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="test",
            content_text="Test content for matching",
            sha256_hash="abc",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        verdict = await verifier.verify_finding_direct(
            case_id=case.id,
            claim_type="observation",
            statement="Test content",
            evidence_ids=[evidence.id],
            alternatives=None,
            support_score=0.5,
        )

        assert isinstance(verdict, Verdict)
        assert verdict.evidence_checked == 1


@pytest.fixture(autouse=True)
def _offline_llm(monkeypatch):
    """Force the heuristic path: unit tests must never make real LLM calls."""
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)
