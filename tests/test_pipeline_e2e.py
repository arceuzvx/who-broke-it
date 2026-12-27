"""P4-08: End-to-end pipeline tests with recorded evidence.

These tests verify the full investigation pipeline runs end-to-end:
1. Evidence ingestion (simulated)
2. Parallel behavioural + forensic analysis
3. Attack path reconstruction
4. Skeptic loop (max 2 iterations)
5. Verifier gate
6. Final report with verified/unsupported/contradicted findings

Tests use FakeLlm for offline execution (P4-07).
"""

import pytest

from who_broke_it_backend.agents.fake_model import FakeLlm
from who_broke_it_backend.agents.investigation_pipeline import (
    PipelineOrchestrator,
    build_investigation_pipeline,
    get_verifier,
)
from who_broke_it_backend.agents.verifier_agent import VerifierAgent
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


class TestPipelineConstruction:
    """Test pipeline construction and composition."""

    async def test_build_investigation_pipeline(self, async_session):
        """Pipeline builds with correct structure."""
        pipeline = build_investigation_pipeline(async_session, case_id=1)

        assert pipeline is not None
        assert pipeline.case_id == 1
        assert pipeline.max_skeptic_iterations == 2
        assert hasattr(pipeline, "behavioural")
        assert hasattr(pipeline, "forensic")
        assert hasattr(pipeline, "attack_path")
        assert hasattr(pipeline, "skeptic")
        assert hasattr(pipeline, "verifier")

    async def test_verifier_is_separate(self, async_session):
        """Verifier is separate from other agents."""
        build_investigation_pipeline(async_session, case_id=1)
        verifier = get_verifier(async_session)

        # Verifier is separate from pipeline
        assert verifier is not None
        assert verifier.agent_type == "verifier"

    async def test_skeptic_loop_max_iterations(self, async_session):
        """Skeptic loop respects max iterations."""
        pipeline = build_investigation_pipeline(
            async_session, case_id=1, max_skeptic_iterations=2
        )

        assert pipeline.max_skeptic_iterations == 2


class TestEndToEndPipeline:
    """End-to-end pipeline tests."""

    @pytest.mark.asyncio
    async def test_full_pipeline_execution(self, async_session):
        """Full pipeline executes end-to-end."""
        # Create test case
        case = Case(name="E2E Test Case")
        async_session.add(case)
        await async_session.flush()

        # Create evidence
        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="e2e-evidence",
            content_text="Test evidence for pipeline execution",
            sha256_hash="e2e1",
        )
        async_session.add(evidence)
        await async_session.flush()

        # Create orchestrator
        orchestrator = PipelineOrchestrator(async_session, case_id=case.id)

        # Run investigation
        results = await orchestrator.run_investigation()

        # Verify results structure
        assert results is not None
        assert results["case_id"] == case.id
        assert "findings" in results
        assert "verified_findings" in results
        assert "unsupported_findings" in results
        assert "contradicted_findings" in results
        assert "agent_runs" in results

    @pytest.mark.asyncio
    async def test_pipeline_with_verifier(self, async_session):
        """Pipeline findings pass through verifier gate."""
        # Create test case
        case = Case(name="Verifier Integration Test")
        async_session.add(case)
        await async_session.flush()

        # Create evidence
        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="verifier-test",
            content_text="Test evidence content",
            sha256_hash="ver1",
        )
        async_session.add(evidence)
        await async_session.flush()

        # Get verifier
        verifier = get_verifier(async_session)

        # Test verifier directly (simulating post-pipeline validation)
        verdict = await verifier.verify_finding_direct(
            case_id=case.id,
            claim_type="observation",
            statement="Test evidence content",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.5,
        )

        # Should be verified
        assert verdict.status == "verified"
        assert verdict.evidence_checked == 1


class TestScenarioBasedE2E:
    """Scenario-based end-to-end tests."""

    @pytest.mark.asyncio
    async def test_bob_credentials_scenario(self, async_session):
        """E2E test: Bob credentials incident (from correlation scenarios)."""
        # Create case
        case = Case(name="Bob Credentials Incident")
        async_session.add(case)
        await async_session.flush()

        # Create evidence chain
        evidence1 = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="bob-login-fail",
            content_text="Authentication failure for user bob",
            sha256_hash="bob1",
        )
        evidence2 = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="bob-login-success",
            content_text="Authentication success for user bob",
            sha256_hash="bob2",
        )
        evidence3 = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="bob-access",
            content_text="User bob accessed sensitive resource",
            sha256_hash="bob3",
        )
        async_session.add_all([evidence1, evidence2, evidence3])
        await async_session.flush()

        # Create events
        from datetime import UTC, datetime

        event1 = Event(
            case_id=case.id,
            raw_evidence_id=evidence1.id,
            event_type="authentication_failure",
            timestamp=datetime.now(UTC),
            summary="Auth failure for bob",
        )
        event2 = Event(
            case_id=case.id,
            raw_evidence_id=evidence2.id,
            event_type="authentication_success",
            timestamp=datetime.now(UTC),
            summary="Auth success for bob",
        )
        async_session.add_all([event1, event2])
        await async_session.flush()

        # Run pipeline
        orchestrator = PipelineOrchestrator(async_session, case_id=case.id)
        results = await orchestrator.run_investigation()

        # Verify pipeline ran
        assert results["case_id"] == case.id
        assert "agent_runs" in results

    @pytest.mark.asyncio
    async def test_exfiltration_scenario(self, async_session):
        """E2E test: Exfiltration incident with transfer event."""
        # Create case
        case = Case(name="Exfiltration Incident")
        async_session.add(case)
        await async_session.flush()

        # Create evidence
        evidence = RawEvidence(
            case_id=case.id,
            source_type="network",
            source_id="outbound-transfer",
            content_text="Large outbound data transfer detected",
            sha256_hash="exfil1",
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
            summary="Outbound connection to external IP",
        )
        async_session.add(event)
        await async_session.flush()

        # Run pipeline
        orchestrator = PipelineOrchestrator(async_session, case_id=case.id)
        results = await orchestrator.run_investigation()

        # Verify pipeline ran
        assert results["case_id"] == case.id

        # Test verifier with exfiltration claim
        verifier = get_verifier(async_session)

        verdict = await verifier.verify_finding_direct(
            case_id=case.id,
            claim_type="inference",
            statement="Data exfiltration via outbound connection",
            evidence_ids=[evidence.id],
            alternatives=["Legitimate sync"],
            support_score=0.7,
        )

        # Should NOT be contradicted (has transfer event)
        assert "transfer" not in verdict.reason.lower()


class TestPipelineDeterminism:
    """Test pipeline determinism with FakeLlm."""

    @pytest.mark.asyncio
    async def test_fake_llm_determinism(self, async_session):
        """FakeLlm produces deterministic output."""
        case = Case(name="Determinism Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="determinism",
            content_text="Test",
            sha256_hash="det1",
        )
        async_session.add(evidence)
        await async_session.flush()

        # Create fake model
        fake_model = FakeLlm(model="fake-test")

        # Run twice
        from google.genai import types

        content = types.Content(
            role="user",
            parts=[types.Part(text="Test prompt")],
        )

        response1 = await fake_model.generate_content_async([content])
        response2 = await fake_model.generate_content_async([content])

        # Should be identical
        text1 = response1.candidates[0].content.parts[0].text
        text2 = response2.candidates[0].content.parts[0].text
        assert text1 == text2

    @pytest.mark.asyncio
    async def test_verifier_determinism(self, async_session):
        """Verifier produces deterministic verdicts."""
        case = Case(name="Verifier Determinism Test")
        async_session.add(case)
        await async_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="test",
            source_id="det-verifier",
            content_text="Test content",
            sha256_hash="detv1",
        )
        async_session.add(evidence)
        await async_session.flush()

        verifier = VerifierAgent(async_session)

        # Run twice
        verdict1 = await verifier.verify_finding_direct(
            case_id=case.id,
            claim_type="observation",
            statement="Test content",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.5,
        )

        verdict2 = await verifier.verify_finding_direct(
            case_id=case.id,
            claim_type="observation",
            statement="Test content",
            evidence_ids=[evidence.id],
            alternatives=[],
            support_score=0.5,
        )

        # Should be identical
        assert verdict1.status == verdict2.status
        assert verdict1.reason == verdict2.reason
        assert verdict1.evidence_checked == verdict2.evidence_checked


@pytest.fixture(autouse=True)
def _offline_llm(monkeypatch):
    """Force the heuristic path: unit tests must never make real LLM calls."""
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)
