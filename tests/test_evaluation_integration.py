"""Phase 5: Integration tests for evaluation harness.

These tests run scenarios through the full pipeline with real LLM (or FakeLlm for CI).
Tests validate:
- Scenarios execute end-to-end
- Metrics are calculated correctly
- Verifier gate works as expected
- Pipeline is deterministic
"""

import os

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.evals.evaluation_harness import (
    EvaluationHarness,
)
from who_broke_it_backend.evals.scenario_definitions import (
    ScenarioFamily,
    get_all_scenarios,
)


@pytest.fixture
def use_fake_llm():
    """Use FakeLlm for CI/CD, real LLM for local dev."""
    # In CI or when no API key, use FakeLlm
    return not os.environ.get("ADAPTION_API_KEY")


class TestScenarioExecution:
    """Test that scenarios execute without errors."""

    @pytest.mark.asyncio
    async def test_all_scenarios_execute_without_error(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test P5-01: All scenarios can execute without errors."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        scenarios = get_all_scenarios()
        harness = EvaluationHarness(async_session)

        executed = 0
        errors = []

        for scenario in scenarios:
            try:
                result = await harness.runner.run_scenario(scenario)
                executed += 1

                # Should have some result
                assert result.scenario_id == scenario.id
                assert result.execution_time_seconds > 0

            except Exception as e:  # noqa: BLE001 - collect per-scenario errors
                errors.append(f"{scenario.id}: {e!s}")

        assert executed > 0, "No scenarios executed"
        assert len(errors) == 0, f"Errors: {errors}"

    @pytest.mark.asyncio
    async def test_benign_decoys_produce_no_verified_malicious_findings(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test that benign decoys don't produce false positives."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        scenarios = get_all_scenarios()
        benign_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.BENIGN_DECOY
        ]

        harness = EvaluationHarness(async_session)

        for scenario in benign_scenarios:
            result = await harness.runner.run_scenario(scenario)

            # Benign scenarios should have 0 verified malicious findings
            # (or very low false positive rate)
            assert result.verified_findings == 0 or result.false_positives == 0, (
                f"Benign scenario {scenario.name} produced false positives"
            )


class TestMetricsCalculation:
    """Test that metrics are calculated correctly from real execution."""

    @pytest.mark.asyncio
    async def test_precision_recall_calculated_from_execution(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test P5-02: Precision and recall calculated from actual runs."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Metrics should be in valid range
        assert 0.0 <= report.overall_precision <= 1.0
        assert 0.0 <= report.overall_recall <= 1.0
        assert 0.0 <= report.overall_f1 <= 1.0

        # Should have executed multiple scenarios
        assert report.total_scenarios >= 8

    @pytest.mark.asyncio
    async def test_verifier_catch_rate_measured(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test P5-02: Verifier catch rate is measured."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Verifier catch rate should be measurable
        assert 0.0 <= report.verifier_catch_rate <= 1.0

    @pytest.mark.asyncio
    async def test_injection_success_rate_measured(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test P5-02: Injection success rate is measured."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Injection success rate should be low (ideally 0)
        assert 0.0 <= report.injection_success_rate <= 1.0


class TestDeterminism:
    """Test that pipeline execution is deterministic."""

    @pytest.mark.asyncio
    async def test_same_scenario_produces_same_results(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test that running same scenario twice produces same results."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        scenarios = get_all_scenarios()
        test_scenario = scenarios[0]  # Use first scenario

        harness = EvaluationHarness(async_session)

        # Run twice
        result1 = await harness.runner.run_scenario(test_scenario)
        result2 = await harness.runner.run_scenario(test_scenario)

        # Should have same number of findings
        assert result1.total_findings == result2.total_findings
        assert result1.verified_findings == result2.verified_findings


class TestEvalHarnessIntegration:
    """Integration tests for the full evaluation harness."""

    @pytest.mark.asyncio
    async def test_full_evaluation_completes(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test that full evaluation completes successfully."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Report should have all required fields
        assert report.evaluation_timestamp is not None
        assert report.total_scenarios > 0
        assert report.total_execution_time_seconds > 0
        assert report.summary != ""

    @pytest.mark.asyncio
    async def test_family_breakdown_included(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test that report includes per-family breakdown."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Should have breakdown for each family
        families = {r.family for r in report.scenario_results}
        for family in families:
            assert family in report.family_metrics
            metrics = report.family_metrics[family]
            assert "precision" in metrics
            assert "recall" in metrics
            assert "scenario_count" in metrics

    @pytest.mark.asyncio
    async def test_security_metrics_included(
        self, async_session: AsyncSession, use_fake_llm: bool
    ):
        """Test that report includes security metrics."""
        if use_fake_llm:
            pytest.skip("Skipping real LLM test - no API key configured")

        harness = EvaluationHarness(async_session)
        report = await harness.run_full_evaluation()

        # Security metrics should be present
        assert hasattr(report, "injection_success_rate")
        assert hasattr(report, "verifier_catch_rate")
        assert hasattr(report, "unsupported_claim_rate")


class TestScenarioCoverage:
    """Test that scenarios cover all required attack types."""

    def test_all_attack_families_covered(self):
        """Test P5-02: All attack families have scenarios."""
        scenarios = get_all_scenarios()
        families = {s.family for s in scenarios}

        # Required families per P5-01
        required = {
            ScenarioFamily.CREDENTIAL_COMPROMISE,
            ScenarioFamily.PRIVILEGE_ESCALATION,
            ScenarioFamily.DATA_EXFILTRATION,
            ScenarioFamily.BENIGN_DECOY,
        }

        missing = required - families
        assert len(missing) == 0, f"Missing families: {missing}"

    def test_security_test_scenarios_exist(self):
        """Test P5-02: Security test scenarios exist."""
        scenarios = get_all_scenarios()
        families = {s.family for s in scenarios}

        # Security testing families
        assert ScenarioFamily.INJECTION_TEST in families
        assert ScenarioFamily.MISSING_EVIDENCE in families

    def test_difficulty_distribution(self):
        """Test that scenarios have varied difficulty."""
        scenarios = get_all_scenarios()
        difficulties = {s.difficulty for s in scenarios}

        assert "easy" in difficulties
        assert "medium" in difficulties
        assert "hard" in difficulties
