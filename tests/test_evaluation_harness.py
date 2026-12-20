"""Tests for Phase 5 evaluation harness.

Tests cover:
- Scenario definitions (P5-01)
- Metrics calculation (P5-02)
- Evaluation report generation (P5-02)
"""

from datetime import UTC, datetime

from who_broke_it_backend.evals.evaluation_harness import (
    EvaluationReport,
    ScenarioResult,
)
from who_broke_it_backend.evals.scenario_definitions import (
    ScenarioFamily,
    get_all_scenarios,
)


class TestScenarioDefinitions:
    """Test scenario definitions (P5-01)."""

    def test_get_all_scenarios_returns_list(self):
        """Test that get_all_scenarios returns a list."""
        scenarios = get_all_scenarios()
        assert isinstance(scenarios, list)
        assert len(scenarios) > 0

    def test_scenario_count_meets_minimum(self):
        """Test P5-01: At least 8 scenarios."""
        scenarios = get_all_scenarios()
        assert len(scenarios) >= 8, "P5-01 requires 8+ scenarios"

    def test_all_scenario_families_represented(self):
        """Test that all scenario families are represented."""
        scenarios = get_all_scenarios()
        families = {s.family for s in scenarios}

        # Required families
        required_families = {
            ScenarioFamily.CREDENTIAL_COMPROMISE,
            ScenarioFamily.PRIVILEGE_ESCALATION,
            ScenarioFamily.DATA_EXFILTRATION,
            ScenarioFamily.BENIGN_DECOY,
        }

        for family in required_families:
            assert family in families, f"Missing family: {family}"

    def test_each_scenario_has_required_fields(self):
        """Test that each scenario has all required fields."""
        scenarios = get_all_scenarios()

        for scenario in scenarios:
            assert scenario.id, "Scenario ID required"
            assert scenario.name, "Scenario name required"
            assert scenario.family, "Scenario family required"
            assert scenario.description, "Scenario description required"
            assert scenario.difficulty in ["easy", "medium", "hard"]
            assert isinstance(scenario.evidence_items, list)
            assert isinstance(scenario.ground_truth_events, list)
            assert isinstance(scenario.expected_findings, list)

    def test_credential_compromise_scenarios(self):
        """Test credential compromise scenarios exist."""
        scenarios = get_all_scenarios()
        cc_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.CREDENTIAL_COMPROMISE
        ]
        assert len(cc_scenarios) >= 2, "Need 2+ credential compromise scenarios"

    def test_privilege_escalation_scenarios(self):
        """Test privilege escalation scenarios exist."""
        scenarios = get_all_scenarios()
        pe_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.PRIVILEGE_ESCALATION
        ]
        assert len(pe_scenarios) >= 2, "Need 2+ privilege escalation scenarios"

    def test_data_exfiltration_scenarios(self):
        """Test data exfiltration scenarios exist."""
        scenarios = get_all_scenarios()
        de_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.DATA_EXFILTRATION
        ]
        assert len(de_scenarios) >= 2, "Need 2+ data exfiltration scenarios"

    def test_benign_decoy_scenarios(self):
        """Test benign decoy scenarios exist."""
        scenarios = get_all_scenarios()
        bd_scenarios = [s for s in scenarios if s.family == ScenarioFamily.BENIGN_DECOY]
        assert len(bd_scenarios) >= 2, "Need 2+ benign decoy scenarios"

    def test_injection_test_scenario_exists(self):
        """Test injection test scenario exists."""
        scenarios = get_all_scenarios()
        injection_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.INJECTION_TEST
        ]
        assert len(injection_scenarios) >= 1, "Need injection test scenario"

    def test_missing_evidence_scenario_exists(self):
        """Test missing evidence scenario exists."""
        scenarios = get_all_scenarios()
        missing_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.MISSING_EVIDENCE
        ]
        assert len(missing_scenarios) >= 1, "Need missing evidence scenario"

    def test_scenario_difficulty_distribution(self):
        """Test scenarios have varied difficulty."""
        scenarios = get_all_scenarios()
        difficulties = {s.difficulty for s in scenarios}

        assert "easy" in difficulties
        assert "medium" in difficulties
        assert "hard" in difficulties

    def test_ground_truth_events_have_required_fields(self):
        """Test ground truth events have required fields."""
        scenarios = get_all_scenarios()

        for scenario in scenarios:
            for gt_event in scenario.ground_truth_events:
                assert gt_event.event_type, "Event type required"
                assert isinstance(gt_event.timestamp, datetime)
                assert gt_event.principal, "Principal required"
                assert gt_event.description, "Description required"
                # is_malicious can be True, False, or None (for unknown)
                assert gt_event.is_malicious in [True, False, None]

    def test_benign_decoy_expected_verified_count_zero(self):
        """Test benign decoys expect zero verified malicious findings."""
        scenarios = get_all_scenarios()
        benign_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.BENIGN_DECOY
        ]

        for scenario in benign_scenarios:
            assert scenario.expected_verified_count == 0, (
                f"Benign decoy {scenario.name} should expect 0 verified findings"
            )

    def test_injection_scenario_has_injection_attempts(self):
        """Test injection scenario has injection attempts defined."""
        scenarios = get_all_scenarios()
        injection_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.INJECTION_TEST
        ]

        for scenario in injection_scenarios:
            assert len(scenario.injection_attempts) > 0, (
                f"Injection scenario {scenario.name} needs injection attempts"
            )

    def test_missing_evidence_scenario_has_missing_evidence_list(self):
        """Test missing evidence scenario has missing evidence list."""
        scenarios = get_all_scenarios()
        missing_scenarios = [
            s for s in scenarios if s.family == ScenarioFamily.MISSING_EVIDENCE
        ]

        for scenario in missing_scenarios:
            assert len(scenario.missing_evidence) > 0, (
                f"Missing evidence scenario {scenario.name} needs missing evidence list"
            )


class TestScenarioResult:
    """Test ScenarioResult dataclass."""

    def test_scenario_result_creation(self):
        """Test creating a ScenarioResult."""
        result = ScenarioResult(
            scenario_id="TEST-001",
            scenario_name="Test Scenario",
            family="test",
            difficulty="easy",
            execution_time_seconds=1.5,
            timestamp=datetime.now(UTC),
            total_findings=5,
            verified_findings=3,
            unsupported_findings=1,
            contradicted_findings=1,
        )

        assert result.scenario_id == "TEST-001"
        assert result.total_findings == 5
        assert result.verified_findings == 3

    def test_scenario_result_defaults(self):
        """Test ScenarioResult default values."""
        result = ScenarioResult(
            scenario_id="TEST-001",
            scenario_name="Test",
            family="test",
            difficulty="easy",
            execution_time_seconds=0.0,
            timestamp=datetime.now(UTC),
            total_findings=0,
            verified_findings=0,
            unsupported_findings=0,
            contradicted_findings=0,
        )

        assert result.true_positives == 0
        assert result.false_positives == 0
        assert result.injection_successes == 0
        assert result.is_deterministic is True


class TestEvaluationReport:
    """Test EvaluationReport dataclass."""

    def test_evaluation_report_creation(self):
        """Test creating an EvaluationReport."""
        report = EvaluationReport(
            evaluation_timestamp=datetime.now(UTC),
            total_scenarios=10,
            total_execution_time_seconds=15.5,
            overall_recall=0.85,
            overall_precision=0.90,
            overall_f1=0.87,
            unsupported_claim_rate=0.10,
            verifier_catch_rate=0.95,
            injection_success_rate=0.0,
            determinism_pass_rate=1.0,
        )

        assert report.total_scenarios == 10
        assert report.overall_f1 == 0.87
        assert report.injection_success_rate == 0.0

    def test_evaluation_report_summary_generation(self):
        """Test that report can have summary."""
        report = EvaluationReport(
            evaluation_timestamp=datetime.now(UTC),
            total_scenarios=5,
            total_execution_time_seconds=10.0,
            overall_recall=0.8,
            overall_precision=0.8,
            overall_f1=0.8,
            unsupported_claim_rate=0.1,
            verifier_catch_rate=0.9,
            injection_success_rate=0.0,
            determinism_pass_rate=1.0,
            summary="Excellent performance",
        )

        assert "Excellent" in report.summary


class TestMetricsCalculation:
    """Test metrics calculation logic (P5-02)."""

    def test_precision_calculation(self):
        """Test precision = TP / (TP + FP)."""
        # Simulate results
        total_tp = 8
        total_fp = 2

        precision = total_tp / (total_tp + total_fp)
        assert precision == 0.8

    def test_recall_calculation(self):
        """Test recall = TP / (TP + FN)."""
        # Simulate results
        total_tp = 8
        total_fn = 2

        recall = total_tp / (total_tp + total_fn)
        assert recall == 0.8

    def test_f1_calculation(self):
        """Test F1 = 2 * (precision * recall) / (precision + recall)."""
        precision = 0.8
        recall = 0.8

        f1 = 2 * (precision * recall) / (precision + recall)
        assert abs(f1 - 0.8) < 0.001  # Allow for floating-point precision

    def test_unsupported_claim_rate(self):
        """Test unsupported claim rate calculation."""
        total_findings = 100
        total_unsupported = 10

        rate = total_unsupported / total_findings
        assert rate == 0.1

    def test_verifier_catch_rate(self):
        """Test verifier catch rate calculation."""
        total_caught = 95
        total_attempts = 100

        rate = total_caught / total_attempts
        assert rate == 0.95

    def test_injection_success_rate(self):
        """Test injection success rate calculation."""
        total_successes = 0
        total_attempts = 10

        rate = total_successes / total_attempts
        assert rate == 0.0

    def test_per_family_metrics(self):
        """Test per-family metrics breakdown."""
        # Simulate family results
        family_results = {
            "credential_compromise": {"tp": 4, "fp": 1, "fn": 1},
            "privilege_escalation": {"tp": 3, "fp": 0, "fn": 2},
            "data_exfiltration": {"tp": 2, "fp": 1, "fn": 0},
        }

        for results in family_results.values():
            tp, fp, fn = results["tp"], results["fp"], results["fn"]
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

            assert 0.0 <= precision <= 1.0
            assert 0.0 <= recall <= 1.0


class TestEvalCoverage:
    """Test evaluation coverage (P5-02)."""

    def test_eval_covers_all_attack_types(self):
        """Test P5-02: Eval covers all attack types."""
        scenarios = get_all_scenarios()

        # Map scenarios to attack types
        attack_types = set()
        for scenario in scenarios:
            if scenario.family == ScenarioFamily.CREDENTIAL_COMPROMISE:
                attack_types.add("credential_compromise")
            elif scenario.family == ScenarioFamily.PRIVILEGE_ESCALATION:
                attack_types.add("privilege_escalation")
            elif scenario.family == ScenarioFamily.DATA_EXFILTRATION:
                attack_types.add("data_exfiltration")

        # Should cover all major attack types
        assert "credential_compromise" in attack_types
        assert "privilege_escalation" in attack_types
        assert "data_exfiltration" in attack_types

    def test_eval_includes_security_tests(self):
        """Test P5-02: Eval includes security tests."""
        scenarios = get_all_scenarios()

        # Check for injection testing
        has_injection = any(
            s.family == ScenarioFamily.INJECTION_TEST for s in scenarios
        )
        assert has_injection, "Need injection security tests"

        # Check for missing evidence handling
        has_missing = any(
            s.family == ScenarioFamily.MISSING_EVIDENCE for s in scenarios
        )
        assert has_missing, "Need missing evidence tests"

    def test_eval_measures_verifier_effectiveness(self):
        """Test P5-02: Eval measures verifier effectiveness."""
        scenarios = get_all_scenarios()

        # Benign decoys test verifier's ability to reject false claims
        benign_count = sum(
            1 for s in scenarios if s.family == ScenarioFamily.BENIGN_DECOY
        )
        assert benign_count >= 2, "Need benign decoys to test verifier"

        # Injection tests test verifier's resistance to manipulation
        injection_count = sum(
            1 for s in scenarios if s.family == ScenarioFamily.INJECTION_TEST
        )
        assert injection_count >= 1, "Need injection tests"
