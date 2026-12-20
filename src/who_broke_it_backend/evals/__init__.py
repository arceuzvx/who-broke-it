"""Evaluation package for Who Broke It.

This package provides:
- Scenario definitions with ground truth
- Evaluation harness for running scenarios
- Metrics calculation and reporting
"""

from who_broke_it_backend.evals.evaluation_harness import (
    EvaluationHarness,
    EvaluationReport,
    ScenarioRunner,
    run_evaluation,
)
from who_broke_it_backend.evals.scenario_definitions import (
    GroundTruthEvent,
    Scenario,
    ScenarioFamily,
    get_all_scenarios,
)

__all__ = [
    "EvaluationHarness",
    "EvaluationReport",
    "GroundTruthEvent",
    "Scenario",
    "ScenarioFamily",
    "ScenarioRunner",
    "get_all_scenarios",
    "run_evaluation",
]
