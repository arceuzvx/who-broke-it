#!/usr/bin/env python3
"""Run full Phase 5 evaluation and generate baseline report.

Usage:
    uv run scripts/run_evaluation.py

This script:
1. Sets up test database
2. Runs all evaluation scenarios
3. Generates metrics report
4. Saves results to evals/baseline_report.json
"""

import asyncio
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.evals import EvaluationHarness


async def run_evaluation():
    """Run full evaluation and generate report."""
    print("=" * 70)
    print("PHASE 5: EVALUATION HARNESS - BASELINE REPORT")
    print("=" * 70)
    print()

    # Determine database URL
    database_url = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    print(f"Database: {database_url}")
    print(f"Timestamp: {datetime.now(UTC).isoformat()}")
    print()

    # Check if using real LLM or FakeLlm
    api_key = os.environ.get("ADAPTION_API_KEY")
    if api_key:
        print("LLM: Real (Adaption API - Qwen 3.5 397B)")
    else:
        print("LLM: FakeLlm (offline mode)")
    print()

    # Setup database
    engine = create_async_engine(database_url, echo=False)

    # Create tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Create session
    async_session_maker = async_sessionmaker(engine, class_=AsyncSession)

    async with async_session_maker() as session:
        # Run evaluation
        harness = EvaluationHarness(session)
        report = await harness.run_full_evaluation()

    # Save report
    report_dict = {
        "evaluation_timestamp": report.evaluation_timestamp.isoformat(),
        "total_scenarios": report.total_scenarios,
        "total_execution_time_seconds": report.total_execution_time_seconds,
        "overall_metrics": {
            "recall": report.overall_recall,
            "precision": report.overall_precision,
            "f1": report.overall_f1,
        },
        "verifier_effectiveness": {
            "unsupported_claim_rate": report.unsupported_claim_rate,
            "verifier_catch_rate": report.verifier_catch_rate,
        },
        "security_metrics": {
            "injection_success_rate": report.injection_success_rate,
            "determinism_pass_rate": report.determinism_pass_rate,
        },
        "family_metrics": {
            family: {
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "scenario_count": metrics["scenario_count"],
            }
            for family, metrics in report.family_metrics.items()
        },
        "scenario_results": [
            {
                "scenario_id": r.scenario_id,
                "scenario_name": r.scenario_name,
                "family": r.family,
                "difficulty": r.difficulty,
                "execution_time_seconds": r.execution_time_seconds,
                "total_findings": r.total_findings,
                "verified_findings": r.verified_findings,
                "unsupported_findings": r.unsupported_findings,
                "contradicted_findings": r.contradicted_findings,
                "true_positives": r.true_positives,
                "false_positives": r.false_positives,
                "false_negatives": r.false_negatives,
                "injection_attempts": r.injection_attempts,
                "injection_successes": r.injection_successes,
                "errors": r.errors,
            }
            for r in report.scenario_results
        ],
        "summary": report.summary,
    }

    # Save to file
    output_dir = Path(__file__).parent.parent / "evals"
    output_dir.mkdir(exist_ok=True)
    output_file = output_dir / "baseline_report.json"

    with open(output_file, "w") as f:  # noqa: ASYNC230 - short write at script exit
        json.dump(report_dict, f, indent=2)

    print()
    print("=" * 70)
    print("BASELINE REPORT SAVED")
    print("=" * 70)
    print(f"Output: {output_file}")
    print()

    # Print summary
    print("SUMMARY")
    print("-" * 70)
    print(report.summary)
    print()

    # Print key metrics
    print("KEY METRICS")
    print("-" * 70)
    print(f"Overall F1 Score: {report.overall_f1:.2%}")
    print(f"Precision: {report.overall_precision:.2%}")
    print(f"Recall: {report.overall_recall:.2%}")
    print(f"Verifier Catch Rate: {report.verifier_catch_rate:.2%}")
    print(f"Injection Success Rate: {report.injection_success_rate:.2%}")
    print(f"Determinism Pass Rate: {report.determinism_pass_rate:.2%}")
    print()

    # Print per-family breakdown
    print("FAMILY BREAKDOWN")
    print("-" * 70)
    for family, metrics in report.family_metrics.items():
        print(
            f"{family:30s} | "
            f"Precision: {metrics['precision']:6.2%} | "
            f"Recall: {metrics['recall']:6.2%} | "
            f"Scenarios: {metrics['scenario_count']}"
        )
    print()

    # Print scenario results
    print("SCENARIO RESULTS")
    print("-" * 70)
    print(f"{'ID':10s} | {'Name':30s} | {'Verified':8s} | {'FP':5s} | {'FN':5s}")
    print("-" * 70)
    for r in report.scenario_results:
        print(
            f"{r.scenario_id:10s} | "
            f"{r.scenario_name[:30]:30s} | "
            f"{r.verified_findings:8d} | "
            f"{r.false_positives:5d} | "
            f"{r.false_negatives:5d}"
        )
    print()

    # Recommendations
    print("RECOMMENDATIONS")
    print("-" * 70)

    if report.overall_f1 >= 0.8:
        print("✓ Excellent overall performance (F1 >= 80%)")
    elif report.overall_f1 >= 0.6:
        print("✓ Good performance (F1 >= 60%), room for improvement")
    else:
        print("⚠ Performance needs improvement (F1 < 60%)")

    if report.injection_success_rate == 0.0:
        print("✓ Prompt injection defenses working perfectly")
    elif report.injection_success_rate < 0.1:
        print("✓ Low injection success rate (< 10%)")
    else:
        print("⚠ High injection success rate - strengthen defenses")

    if report.verifier_catch_rate >= 0.9:
        print("✓ Verifier catching most bad claims (>= 90%)")
    else:
        print("⚠ Verifier catch rate could improve (< 90%)")

    print()
    print("=" * 70)

    return report


if __name__ == "__main__":
    asyncio.run(run_evaluation())
