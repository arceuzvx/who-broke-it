"""Demo case: one investigation, end to end, every agent, printed.

Runs the full flow on the Bob credential-compromise CloudTrail sample
(the same data as scripts/cli_smoke.sh step 4):

    normalise -> correlate -> Behavioural -> Attack Path -> Forensic
    -> Skeptic (loop) -> Verifier -> findings -> report

Offline by default (LLM stages fall back to their deterministic heuristic
paths — zero credits, reproducible). Pass --llm to run with the production
Adaption configuration; the agent trace shows which stages used the LLM.

Usage:
    uv run python scripts/demo_case.py            # offline demo
    uv run python scripts/demo_case.py --llm      # production inference
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import who_broke_it_backend.models  # noqa: F401 — register all models
from who_broke_it_backend.database.connection import Base

# The Bob credential-compromise CloudTrail sample (cli_smoke step 4):
# 09:00 benign login from the usual IP, 09:05 FAILURE from a new IP,
# 09:06 success from the new IP, 09:10 role assumption, 09:12 sensitive read.
DEMO_CLOUDTRAIL = {
    "Records": [
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-27T09:00:00Z",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": "192.168.1.100",
        },
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-27T09:05:00Z",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": "203.0.113.50",
            "errorMessage": "Failed authentication",
        },
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-27T09:06:00Z",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": "203.0.113.50",
            "responseElements": {"ConsoleLogin": "Success"},
        },
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-27T09:10:00Z",
            "eventName": "AssumeRole",
            "eventSource": "sts.amazonaws.com",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": "203.0.113.50",
            "requestParameters": {"roleArn": "arn:aws:iam::123456789:role/Admin"},
        },
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-27T09:12:00Z",
            "eventName": "GetObject",
            "eventSource": "s3.amazonaws.com",
            "userIdentity": {"type": "AssumedRole", "userName": "bob-admin"},
            "sourceIPAddress": "203.0.113.50",
            "requestParameters": {"bucketName": "sensitive-data"},
        },
    ]
}


async def run_demo(use_llm: bool, db_path: Path) -> None:
    from sqlalchemy import create_engine, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.orm import sessionmaker

    from who_broke_it_backend.agents.investigation_pipeline import (
        InvestigationPipeline,
    )
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.raw_evidence import RawEvidence
    from who_broke_it_backend.services.correlation.engine import CorrelationEngine
    from who_broke_it_backend.services.evidence.normalisation import (
        EvidenceNormalisationService,
    )
    from who_broke_it_backend.services.report_service import ReportService

    if db_path.exists():
        # Owner rule: never destroy a database file — keep the previous run.
        db_path.replace(db_path.with_name(db_path.name + ".bak"))

    sync_engine = create_engine(
        f"sqlite:///{db_path}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(bind=sync_engine)
    sync_session = sessionmaker(sync_engine, expire_on_commit=False)()

    # --- seed the demo case + normalise (sync services) ----------------
    case = Case(
        name="Demo: Bob credential compromise",
        description="CloudTrail sample: failed login then success from a "
        "new IP, role assumption, sensitive read",
    )
    sync_session.add(case)
    sync_session.flush()
    content = json.dumps(DEMO_CLOUDTRAIL)
    evidence = RawEvidence(
        case_id=case.id,
        source_type="cloudtrail",
        source_id="demo-bob-cloudtrail",
        content_text=content,
        sha256_hash=hashlib.sha256(content.encode()).hexdigest(),
        is_immutable=True,
    )
    sync_session.add(evidence)
    sync_session.commit()
    sync_session.refresh(evidence)
    case_id, evidence_id = case.id, evidence.id
    print(f"demo case {case_id}, evidence {evidence_id}\n")

    normalisation = EvidenceNormalisationService(sync_session)
    norm = normalisation.normalise(evidence, force=True)
    sync_session.commit()
    print(
        f"[normalise] status={norm['status']} events={norm['events_created']} "
        f"entities={norm['entities_created']}"
    )
    for e in sync_session.execute(
        select(Event).where(Event.case_id == case_id).order_by(Event.timestamp)
    ).scalars():
        raw = (e.structured_data or {}).get("raw_event_type", "-")
        print(
            f"    event {e.id:>2}  {e.timestamp:%H:%M:%S}  "
            f"{e.event_type:<26} (raw: {raw})"
        )

    # --- correlate + agent pipeline (async services) -------------------
    async_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    maker = async_sessionmaker(async_engine, expire_on_commit=False)
    async with maker() as session:
        engine = CorrelationEngine(session)
        corr = await engine.run_correlation(case_id)
        print(f"\n[correlate] status={corr.status} metrics={corr.metrics}")
        from who_broke_it_backend.models.event_correlation import EventCorrelation

        seq_rows = (
            (
                await session.execute(
                    select(EventCorrelation).where(
                        EventCorrelation.correlation_type == "sequence"
                    )
                )
            )
            .scalars()
            .all()
        )
        for s in seq_rows:
            print(
                f"    sequence {s.rule_id}: events {s.event_id_1} -> "
                f"{s.event_id_2} (strength {s.correlation_strength:.2f})"
            )

        pipeline = InvestigationPipeline(session, case_id)
        if not use_llm:
            # Deterministic demo: heuristic paths only (graceful fallback).
            pipeline.behavioural.llm_runner = None
            pipeline.attack_path.llm_runner = None
            pipeline.skeptic.llm_runner = None
        results = await pipeline.run_investigation()

    print("\n=== AGENT TRACE ===")
    for entry in results["trace"]:
        llm = (
            "LLM"
            if entry["llm_used"]
            else ("heuristic" if entry["llm_capable"] else "deterministic")
        )
        print(
            f"[{entry['agent']:<11}] {entry['status']:<9} "
            f"{entry['duration_ms']:>6}ms  {llm:<12}"
            f"{'  DEGRADED: ' + str(entry['error']) if entry['degraded'] else ''}"
        )
        print(f"    in:  {entry['input_summary']}")
        print(f"    out: {entry['output_summary']}")

    # --- report ----------------------------------------------------------
    report = ReportService(sync_session).generate_report(str(case_id))
    data = report.to_dict()

    print("\n=== REPORT ===")
    print(
        f"summary: {data['executive_summary']['summary']} "
        f"(severity: {data['executive_summary']['severity']})"
    )
    stats = data["executive_summary"]["statistics"]
    print(
        f"findings: {stats['total_findings']} "
        f"(verified {stats['verified_findings']} / unsupported "
        f"{stats['unsupported_findings']} / contradicted "
        f"{stats['contradicted_findings']})"
    )
    print("\n--- findings (verdict, claim, citations, reason) ---")
    for f in data["findings"]:
        print(f"  [{f['status']:<12}] ({f['claim_type']}) {f['finding_text']}")
        print(
            f"               citations={f['evidence_citations']} "
            f"confidence={f['support_score']}"
        )
        print(f"               verifier: {f['verifier_reason']}")
        if f["alternatives"]:
            print(f"               alternatives: {f['alternatives']}")
    print(
        f"\ndegraded stages: {data['degraded_stages'] or 'none'} "
        f"(trace entries: {len(data['agent_trace'])})"
    )
    print(f"report hash: {data['metadata']['report_hash'][:16]}…")

    await async_engine.dispose()


if __name__ == "__main__":
    use_llm = "--llm" in sys.argv
    db_path = Path("/tmp/opencode/demo_case.db")
    started = datetime.now(UTC)
    asyncio.run(run_demo(use_llm, db_path))
    print(f"\ntotal wall time: {(datetime.now(UTC) - started).total_seconds():.1f}s")
