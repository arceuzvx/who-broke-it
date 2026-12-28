"""Demo-case end-to-end integration test (offline — no LLM, no network).

Runs the exact demo flow from scripts/demo_case.py on the Bob
credential-compromise CloudTrail sample:

    ingest -> normalise (canonical taxonomy) -> correlate (SEQ rules)
    -> agent pipeline (all agents, heuristic paths) -> verifier -> report

Asserts:
- sequence correlations exist (SEQ-001 and SEQ-003 fired),
- the report has >= 3 verified findings with citations,
- >= 1 finding is rejected by the verifier (the gate is visible),
- the agent trace lists every agent with input/output/llm-or-heuristic.
"""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

import who_broke_it_backend.models  # noqa: F401 — register all models
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.event_correlation import EventCorrelation
from who_broke_it_backend.models.raw_evidence import RawEvidence

CLOUDTRAIL_SAMPLE = {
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


@pytest.fixture
def demo_db(tmp_path):
    """File-based SQLite shared by the sync and async halves of the flow."""
    db_file = tmp_path / "demo_case_e2e.db"
    sync_engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(bind=sync_engine)
    sync_maker = sessionmaker(sync_engine, expire_on_commit=False)

    async def _dispose():
        await async_engine.dispose()

    async_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async_maker = async_sessionmaker(async_engine, expire_on_commit=False)
    yield sync_maker, async_maker

    import asyncio

    asyncio.run(_dispose())


async def _run_demo_flow(sync_maker, async_maker):
    """The demo flow: seed -> normalise -> correlate -> pipeline -> report."""
    from who_broke_it_backend.agents.investigation_pipeline import (
        InvestigationPipeline,
    )
    from who_broke_it_backend.services.correlation.engine import CorrelationEngine
    from who_broke_it_backend.services.evidence.normalisation import (
        EvidenceNormalisationService,
    )

    sync_session = sync_maker()
    case = Case(name="Demo: Bob credential compromise")
    sync_session.add(case)
    sync_session.flush()
    content = json.dumps(CLOUDTRAIL_SAMPLE)
    evidence = RawEvidence(
        case_id=case.id,
        source_type="cloudtrail",
        source_id="demo-cloudtrail",
        content_text=content,
        sha256_hash="demo-e2e-digest",
        is_immutable=True,
    )
    sync_session.add(evidence)
    sync_session.commit()
    sync_session.refresh(evidence)
    case_id = case.id

    # Normalise: the canonical taxonomy maps aws:* to the rule vocabulary.
    normalisation = EvidenceNormalisationService(sync_session)
    norm = normalisation.normalise(evidence, force=True)
    sync_session.commit()
    assert norm["status"] == "complete"
    assert norm["events_created"] == 5

    event_types = [
        e.event_type
        for e in sync_session.execute(select_event_query(case_id)).scalars()
    ]
    assert event_types == [
        "authentication_success",
        "authentication_failure",
        "authentication_success",
        "iam_change",
        "sensitive_access",
    ]
    raw_types = [
        (e.structured_data or {}).get("raw_event_type")
        for e in sync_session.execute(select_event_query(case_id)).scalars()
    ]
    assert raw_types == [
        "aws:ConsoleLogin",
        "aws:ConsoleLogin",
        "aws:ConsoleLogin",
        "aws:AssumeRole",
        "aws:GetObject",
    ]

    # Correlate: deterministic sequence detection.
    async with async_maker() as session:
        engine = CorrelationEngine(session)
        corr = await engine.run_correlation(case_id)
        assert corr.status == "completed", corr.error_message
        assert corr.metrics["sequence_count"] >= 2

        seq_rows = (await session.execute(select_seq_query())).scalars().all()
        rules = {row.rule_id for row in seq_rows}
        assert "SEQ-001" in rules, "failure -> success must be detected"
        assert "SEQ-003" in rules, "authentication -> sensitive must be detected"

        # Pipeline: heuristic paths (offline; LLM runners forced off).
        pipeline = InvestigationPipeline(session, case_id)
        pipeline.behavioural.llm_runner = None
        pipeline.attack_path.llm_runner = None
        pipeline.skeptic.llm_runner = None
        results = await pipeline.run_investigation()

    # Report from the persisted data.
    from who_broke_it_backend.services.report_service import ReportService

    report = ReportService(sync_session).generate_report(str(case_id))
    return results, report.to_dict()


def select_event_query(case_id):
    from sqlalchemy import select

    return select(Event).where(Event.case_id == case_id).order_by(Event.timestamp)


def select_seq_query():
    from sqlalchemy import select

    return select(EventCorrelation).where(
        EventCorrelation.correlation_type == "sequence"
    )


@pytest.mark.asyncio
async def test_demo_case_end_to_end_offline(demo_db):
    sync_maker, async_maker = demo_db
    results, report = await _run_demo_flow(sync_maker, async_maker)

    # --- sequence correlations exist (already asserted in the flow) -------

    # --- findings: substantive, cited, verdicts ---------------------------
    stats = report["executive_summary"]["statistics"]
    assert stats["verified_findings"] >= 3, stats
    assert stats["contradicted_findings"] >= 1, stats
    assert stats["total_findings"] == (
        stats["verified_findings"]
        + stats["unsupported_findings"]
        + stats["contradicted_findings"]
    )

    verified = [f for f in report["findings"] if f["status"] == "verified"]
    for finding in verified:
        assert finding["evidence_citations"], "every finding cites evidence"
        assert finding["verifier_reason"] == "All verification rules passed"

    # The headline finding names the concrete failure->success pattern.
    statements = " | ".join(f["finding_text"] for f in report["findings"])
    assert "authentication_failure (event" in statements
    assert "authentication_success (event" in statements
    assert "203.0.113.50" in statements  # the new source IP is named

    # The gate is visible: the attribution hypothesis is rejected with the
    # banned-language reason.
    rejected = [f for f in report["findings"] if f["status"] == "contradicted"]
    assert any(
        "banned attribution" in (f["verifier_reason"] or "") for f in rejected
    ), rejected

    # --- trace: every agent, with input/output and llm-or-heuristic ------
    trace = report["agent_trace"]
    agents = [entry["agent"] for entry in trace]
    for expected in ("behavioural", "forensic", "attack_path", "skeptic", "verifier"):
        assert expected in agents, f"trace missing {expected}: {agents}"
    for entry in trace:
        assert entry["input_summary"], entry
        assert entry["output_summary"], entry
        assert entry["duration_ms"] is not None
        assert entry["llm_used"] is False  # offline run: heuristic paths

    # A clean offline run degrades nothing.
    assert report["degraded_stages"] == [], report["degraded_stages"]

    # The pipeline response itself carries the same trace.
    assert results["trace"][-1]["agent"] == "verifier"
    assert results["degraded_stages"] == []


@pytest.mark.asyncio
async def test_demo_case_pipeline_survives_failing_agent(demo_db, monkeypatch):
    """One failing agent must not fail the pipeline (task 5)."""
    sync_maker, async_maker = demo_db
    from who_broke_it_backend.agents.behavioural_agent import BehaviouralAgent

    original = BehaviouralAgent._detect_anomalies

    async def exploding(self, request):
        raise RuntimeError("behavioural stage exploded")

    monkeypatch.setattr(BehaviouralAgent, "_detect_anomalies", exploding)
    try:
        results, report = await _run_demo_flow(sync_maker, async_maker)
    finally:
        monkeypatch.setattr(BehaviouralAgent, "_detect_anomalies", original)

    # The behavioural stage degraded; the pipeline still completed end to end.
    assert results["degraded_stages"] == ["behavioural"]
    behavioural_entry = next(
        e for e in report["agent_trace"] if e["agent"] == "behavioural"
    )
    assert behavioural_entry["degraded"] is True
    assert "behavioural stage exploded" in (behavioural_entry["error"] or "")
    # The remaining agents still produced verdicts.
    stats = report["executive_summary"]["statistics"]
    assert stats["verified_findings"] >= 2
