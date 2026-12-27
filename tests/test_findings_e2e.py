"""End-to-end: pipeline findings persist as Finding rows and reach the report.

Uses a file-based SQLite database shared between an async engine (the pipeline)
and a sync engine (the report service), so the full chain is exercised:
agents -> verifier gate -> Finding rows -> report with evidence citations.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

from who_broke_it_backend.agents.investigation_pipeline import InvestigationPipeline
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.finding import Finding
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.report_service import ReportService


@pytest_asyncio.fixture
async def shared_db(tmp_path: Path):
    """One file-based SQLite DB shared by async (pipeline) and sync (report)."""
    db_file = tmp_path / "e2e_findings.db"
    async_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_maker = async_sessionmaker(async_engine, expire_on_commit=False)
    sync_maker = sessionmaker(create_engine(f"sqlite:///{db_file}"))
    yield async_maker, sync_maker
    await async_engine.dispose()


@pytest.fixture
def offline_llm(monkeypatch):
    """Force the heuristic path — no LLM calls in this test."""
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)


@pytest.mark.asyncio
async def test_findings_persist_and_reach_the_report(shared_db, offline_llm):
    async_maker, sync_maker = shared_db

    # Seed: case + evidence
    async with async_maker() as session:
        case = Case(name="Findings e2e case")
        session.add(case)
        await session.flush()
        case_id = case.id
        evidence = RawEvidence(
            case_id=case_id,
            source_type="file_upload",
            source_id="e2e-evidence",
            content_text=json.dumps(
                {"events": [{"kind": "auth", "at": "2025-01-01T00:00:00Z"}]}
            ),
            sha256_hash="e2e-digest",
            is_immutable=True,
        )
        session.add(evidence)
        await session.commit()
        evidence_id = evidence.id

        # Normalised events: enough volume that one type is statistically rare
        # (the behavioural agent's heuristic) and one is not.
        from who_broke_it_backend.models.event import Event

        base_time = datetime(2025, 1, 1, 9, 0, 0, tzinfo=UTC)
        for index in range(12):
            event = Event(
                case_id=case_id,
                raw_evidence_id=evidence_id,
                timestamp=base_time.replace(minute=index),
                ingest_timestamp=base_time.replace(minute=index),
                event_type=("rare_exfil_attempt" if index == 11 else "auth_success"),
                summary=f"synthetic event {index}",
            )
            session.add(event)
        await session.commit()

    # Run the pipeline (heuristic agents; verifier gate; persistence)
    async with async_maker() as session:
        pipeline = InvestigationPipeline(session, case_id)
        results = await pipeline.run_investigation()

    assert results["persisted_finding_ids"], "pipeline must persist Finding rows"

    # Findings exist with claim types and verdicts
    async with async_maker() as session:
        rows = (
            (await session.execute(select(Finding).where(Finding.case_id == case_id)))
            .scalars()
            .all()
        )
    assert rows, "Finding rows must exist"
    assert all(
        r.claim_type in {"observation", "correlation", "inference", "hypothesis"}
        for r in rows
    )
    assert all(r.structured_data and "verdict" in r.structured_data for r in rows)

    # The report service (sync session, same file) must show them
    def build_report():
        session = sync_maker()
        try:
            service = ReportService(session)
            return service.generate_report(str(case_id))
        finally:
            session.close()

    report = build_report()
    report_dict = report.to_dict()
    stats = report_dict["executive_summary"]["statistics"]
    assert stats["total_findings"] >= len(rows), (
        "report must surface the persisted findings"
    )
    assert report_dict["metadata"]["case_id"] == case_id
