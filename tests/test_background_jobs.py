"""Background job tests: enqueue → worker → status/result, offline.

The worker is driven through ``process_one()`` (no polling loop) so tests
are deterministic. All LLM stages run as heuristic fallbacks (no API key
use); the pipeline path is the same one the demo exercises.
"""

import json

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import who_broke_it_backend.models  # noqa: F401 — register all models
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.job_worker import InvestigationJobWorker
from who_broke_it_backend.services.jobs_service import JobService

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
            "eventTime": "2026-12-27T09:12:00Z",
            "eventName": "GetObject",
            "eventSource": "s3.amazonaws.com",
            "userIdentity": {"type": "AssumedRole", "userName": "bob-admin"},
            "sourceIPAddress": "203.0.113.50",
            "requestParameters": {"bucketName": "sensitive-data"},
        },
    ]
}


@pytest.fixture(autouse=True)
def offline_llm(monkeypatch):
    """Force heuristic paths: background-job tests must not spend credits."""
    from who_broke_it_backend.agents import llm_support

    monkeypatch.setattr(llm_support, "llm_enabled", lambda: False)


@pytest.fixture
def job_env(tmp_path):
    """Async engine + session factory + worker, driven without polling."""
    db_file = tmp_path / "jobs_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")

    import asyncio

    async def _create():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_create())

    maker = async_sessionmaker(engine, expire_on_commit=False)
    worker = InvestigationJobWorker(maker)
    yield maker, worker

    async def _dispose():
        await engine.dispose()

    asyncio.run(_dispose())


async def _seed_case(maker) -> int:
    """A case with normalised evidence ready for correlate + investigate."""

    async with maker() as session:
        case = Case(name="jobs test case", owner_id="test-user")
        session.add(case)
        await session.flush()
        content = json.dumps(CLOUDTRAIL_SAMPLE)
        evidence = RawEvidence(
            case_id=case.id,
            source_type="cloudtrail",
            source_id="jobs-ev",
            content_text=content,
            sha256_hash="jobs-digest",
            is_immutable=True,
        )
        session.add(evidence)
        await session.commit()
        # The normalisation service is sync-session based; the async test
        # session cannot drive it — run the deterministic normalisers inline
        # instead (same code path the service dispatches to).
        from datetime import UTC, datetime

        from who_broke_it_backend.models.event import Event
        from who_broke_it_backend.services.evidence.event_taxonomy import (
            canonicalise_event,
        )
        from who_broke_it_backend.services.evidence.normalizers import AWSNormalizer

        for event_data in AWSNormalizer().normalise_events(json.loads(content)):
            event_data = canonicalise_event(event_data)
            session.add(
                Event(
                    case_id=case.id,
                    raw_evidence_id=evidence.id,
                    timestamp=datetime.fromisoformat(event_data["timestamp"]),
                    ingest_timestamp=datetime.now(UTC),
                    event_type=event_data["event_type"],
                    summary=event_data["summary"],
                    structured_data=event_data.get("structured_data"),
                )
            )
        await session.commit()
        return case.id


@pytest.mark.asyncio
async def test_enqueue_and_run_investigation_job(job_env):
    maker, worker = job_env
    case_id = await _seed_case(maker)

    async with maker() as session:
        correlate_job = await JobService(session).enqueue(case_id, "correlate")
        investigation_job = await JobService(session).enqueue(
            case_id, "run_investigation"
        )

    # Queue order: correlate must complete before the investigation runs
    # (the same precondition the synchronous endpoints document).
    assert await worker.process_one() is True  # correlate
    assert await worker.process_one() is True  # run_investigation
    assert await worker.process_one() is False  # queue drained

    async with maker() as session:
        corr = await JobService(session).get(correlate_job.id)
        finished = await JobService(session).get(investigation_job.id)
    assert corr.status == "completed"
    assert corr.result["metrics"]["sequence_count"] >= 2
    assert finished.status == "completed"
    assert finished.result["verified_count"] >= 3
    assert finished.result["contradicted_count"] >= 1
    assert len(finished.result["persisted_finding_ids"]) >= 4
    assert finished.error_message is None
    assert [t["agent"] for t in finished.result["trace"]] == [
        "behavioural",
        "forensic",
        "attack_path",
        "skeptic",
        "skeptic",
        "verifier",
    ]


@pytest.mark.asyncio
async def test_unknown_job_type_rejected(job_env):
    maker, _worker = job_env
    async with maker() as session:
        case = Case(name="x", owner_id="test-user")
        session.add(case)
        await session.commit()
        with pytest.raises(ValueError, match="Unknown job type"):
            await JobService(session).enqueue(case.id, "deploy_to_prod")


@pytest.mark.asyncio
async def test_failing_job_recorded_and_worker_survives(job_env, monkeypatch):
    maker, worker = job_env
    case_id = await _seed_case(maker)

    async with maker() as session:
        job = await JobService(session).enqueue(case_id, "run_investigation")
        job_id = job.id

    from who_broke_it_backend.agents import investigation_pipeline as ip_mod

    original = ip_mod.InvestigationPipeline.run_investigation

    async def exploding(self):
        raise RuntimeError("pipeline exploded")

    monkeypatch.setattr(ip_mod.InvestigationPipeline, "run_investigation", exploding)
    try:
        processed = await worker.process_one()
    finally:
        monkeypatch.setattr(ip_mod.InvestigationPipeline, "run_investigation", original)

    assert processed is True
    async with maker() as session:
        failed = await JobService(session).get(job_id)
    assert failed.status == "failed"
    assert "pipeline exploded" in failed.error_message

    # The worker is still alive: a healthy job afterwards completes.
    async with maker() as session:
        await JobService(session).enqueue(case_id, "correlate")
    assert await worker.process_one() is True
    async with maker() as session:
        completed = [
            j
            for j in await JobService(session).list_for_case(case_id)
            if j.job_type == "correlate"
        ]
    assert completed[0].status == "completed"
    assert completed[0].result["metrics"]["event_count"] >= 4


@pytest.mark.asyncio
async def test_stale_running_job_is_reclaimed(job_env):
    """A 'running' job left behind by a crashed worker gets re-executed."""
    maker, worker = job_env
    case_id = await _seed_case(maker)

    async with maker() as session:
        job = await JobService(session).enqueue(case_id, "correlate")
        job_id = job.id
        # Simulate a crashed worker: mark it running with an old started_at.
        from datetime import UTC, datetime, timedelta

        job.status = "running"
        job.started_at = datetime.now(UTC) - timedelta(seconds=99999)
        await session.commit()

    assert await worker.process_one() is True
    async with maker() as session:
        reclaimed = await JobService(session).get(job_id)
    assert reclaimed.status == "completed"
    assert reclaimed.result["status"] == "completed"
