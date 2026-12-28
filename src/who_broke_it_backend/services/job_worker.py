"""Background job worker: executes queued investigation/correlation jobs.

Runs inside the application process (no broker, no new dependency): a single
asyncio task polls the jobs table every ``settings.job_poll_interval_seconds``
and executes one job at a time, each with its own short-lived database
session (the request-scoped session must never be shared with background
work — concurrent operations on one AsyncSession raise).

Bounds: every job runs under ``asyncio.wait_for`` with
``settings.job_timeout_seconds``; failures are recorded on the job row and
the worker keeps going.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy.ext.asyncio import async_sessionmaker

from who_broke_it_backend.config import settings
from who_broke_it_backend.services.jobs_service import JobService

logger = logging.getLogger(__name__)


class InvestigationJobWorker:
    """Polls the jobs table and executes one job at a time."""

    def __init__(self, session_factory: async_sessionmaker):
        self.session_factory = session_factory
        self._stopping = False
        self._task: asyncio.Task | None = None

    def start(self) -> None:
        """Start the polling loop as a background asyncio task."""
        if self._task is None or self._task.done():
            self._stopping = False
            self._task = asyncio.create_task(self.run_forever())

    async def stop(self) -> None:
        """Signal the loop to stop and wait for the current job to finish."""
        self._stopping = True
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, StopAsyncIteration):
                pass
            self._task = None

    async def run_forever(self) -> None:
        """Poll-and-execute loop; never raises (errors are logged + stored)."""
        while not self._stopping:
            try:
                processed = await self.process_one()
            except Exception:
                logger.exception("job worker iteration failed")
                processed = False
            if not processed:
                await asyncio.sleep(settings.job_poll_interval_seconds)

    async def process_one(self) -> bool:
        """Claim and execute one job. Returns False when the queue is empty.

        Public so tests can drive the worker deterministically without the
        polling loop.
        """
        claimed = await self._claim()
        if claimed is None:
            return False
        job_id, case_id, job_type, payload = claimed
        logger.info("job %s: executing %s for case %s", job_id, job_type, case_id)
        try:
            result = await asyncio.wait_for(
                self._execute(job_type, case_id, payload),
                timeout=settings.job_timeout_seconds,
            )
        except TimeoutError:
            await self._fail(
                job_id, f"job timed out after {settings.job_timeout_seconds}s"
            )
            return True
        except Exception as exc:  # noqa: BLE001 - job failure is data, not a crash
            await self._fail(job_id, f"{type(exc).__name__}: {exc}")
            return True
        await self._complete(job_id, result)
        return True

    async def _claim(self) -> tuple[int, int, str, dict] | None:
        async with self.session_factory() as session:
            job = await JobService(session).claim_next()
            if job is None:
                return None
            return job.id, job.case_id, job.job_type, dict(job.payload or {})

    async def _execute(self, job_type: str, case_id: int, payload: dict) -> dict:
        async with self.session_factory() as session:
            if job_type == "run_investigation":
                return await self._run_investigation(session, case_id)
            if job_type == "correlate":
                return await self._run_correlation(session, case_id)
            raise ValueError(f"Unknown job type {job_type!r}")

    @staticmethod
    async def _run_investigation(session, case_id: int) -> dict:
        from who_broke_it_backend.agents.investigation_pipeline import (
            InvestigationPipeline,
        )

        pipeline = InvestigationPipeline(session, case_id)
        results = await pipeline.run_investigation()
        return {
            "verified_count": len(results.get("verified_findings", [])),
            "unsupported_count": len(results.get("unsupported_findings", [])),
            "contradicted_count": len(results.get("contradicted_findings", [])),
            "persisted_finding_ids": results.get("persisted_finding_ids", []),
            "degraded_stages": results.get("degraded_stages", []),
            "trace": [
                {
                    "agent": entry.get("agent"),
                    "status": entry.get("status"),
                    "duration_ms": entry.get("duration_ms"),
                    "llm_used": entry.get("llm_used"),
                    "degraded": entry.get("degraded"),
                }
                for entry in results.get("trace", [])
            ],
        }

    @staticmethod
    async def _run_correlation(session, case_id: int) -> dict:
        from who_broke_it_backend.services.correlation.engine import CorrelationEngine

        result = await CorrelationEngine(session).run_correlation(case_id)
        return {
            "status": result.status,
            "correlation_run_id": result.correlation_run_id,
            "metrics": result.metrics or {},
            "error": result.error_message,
        }

    async def _complete(self, job_id: int, result: dict) -> None:
        async with self.session_factory() as session:
            await JobService(session).complete(job_id, result)
        logger.info("job %s: completed", job_id)

    async def _fail(self, job_id: int, error: str) -> None:
        async with self.session_factory() as session:
            await JobService(session).fail(job_id, error)
        logger.warning("job %s: failed: %s", job_id, error)
