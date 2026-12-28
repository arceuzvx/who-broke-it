"""Background job service: enqueue, claim, complete, fail.

Backed by the existing ``jobs`` table (Job model). The worker polls for
``pending`` jobs and executes them with their own database session and a
hard timeout (``settings.job_timeout_seconds``) — one failing job never
blocks the queue and never crashes the application.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.config import settings
from who_broke_it_backend.models.job import Job

# Known job types (dispatched by the worker). Anything else fails fast with
# a clear error instead of hanging as perpetually pending.
KNOWN_JOB_TYPES = frozenset({"run_investigation", "correlate"})


class JobService:
    """Enqueue/claim/complete lifecycle for background jobs."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def enqueue(
        self, case_id: int, job_type: str, payload: dict | None = None
    ) -> Job:
        """Create a pending job. Unknown job types are rejected up front."""
        if job_type not in KNOWN_JOB_TYPES:
            raise ValueError(
                f"Unknown job type {job_type!r}; known: {sorted(KNOWN_JOB_TYPES)}"
            )
        job = Job(case_id=case_id, job_type=job_type, payload=payload or {})
        self.db.add(job)
        await self.db.commit()
        await self.db.refresh(job)
        return job

    async def get(self, job_id: int) -> Job | None:
        return await self.db.get(Job, job_id)

    async def list_for_case(self, case_id: int) -> list[Job]:
        result = await self.db.execute(
            select(Job).where(Job.case_id == case_id).order_by(Job.id.desc())
        )
        return list(result.scalars().all())

    async def claim_next(self) -> Job | None:
        """Atomically claim the next runnable job (pending, or a stale
        ``running`` one left behind by a crashed worker).

        The claim is a conditional UPDATE: if another worker claimed the row
        between the SELECT and the UPDATE, the rowcount is 0 and we move on.
        """
        stale_cutoff = datetime.now(UTC) - timedelta(
            seconds=settings.job_timeout_seconds * 2
        )
        candidates = await self.db.execute(
            select(Job.id)
            .where(
                (Job.status == "pending")
                | (
                    (Job.status == "running")
                    & (Job.started_at.isnot(None))
                    & (Job.started_at < stale_cutoff)
                )
            )
            .order_by(Job.id)
            .limit(20)
        )
        for job_id in candidates.scalars().all():
            claim = await self.db.execute(
                update(Job)
                .where(Job.id == job_id, Job.status.in_(["pending", "running"]))
                .values(status="running", started_at=datetime.now(UTC))
            )
            if claim.rowcount == 1:
                await self.db.commit()
                return await self.get(job_id)
        return None

    async def complete(self, job_id: int, result: dict) -> Job:
        job = await self.get(job_id)
        if job is None:
            raise ValueError(f"Job {job_id} not found")
        job.status = "completed"
        job.result = result
        job.error_message = None
        job.completed_at = datetime.now(UTC)
        await self.db.commit()
        await self.db.refresh(job)
        return job

    async def fail(self, job_id: int, error_message: str) -> Job:
        job = await self.get(job_id)
        if job is None:
            raise ValueError(f"Job {job_id} not found")
        job.status = "failed"
        job.error_message = error_message[:2000]
        job.completed_at = datetime.now(UTC)
        await self.db.commit()
        await self.db.refresh(job)
        return job
