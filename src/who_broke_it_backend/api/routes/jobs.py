"""Background job API: enqueue investigations, poll status/results.

Jobs are executed by the in-process worker (services/job_worker.py). All
endpoints are ownership-scoped: a job is visible only through its case's
owner (hard rule 5).
"""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from who_broke_it_backend.database.session import AsyncDbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.services.auth import get_current_user_optional
from who_broke_it_backend.services.jobs_service import JobService

router = APIRouter(tags=["Jobs"])


def _job_to_dict(job: Any) -> dict[str, Any]:
    return {
        "id": job.id,
        "case_id": job.case_id,
        "job_type": job.job_type,
        "status": job.status,
        "payload": job.payload,
        "result": job.result,
        "error_message": job.error_message,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": (job.completed_at.isoformat() if job.completed_at else None),
    }


async def _owned_job(job_id: int, db: AsyncDbSession, user_identity: str):
    job = await JobService(db).get(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} not found",
        )
    case = await db.get(Case, job.case_id)
    if case is None or (case.owner_id is not None and case.owner_id != user_identity):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} not found",
        )
    return job


@router.get("/jobs/{job_id}")
async def get_job(
    job_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
) -> dict[str, Any]:
    """Job status and result (ownership-scoped through its case)."""
    job = await _owned_job(job_id, db, user_identity)
    return _job_to_dict(job)


@router.get("/cases/{case_id}/jobs")
async def list_case_jobs(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
) -> list[dict[str, Any]]:
    """All jobs for a case, newest first (ownership-scoped)."""
    case = await db.get(Case, case_id)
    if case is None or (case.owner_id is not None and case.owner_id != user_identity):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )
    jobs = await JobService(db).list_for_case(case_id)
    return [_job_to_dict(job) for job in jobs]


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(
    job_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
) -> dict[str, Any]:
    """Cancel a pending job (running jobs are left to the worker's timeout)."""
    job = await _owned_job(job_id, db, user_identity)
    if job.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Only pending jobs can be cancelled (status={job.status})",
        )
    job.status = "cancelled"
    job.completed_at = job.completed_at or datetime.now(UTC)
    await db.commit()
    await db.refresh(job)
    return _job_to_dict(job)
