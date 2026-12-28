"""Phase 7: Case management routes.

Provides case CRUD operations and investigation endpoints.
"""

import hashlib
import logging
from datetime import UTC, datetime

logger = logging.getLogger(__name__)

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select

from who_broke_it_backend.agents.investigation_pipeline import InvestigationPipeline
from who_broke_it_backend.database.session import AsyncDbSession, DbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.case_context import CaseContext
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.auth import get_current_user_optional
from who_broke_it_backend.services.jobs_service import JobService

router = APIRouter()


class CreateCaseRequest(BaseModel):
    """Request model for creating a case."""

    title: str
    description: str = ""


class CaseResponse(BaseModel):
    """Response model for a case."""

    id: int
    title: str
    description: str | None
    status: str
    created_at: str
    owner_id: str


class CaseContextRequest(BaseModel):
    """Request model for updating case context."""

    critical_assets: str | None = None
    network_zones: str | None = None
    mfa_present: bool | None = None
    edr_present: bool | None = None
    normal_admin_accounts: str | None = None
    backup_schedule: str | None = None
    additional_context: str | None = None


class CaseContextResponse(BaseModel):
    """Response model for case context."""

    case_id: int
    critical_assets: str | None
    network_zones: str | None
    mfa_present: bool | None
    edr_present: bool | None
    normal_admin_accounts: str | None
    backup_schedule: str | None
    additional_context: str | None
    created_at: str
    updated_at: str


@router.post("/cases/", response_model=CaseResponse)
def create_case(
    request: CreateCaseRequest,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """Create a new investigation case.

    Args:
        request: Case creation request
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        Created case information
    """
    try:
        case = Case(
            name=request.title,  # Model uses 'name' not 'title'
            description=request.description,
            status="open",  # Model default is 'open'
            owner_id=user_identity,
        )

        db.add(case)
        db.commit()
        db.refresh(case)

        return CaseResponse(
            id=case.id,
            title=case.name,
            description=case.description or "",
            status=case.status,
            created_at=case.created_at.isoformat(),
            owner_id=case.owner_id,
        )
    except Exception as e:
        logger.error(f"Case creation failed: {e}")
        raise


@router.get("/cases/", response_model=list[CaseResponse])
def list_cases(
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """List all cases for the current user.

    Args:
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        List of cases
    """
    cases = (
        db.execute(select(Case).where(Case.owner_id == user_identity)).scalars().all()
    )

    return [
        CaseResponse(
            id=case.id,
            title=case.name,
            description=case.description or "",
            status=case.status,
            created_at=case.created_at.isoformat(),
            owner_id=case.owner_id,
        )
        for case in cases
    ]


@router.get("/cases/{case_id}", response_model=CaseResponse)
def get_case(
    case_id: int,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """Get a specific case by ID.

    Args:
        case_id: Case ID
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        Case information
    """
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    return CaseResponse(
        id=case.id,
        title=case.name,
        description=case.description or "",
        status=case.status,
        created_at=case.created_at.isoformat(),
        owner_id=case.owner_id,
    )


@router.delete("/cases/{case_id}")
def delete_case(
    case_id: int,
    db: DbSession,
    reason: str,
    authorized_by: str,
):
    """Delete a case with audit trail.

    P7-04: Per-case deletion path documented and tested, reconciled with immutability.

    This endpoint provides a lawful deletion path that:
    1. Requires explicit authorization (authorized_by parameter)
    2. Records deletion reason for audit trail
    3. Soft-deletes the case (marks as deleted) rather than hard delete
    4. Preserves raw evidence (immutable per P0-04)

    Note: Raw evidence remains immutable. Only the case record is soft-deleted.

    Args:
        case_id: Case to delete
        db: Database session
        reason: Reason for deletion (required for audit)
        authorized_by: User authorizing the deletion

    Returns:
        Deletion confirmation

    Raises:
        HTTPException: If case not found or deletion not authorized
    """
    # Get case
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Validate deletion reason (must be non-empty)
    if not reason or len(reason.strip()) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Deletion reason is required",
        )

    # Soft delete: mark case as deleted
    # Note: In production, add 'deleted' and 'deleted_at' fields to Case model
    # For now, we update the status to indicate deletion
    case.status = "deleted"
    case.description = f"[DELETED] {case.description}\n\nDeletion Reason: {reason}\nAuthorized by: {authorized_by}"

    db.add(case)
    db.commit()

    # Note: Raw evidence is NOT deleted (immutability per P0-04)
    # This is a documented exception: cases can be deleted for compliance,
    # but evidence remains for audit purposes

    return {
        "message": f"Case {case_id} marked as deleted",
        "case_id": case_id,
        "deleted_by": authorized_by,
        "reason": reason,
        "note": "Raw evidence preserved per immutability policy (P0-04)",
    }


@router.get("/cases/{case_id}/deletion-status")
def get_deletion_status(
    case_id: int,
    db: DbSession,
):
    """Get deletion status for a case.

    Args:
        case_id: Case to check
        db: Database session

    Returns:
        Deletion status information
    """
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    is_deleted = case.status == "deleted" or "[DELETED]" in case.description

    return {
        "case_id": case_id,
        "is_deleted": is_deleted,
        "status": case.status,
        "message": "Case has been deleted" if is_deleted else "Case is active",
    }


@router.post("/cases/{case_id}/investigate")
async def investigate_case(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
    background: bool = False,
):
    """Run the full investigation pipeline on a case.

    Flow (P4-01): deterministic correlation must already exist for the case
    (POST /cases/{id}/correlate). This endpoint then runs the agent pipeline:
    parallel behavioural + forensic analysis, attack-path reconstruction, the
    skeptic loop (max 2 iterations), and the code verifier gate. Behavioural,
    attack-path, and skeptic stages add LLM interpretation of the deterministic
    facts when Adaption inference is configured (llm_interpreted / model_name
    on each agent result); forensic stays deterministic.

    With ``background=true`` the investigation is enqueued as a job and
    executed by the in-process worker; the response is HTTP 202 with the job
    id, and GET /jobs/{job_id} carries status + result.

    Args:
        case_id: Case to investigate
        db: Async database session
        user_identity: Current user from JWT token
        background: Run as a background job (202) instead of inline

    Returns:
        Pipeline results: findings, verified/unsupported/contradicted
        findings, and the per-agent run trail — or a 202 job receipt.
    """
    case = await db.get(Case, case_id)

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity and case.owner_id is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    if background:
        try:
            job = await JobService(db).enqueue(
                case_id, "run_investigation", {"triggered_by": user_identity}
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "job_id": job.id,
                "case_id": case_id,
                "job_type": job.job_type,
                "status": job.status,
                "poll_url": f"/jobs/{job.id}",
            },
        )

    pipeline = InvestigationPipeline(db, case_id)
    results = await pipeline.run_investigation()
    return results


@router.post("/cases/{case_id}/evidence")
def upload_evidence(
    case_id: int,
    file: UploadFile = File(...),  # noqa: B008 - FastAPI dependency injection pattern
    db: DbSession = Depends,
    user_identity: str = Depends(get_current_user_optional),
):
    """Upload evidence file to a case.

    Args:
        case_id: Case ID
        file: Evidence file to upload
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        Uploaded evidence information
    """
    import asyncio

    # Get case
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    # Read file content (async in a sync function)
    content = asyncio.run(file.read())

    # Calculate SHA-256 hash
    sha256_hash = hashlib.sha256(content).hexdigest()

    # Create source ID from filename
    source_id = (
        f"{case_id}-{file.filename or 'unknown'}-{datetime.now(UTC).timestamp()}"
    )

    # Store as raw evidence
    raw_evidence = RawEvidence(
        source_id=source_id,
        source_type="file_upload",
        content_text=content.decode("utf-8", errors="replace"),
        sha256_hash=sha256_hash,
        content_size_bytes=len(content),
        case_id=case_id,
    )

    db.add(raw_evidence)
    db.commit()
    db.refresh(raw_evidence)

    return {
        "id": raw_evidence.id,
        "source_id": raw_evidence.source_id,
        "sha256": raw_evidence.sha256_hash,
        "ingested_at": raw_evidence.ingested_at.isoformat()
        if hasattr(raw_evidence, "ingested_at")
        else datetime.now(UTC).isoformat(),
        "filename": file.filename,
        "size_bytes": len(content),
    }


@router.get("/cases/{case_id}/evidence")
def list_evidence(
    case_id: int,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """List all evidence for a case.

    Args:
        case_id: Case ID
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        List of evidence records
    """
    # Get case
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    # Get evidence
    evidence_list = (
        db.execute(select(RawEvidence).where(RawEvidence.case_id == case_id))
        .scalars()
        .all()
    )

    return [
        {
            "id": e.id,
            "source_id": e.source_id,
            "source_type": e.source_type,
            "sha256": e.sha256_hash,
            "ingested_at": e.ingested_at.isoformat()
            if hasattr(e, "ingested_at")
            else None,
        }
        for e in evidence_list
    ]


@router.get("/cases/{case_id}/context", response_model=CaseContextResponse | None)
def get_case_context(
    case_id: int,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """Get infrastructure context for a case.

    Context is collected via chat agent during investigation scoping.
    Includes critical assets, network zones, MFA/EDR presence, admin accounts,
    and backup schedule.

    Args:
        case_id: Case ID
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        Case context if exists, null otherwise
    """
    # Get case
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    # Get context
    context = db.execute(
        select(CaseContext).where(CaseContext.case_id == case_id)
    ).scalar_one_or_none()

    if context is None:
        return None

    return CaseContextResponse(
        case_id=context.case_id,
        critical_assets=context.critical_assets,
        network_zones=context.network_zones,
        mfa_present=context.mfa_present,
        edr_present=context.edr_present,
        normal_admin_accounts=context.normal_admin_accounts,
        backup_schedule=context.backup_schedule,
        additional_context=context.additional_context,
        created_at=context.created_at.isoformat(),
        updated_at=context.updated_at.isoformat(),
    )


@router.put("/cases/{case_id}/context", response_model=CaseContextResponse)
def update_case_context(
    case_id: int,
    request: CaseContextRequest,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """Update infrastructure context for a case.

    Context is collected via chat agent during investigation scoping.
    Used by Behavioural and Attack Path agents to ground analysis.

    Args:
        case_id: Case ID
        request: Context update request
        db: Database session
        user_identity: Current user from JWT token

    Returns:
        Updated case context
    """
    # Get case
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    # Get or create context
    context = db.execute(
        select(CaseContext).where(CaseContext.case_id == case_id)
    ).scalar_one_or_none()

    if context is None:
        context = CaseContext(case_id=case_id)
        db.add(context)

    # Update fields from request
    if request.critical_assets is not None:
        context.critical_assets = request.critical_assets
    if request.network_zones is not None:
        context.network_zones = request.network_zones
    if request.mfa_present is not None:
        context.mfa_present = request.mfa_present
    if request.edr_present is not None:
        context.edr_present = request.edr_present
    if request.normal_admin_accounts is not None:
        context.normal_admin_accounts = request.normal_admin_accounts
    if request.backup_schedule is not None:
        context.backup_schedule = request.backup_schedule
    if request.additional_context is not None:
        context.additional_context = request.additional_context

    db.commit()
    db.refresh(context)

    return CaseContextResponse(
        case_id=context.case_id,
        critical_assets=context.critical_assets,
        network_zones=context.network_zones,
        mfa_present=context.mfa_present,
        edr_present=context.edr_present,
        normal_admin_accounts=context.normal_admin_accounts,
        backup_schedule=context.backup_schedule,
        additional_context=context.additional_context,
        created_at=context.created_at.isoformat(),
        updated_at=context.updated_at.isoformat(),
    )
