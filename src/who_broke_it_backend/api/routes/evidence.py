"""Evidence ingestion API endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from who_broke_it_backend.api.schemas.evidence import (
    EvidenceIngestRequest,
    EvidenceIngestResponse,
    NormalisationResult,
    NormalisationStatus,
    RawEvidenceResponse,
    SchemaMappingRequired,
)
from who_broke_it_backend.database import get_db
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.evidence.ingestion import (
    CaseNotFoundError,
    DuplicateEvidenceError,
    EvidenceIngestionService,
    IngestionError,
)
from who_broke_it_backend.services.evidence.normalisation import (
    EvidenceNormalisationService,
    NormalisationError,
)
from who_broke_it_backend.services.evidence.validation import (
    EvidenceValidator,
    ValidationErrorDetail,
)

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.post(
    "",
    response_model=EvidenceIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest evidence",
    description="Ingest new evidence into immutable storage.",
)
def ingest_evidence(
    request: EvidenceIngestRequest,
    db: Annotated[Session, Depends(get_db)],
) -> EvidenceIngestResponse:
    """
    Ingest evidence into the system.

    The evidence is:
    1. Validated for format and size
    2. Hashed with SHA-256
    3. Checked for duplicates
    4. Stored immutably

    Returns the ingested evidence record with its hash.
    """
    # Validate request
    try:
        EvidenceValidator.validate_request(request)
    except ValidationErrorDetail as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"field": e.field, "message": e.message},
        ) from e

    # Ingest evidence
    ingestion_service = EvidenceIngestionService(db)

    try:
        evidence, is_duplicate = ingestion_service.ingest(
            request, allow_duplicates=True
        )
        db.commit()
    except CaseNotFoundError as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        ) from e
    except DuplicateEvidenceError as e:
        db.rollback()
        # Return existing evidence info
        return EvidenceIngestResponse(
            id=e.existing_id,
            case_id=request.case_id,
            source_type=request.source_type,
            source_id=request.source_id,
            sha256_hash="",  # Will be fetched below
            content_size_bytes=None,
            ingested_at=evidence.ingested_at,
            is_duplicate=True,
        )
    except IngestionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        ) from e

    return EvidenceIngestResponse(
        id=evidence.id,
        case_id=evidence.case_id,
        source_type=evidence.source_type,
        source_id=evidence.source_id,
        sha256_hash=evidence.sha256_hash,
        content_size_bytes=evidence.content_size_bytes,
        ingested_at=evidence.ingested_at,
        is_duplicate=is_duplicate,
    )


@router.post(
    "/case/{case_id}/evidence/{evidence_id}/normalise",
    response_model=SchemaMappingRequired | NormalisationResult,
    status_code=status.HTTP_200_OK,
    summary="Normalise evidence",
    description="Extract events and entities from ingested evidence. Case ownership validated.",
)
def normalise_evidence(
    case_id: int,
    evidence_id: int,
    db: Annotated[Session, Depends(get_db)],
    force: bool = False,
) -> SchemaMappingRequired | NormalisationResult:
    """
    Normalise evidence into structured events and entities.

    This extracts:
    - Normalised events with timestamps and types
    - Entities (users, hosts, IPs, etc.)
    - Relationships between events and entities

    The process is idempotent - calling it multiple times returns the same result.

    Case isolation: Evidence must belong to the specified case.
    Cross-case evidence ID manipulation is prevented.
    """
    # Get evidence
    evidence = db.get(RawEvidence, evidence_id)
    if evidence is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence not found: {evidence_id}",
        )

    # Case isolation: verify evidence belongs to specified case
    if evidence.case_id != case_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence {evidence_id} not found in case {case_id}",
        )

    # Normalise
    normalisation_service = EvidenceNormalisationService(db)

    try:
        result = normalisation_service.normalise(evidence, force=force)
        db.commit()
    except NormalisationError as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        ) from e

    if result["status"] == NormalisationStatus.SCHEMA_MAPPING_REQUIRED:
        return SchemaMappingRequired(**result)
    return NormalisationResult(**result)


@router.get(
    "/case/{case_id}/evidence/{evidence_id}",
    response_model=RawEvidenceResponse,
    status_code=status.HTTP_200_OK,
    summary="Get evidence",
    description="Retrieve evidence by ID within a specific case. Case ownership is validated.",
)
def get_evidence(
    case_id: int,
    evidence_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> RawEvidenceResponse:
    """
    Retrieve a specific evidence record.

    Case isolation: Evidence can only be retrieved by specifying the case_id.
    The evidence must belong to the specified case, preventing cross-case access.

    This endpoint enforces that:
    1. The evidence exists
    2. The evidence belongs to the specified case
    3. Cross-case evidence ID manipulation is prevented
    """
    evidence = db.get(RawEvidence, evidence_id)
    if evidence is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence not found: {evidence_id}",
        )

    # Case isolation: verify evidence belongs to specified case
    if evidence.case_id != case_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence {evidence_id} not found in case {case_id}",
        )

    return RawEvidenceResponse.model_validate(evidence)


@router.get(
    "/case/{case_id}",
    response_model=list[RawEvidenceResponse],
    status_code=status.HTTP_200_OK,
    summary="Get case evidence",
    description="Retrieve all evidence for a case.",
)
def get_case_evidence(
    case_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[RawEvidenceResponse]:
    """Retrieve all evidence for a specific case."""
    ingestion_service = EvidenceIngestionService(db)
    evidence_list = ingestion_service.get_evidence_by_case(case_id)

    return [RawEvidenceResponse.model_validate(e) for e in evidence_list]


@router.post(
    "/case/{case_id}/evidence/{evidence_id}/verify",
    status_code=status.HTTP_200_OK,
    summary="Verify evidence integrity",
    description="Verify SHA-256 hash of stored evidence. Case ownership validated.",
)
def verify_evidence_integrity(
    case_id: int,
    evidence_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """
    Verify the integrity of stored evidence.

    Recomputes the SHA-256 hash and compares it to the stored hash.

    Case isolation: Evidence must belong to the specified case.
    Cross-case evidence ID manipulation is prevented.
    """
    # First verify case ownership
    evidence = db.get(RawEvidence, evidence_id)
    if evidence is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence not found: {evidence_id}",
        )

    if evidence.case_id != case_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence {evidence_id} not found in case {case_id}",
        )

    ingestion_service = EvidenceIngestionService(db)

    try:
        is_valid = ingestion_service.verify_integrity(evidence_id)
    except IngestionError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        ) from e

    return {
        "evidence_id": evidence_id,
        "integrity_valid": is_valid,
    }
