"""Schema-mapping API routes.

The human approval gate for the schema-mapper layer: LLM proposals land here
with status "proposed"; a human reviews them (the mapping artifact is plain
declarative JSON) and approves or rejects. Approved mappings are then used by
the deterministic normalisation executor for every future record with the same
schema fingerprint.
"""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from who_broke_it_backend.database.session import DbSession
from who_broke_it_backend.models.schema_mapping import SchemaMapping
from who_broke_it_backend.services.auth import get_current_user_optional

router = APIRouter(prefix="/schema-mappings", tags=["Schema mappings"])


def _mapping_to_dict(row: SchemaMapping) -> dict[str, Any]:
    return {
        "id": row.id,
        "schema_fingerprint": row.schema_fingerprint,
        "source_type_hint": row.source_type_hint,
        "mapping": row.mapping_json,
        "sample_digest": row.sample_digest,
        "validation_errors": row.validation_errors or [],
        "valid": not (row.validation_errors or []),
        "confidence": row.confidence,
        "model_name": row.model_name,
        "status": row.status,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
    }


def _get_mapping(db: Any, mapping_id: int) -> SchemaMapping:
    row = db.get(SchemaMapping, mapping_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Schema mapping {mapping_id} not found",
        )
    return row


@router.get("")
def list_schema_mappings(
    db: DbSession,
    fingerprint: str | None = None,
    status_filter: str | None = None,
) -> list[dict[str, Any]]:
    """List schema mappings, newest first."""
    query = select(SchemaMapping).order_by(SchemaMapping.id.desc())
    if fingerprint:
        query = query.where(SchemaMapping.schema_fingerprint == fingerprint)
    if status_filter:
        query = query.where(SchemaMapping.status == status_filter)
    rows = db.execute(query).scalars().all()
    return [_mapping_to_dict(row) for row in rows]


@router.get("/{mapping_id}")
def get_schema_mapping(mapping_id: int, db: DbSession) -> dict[str, Any]:
    return _mapping_to_dict(_get_mapping(db, mapping_id))


@router.post("/{mapping_id}/approve")
def approve_schema_mapping(
    mapping_id: int,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
) -> dict[str, Any]:
    """Approve a proposed mapping. Only valid mappings can be approved."""
    row = _get_mapping(db, mapping_id)
    if row.status == "approved":
        return _mapping_to_dict(row)
    if row.status == "rejected":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rejected mappings cannot be approved; re-propose instead",
        )
    if row.validation_errors:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Mapping has validation errors and cannot be approved: "
                + "; ".join(row.validation_errors)
            ),
        )
    # Required fields: without a timestamp and an event type the deterministic
    # executor cannot build meaningful events (everything would be "unknown").
    mapping = row.mapping_json or {}
    missing_required = [
        field
        for field in ("timestamp_field", "event_type_field")
        if not mapping.get(field)
    ]
    if missing_required:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Mapping cannot be approved: missing required field(s) "
                + ", ".join(missing_required)
                + " — the deterministic executor cannot build events without them"
            ),
        )
    row.status = "approved"
    row.approved_by = user_identity or "unknown"
    row.approved_at = datetime.now(UTC)
    db.commit()
    db.refresh(row)
    return _mapping_to_dict(row)


@router.post("/{mapping_id}/reject")
def reject_schema_mapping(
    mapping_id: int,
    db: DbSession,
    user_identity: str = Depends(get_current_user_optional),
) -> dict[str, Any]:
    """Reject a proposed mapping (it will not be used for normalisation)."""
    row = _get_mapping(db, mapping_id)
    if row.status == "approved":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Approved mappings cannot be rejected; create a corrected proposal",
        )
    row.status = "rejected"
    row.approved_by = user_identity or "unknown"
    db.commit()
    db.refresh(row)
    return _mapping_to_dict(row)
