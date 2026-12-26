"""SchemaMapping model: LLM-proposed, human-approved normalisation mappings.

Per the schema-mapper design (2026-12-27): the LLM *understands* an unknown data
schema and proposes a declarative mapping artifact; a deterministic executor
applies it to every record. The LLM never touches the per-record path.
"""

from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Float, String
from sqlalchemy.orm import Mapped, mapped_column

from who_broke_it_backend.database.connection import Base


class SchemaMapping(Base):
    """A reusable mapping from an unknown source schema to canonical events."""

    __tablename__ = "schema_mappings"

    id: Mapped[int] = mapped_column(primary_key=True)

    # Stable fingerprint of the schema shape (hash of keys/types/nesting),
    # independent of record values. Records with the same fingerprint share
    # the same mapping.
    schema_fingerprint: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False
    )

    # Free-form hint of what the source looked like ("snyk-export", "ndjson", ...)
    source_type_hint: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # The declarative mapping artifact (see services/ingestion/schema_mapper.py
    # for the exact schema). Applied by MappedNormalizer — never executed.
    mapping_json: Mapped[dict] = mapped_column(JSON, nullable=False)

    # SHA-256 of the structural sample the mapping was generated from.
    sample_digest: Mapped[str] = mapped_column(String(64), nullable=False)

    # Validation report from the deterministic self-check (empty list = valid).
    validation_errors: Mapped[list | None] = mapped_column(JSON, nullable=True)

    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Which model produced the proposal (recorded for audit).
    model_name: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # proposed | approved | rejected
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="proposed")

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    approved_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
