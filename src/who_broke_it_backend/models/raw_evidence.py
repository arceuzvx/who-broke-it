from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.correlation_evidence_link import (
        CorrelationEvidenceLink,
    )
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.finding_evidence import FindingEvidence


class RawEvidence(Base):
    """
    Immutable raw evidence storage.

    Raw evidence is the original, unmodified data ingested into the system.
    It is append-only at the application layer and must never be modified
    or deleted through ordinary application operations.

    The sha256_hash ensures integrity and enables deduplication.

    CURRENT IMPLEMENTATION (TEXT-ONLY):
    This implementation supports UTF-8 text and JSON evidence only via content_text.
    The SHA-256 hash is computed from the UTF-8 encoded bytes of the text content.

    FUTURE BINARY SUPPORT (NOT YET IMPLEMENTED):
    Storage is extensible for future binary artifacts and large files:
    - content_text: for text-based evidence (logs, configs, etc.) - CURRENT
    - content_hash: SHA-256 hash of the content - CURRENT
    - storage_path: for future binary/large file references (S3, etc.) - RESERVED
    - metadata_json: extensible JSON metadata - CURRENT

    When binary support is added, the exact original bytes must be preserved
    and hashed without modification to maintain forensic integrity.
    """

    __tablename__ = "raw_evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_raw_evidence_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    source_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of source: log_file, config, network_capture, memory_dump, etc.",
    )
    source_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
        comment="External identifier or path to the original source",
    )
    sha256_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
        comment="SHA-256 hash of the content for integrity verification",
    )
    content_text: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Text content of the evidence (for text-based evidence)",
    )
    content_size_bytes: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
        comment="Size of content in bytes",
    )
    storage_path: Mapped[str | None] = mapped_column(
        String(512),
        nullable=True,
        comment="Path to external storage for binary/large files (future use)",
    )
    metadata_json: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
        comment="Extensible JSON metadata about the evidence",
    )
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
        comment="Timestamp when evidence was ingested",
    )
    is_immutable: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
        comment="Flag indicating this record must not be modified",
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="raw_evidence",
        foreign_keys=[case_id],
    )
    events: Mapped[list["Event"]] = relationship(
        back_populates="raw_evidence",
        cascade="all, delete-orphan",
        lazy="select",
    )
    finding_evidence_links: Mapped[list["FindingEvidence"]] = relationship(
        back_populates="raw_evidence",
        cascade="all, delete-orphan",
        lazy="select",
        foreign_keys="FindingEvidence.raw_evidence_id",
    )
    correlation_evidence_links: Mapped[list["CorrelationEvidenceLink"]] = relationship(
        back_populates="raw_evidence",
        cascade="all, delete-orphan",
        lazy="select",
    )

    # Constraints
    __table_args__ = (
        # Ensure uniqueness of evidence within a case by source and hash
        UniqueConstraint(
            "case_id",
            "source_id",
            "sha256_hash",
            name="uq_raw_evidence_case_source_hash",
        ),
    )

    def __repr__(self) -> str:
        return (
            f"RawEvidence(id={self.id}, case_id={self.case_id}, "
            f"source_type={self.source_type!r}, sha256_hash={self.sha256_hash[:16]}...)"
        )
