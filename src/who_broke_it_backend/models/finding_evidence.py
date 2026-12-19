from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.finding import Finding
    from who_broke_it_backend.models.raw_evidence import RawEvidence


class FindingEvidence(Base):
    """
    Join table linking findings to supporting evidence.

    A finding can reference both raw evidence AND normalised events.
    This table uses two nullable foreign keys with a check constraint
    to ensure at least one reference is always present.

    The evidence_type discriminator indicates which table is referenced,
    enabling unambiguous polymorphic relationships.
    """

    __tablename__ = "finding_evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "findings.id",
            ondelete="CASCADE",
            name="fk_finding_evidence_finding_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the finding",
    )
    raw_evidence_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "raw_evidence.id",
            ondelete="CASCADE",
            name="fk_finding_evidence_raw_evidence_id",
        ),
        nullable=True,
        index=True,
        comment="Reference to raw evidence (if applicable)",
    )
    event_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "events.id",
            ondelete="CASCADE",
            name="fk_finding_evidence_event_id",
        ),
        nullable=True,
        index=True,
        comment="Reference to normalised event (if applicable)",
    )
    evidence_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        comment="Discriminator: 'raw_evidence', 'event', or 'both'",
    )
    relevance_score: Mapped[float | None] = mapped_column(
        Float,
        comment="Relevance score (0-1) of this evidence to the finding",
    )
    excerpt: Mapped[str | None] = mapped_column(
        comment="Optional excerpt or pointer to relevant portion",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    finding: Mapped["Finding"] = relationship(
        back_populates="evidence_links",
        foreign_keys=[finding_id],
    )
    raw_evidence: Mapped["RawEvidence | None"] = relationship(
        back_populates="finding_evidence_links",
        foreign_keys=[raw_evidence_id],
    )
    event: Mapped["Event | None"] = relationship(
        back_populates="finding_evidence_links",
        foreign_keys=[event_id],
    )

    # Constraints
    __table_args__ = (
        # Ensure at least one evidence reference is present
        CheckConstraint(
            "(raw_evidence_id IS NOT NULL) OR (event_id IS NOT NULL)",
            name="ck_finding_evidence_has_reference",
        ),
        # Ensure evidence_type matches the references provided
        CheckConstraint(
            """
            (evidence_type = 'raw_evidence' AND raw_evidence_id IS NOT NULL AND event_id IS NULL) OR
            (evidence_type = 'event' AND event_id IS NOT NULL AND raw_evidence_id IS NULL) OR
            (evidence_type = 'both' AND raw_evidence_id IS NOT NULL AND event_id IS NOT NULL)
            """,
            name="ck_finding_evidence_type_consistency",
        ),
    )

    def __repr__(self) -> str:
        return (
            f"FindingEvidence(id={self.id}, finding_id={self.finding_id}, "
            f"raw_evidence_id={self.raw_evidence_id}, event_id={self.event_id}, "
            f"type={self.evidence_type!r})"
        )
