from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.correlation_result import CorrelationResult
    from who_broke_it_backend.models.event_correlation import EventCorrelation
    from who_broke_it_backend.models.raw_evidence import RawEvidence


class CorrelationEvidenceLink(Base):
    """
    Evidence references for correlations.

    Links raw evidence to correlations, storing optional excerpts
    and relevance scores. Every correlation must have at least one
    evidence link to maintain evidence-backed findings.

    This table enforces the AGENTS.md principle:
    "Every generated event, correlation and hypothesis must reference
    supporting evidence."
    """

    __tablename__ = "correlation_evidence_links"

    id: Mapped[int] = mapped_column(primary_key=True)
    correlation_result_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "correlation_results.id",
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_result_id",
        ),
        nullable=True,
        index=True,
        comment="Reference to the parent correlation result",
    )
    event_correlation_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "event_correlations.id",
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_correlation_id",
        ),
        nullable=True,
        index=True,
        comment="Reference to the event correlation (if applicable)",
    )
    raw_evidence_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "raw_evidence.id",
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_evidence_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the supporting raw evidence",
    )
    excerpt_text: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Relevant excerpt from the evidence supporting this correlation",
    )
    relevance_score: Mapped[float | None] = mapped_column(
        comment="Relevance score (0.0-1.0) for this evidence item",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    correlation_result: Mapped["CorrelationResult"] = relationship(
        back_populates="evidence_links",
        foreign_keys=[correlation_result_id],
    )
    event_correlation: Mapped["EventCorrelation"] = relationship(
        back_populates="evidence_links",
        foreign_keys=[event_correlation_id],
    )
    raw_evidence: Mapped["RawEvidence"] = relationship(
        back_populates="correlation_evidence_links",
        foreign_keys=[raw_evidence_id],
    )

    def __repr__(self) -> str:
        return (
            f"CorrelationEvidenceLink(id={self.id}, "
            f"result_id={self.correlation_result_id}, "
            f"evidence_id={self.raw_evidence_id})"
        )
