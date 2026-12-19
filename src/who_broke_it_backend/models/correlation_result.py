from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.correlation_evidence_link import (
        CorrelationEvidenceLink,
    )
    from who_broke_it_backend.models.correlation_run import CorrelationRun
    from who_broke_it_backend.models.event_correlation import EventCorrelation


class CorrelationResult(Base):
    """
    Correlation outputs with versioning.

    Stores the results of a correlation run, including result type,
    structured data, and confidence scores. Links to the parent
    correlation run for audit trail.

    Result types:
    - 'timeline': Reconstructed chronological timeline
    - 'entity_graph': Entity relationship graph data
    - 'correlations': Event-to-event correlations
    - 'hypotheses': Generated hypotheses
    - 'sequences': Detected suspicious sequences
    """

    __tablename__ = "correlation_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    correlation_run_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "correlation_runs.id",
            ondelete="CASCADE",
            name="fk_correlation_results_run_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the parent correlation run",
    )
    result_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
        comment="Type of result: timeline, entity_graph, correlations, hypotheses, sequences",
    )
    result_data_json: Mapped[dict] = mapped_column(
        JSONB,
        nullable=True,
        comment="Structured result data (JSON)",
    )
    confidence_score: Mapped[float] = mapped_column(
        nullable=True,
        comment="Overall confidence score (0.0-0.9, capped per AGENTS.md)",
    )
    evidence_count: Mapped[int] = mapped_column(
        nullable=True,
        comment="Number of evidence items supporting this result",
    )
    summary: Mapped[str] = mapped_column(
        Text,
        nullable=True,
        comment="Human-readable summary of the result",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    correlation_run: Mapped["CorrelationRun"] = relationship(
        back_populates="results",
        foreign_keys=[correlation_run_id],
    )
    event_correlations: Mapped[list["EventCorrelation"]] = relationship(
        back_populates="correlation_result",
        cascade="all, delete-orphan",
        lazy="select",
    )
    evidence_links: Mapped[list["CorrelationEvidenceLink"]] = relationship(
        back_populates="correlation_result",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"CorrelationResult(id={self.id}, run_id={self.correlation_run_id}, "
            f"result_type={self.result_type!r})"
        )
