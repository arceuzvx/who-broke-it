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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.correlation_evidence_link import (
        CorrelationEvidenceLink,
    )
    from who_broke_it_backend.models.correlation_result import CorrelationResult
    from who_broke_it_backend.models.event import Event


class EventCorrelation(Base):
    """
    Event-to-event links with correlation type.

    Represents a correlation between two events, with explicit
    correlation type (temporal, entity, causal), strength, and
    reasoning. Every correlation must reference supporting evidence
    via the correlation_evidence_links table (P3-03).

    Correlation types (P3-03):
    - 'temporal': Events occurred close in time
    - 'entity': Events share common entities (user, IP, resource)
    - 'causal': One event likely caused the other
    - 'sequential': Events form part of a known attack sequence
    - 'identity_chain': AWS identity resolution (IAM user → role session → access key)
    """

    __tablename__ = "event_correlations"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "cases.id", ondelete="CASCADE", name="fk_event_correlations_case_id"
        ),
        nullable=False,
        index=True,
        comment="Reference to the parent case (for case isolation)",
    )
    correlation_result_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "correlation_results.id",
            ondelete="CASCADE",
            name="fk_event_correlations_result_id",
        ),
        nullable=True,
        index=True,
        comment="Reference to the parent correlation result",
    )
    event_id_1: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "events.id", ondelete="CASCADE", name="fk_event_correlations_event_1"
        ),
        nullable=False,
        index=True,
        comment="First event in the correlation",
    )
    event_id_2: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "events.id", ondelete="CASCADE", name="fk_event_correlations_event_2"
        ),
        nullable=False,
        index=True,
        comment="Second event in the correlation",
    )
    correlation_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
        comment="Type: temporal, entity, causal, sequential",
    )
    correlation_strength: Mapped[float | None] = mapped_column(
        comment="Strength of correlation (0.0-1.0)",
    )
    reasoning_text: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Human-readable explanation of why these events are correlated",
    )
    rule_id: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
        index=True,
        comment="Rule ID that triggered this correlation (e.g., SEQ-001)",
    )
    # Note: relationship disabled to avoid circular dependency - use rule_id directly
    # sequence_rule: Mapped["SequenceRule | None"] = relationship(
    #     back_populates="correlations",
    #     foreign_keys=[rule_id],
    #     primaryjoin="EventCorrelation.rule_id == SequenceRule.rule_id",
    #     viewonly=True,
    # )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="event_correlations",
        foreign_keys=[case_id],
    )
    correlation_result: Mapped["CorrelationResult"] = relationship(
        back_populates="event_correlations",
        foreign_keys=[correlation_result_id],
    )
    event_1: Mapped["Event"] = relationship(
        foreign_keys=[event_id_1],
        primaryjoin="EventCorrelation.event_id_1 == Event.id",
    )
    event_2: Mapped["Event"] = relationship(
        foreign_keys=[event_id_2],
        primaryjoin="EventCorrelation.event_id_2 == Event.id",
    )
    evidence_links: Mapped[list["CorrelationEvidenceLink"]] = relationship(
        back_populates="event_correlation",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"EventCorrelation(id={self.id}, case_id={self.case_id}, "
            f"event_1={self.event_id_1}, event_2={self.event_id_2}, "
            f"type={self.correlation_type!r})"
        )
