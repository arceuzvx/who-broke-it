from datetime import datetime
from typing import TYPE_CHECKING

import sqlalchemy as sa
from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.agent_run import AgentRun
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.finding_evidence import FindingEvidence
    from who_broke_it_backend.models.review import Review


class Finding(Base):
    """
    An AI-generated or analyst-derived finding about the case.

    Findings represent conclusions, hypotheses, or observations about
    the incident. Each finding must reference supporting evidence through
    the finding_evidence join table.

    Findings include explicit confidence levels and uncertainty explanations.
    """

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_findings_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    agent_run_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "agent_runs.id",
            ondelete="SET NULL",
            name="fk_findings_agent_run_id",
        ),
        nullable=True,
        index=True,
        comment="Agent run that generated this finding (NULL if human-created)",
    )
    finding_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of finding: behavioural_anomaly, forensic_artifact, attribution, etc.",
    )
    # P3-06: Claim type enum for epistemic clarity
    claim_type: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
        comment="Type of claim: observation, correlation, inference, hypothesis",
    )
    # P3-06: Required alternatives for inference/hypothesis claims.
    # Postgres column is text[] (added by p3 migration); JSON variant for tests.
    alternatives: Mapped[list[str] | None] = mapped_column(
        sa.ARRAY(sa.String).with_variant(sa.JSON, "sqlite"),
        nullable=True,
        comment="Alternative explanations (required for inference/hypothesis)",
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="Human-readable description of the finding",
    )
    confidence: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
        comment="Confidence score (0-1) in this finding",
    )
    uncertainty: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Explicit explanation of uncertainty and limitations",
    )
    structured_data: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Structured finding data (e.g., TTPs, indicators, etc.)",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="findings",
        foreign_keys=[case_id],
    )
    agent_run: Mapped["AgentRun | None"] = relationship(
        back_populates="findings",
        foreign_keys=[agent_run_id],
    )
    evidence_links: Mapped[list["FindingEvidence"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="select",
    )
    reviews: Mapped[list["Review"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"Finding(id={self.id}, case_id={self.case_id}, "
            f"type={self.finding_type!r}, confidence={self.confidence})"
        )
