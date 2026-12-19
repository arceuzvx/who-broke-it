from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from who_broke_it_backend.database.connection import Base


class SequenceRule(Base):
    """
    Versioned sequence detection rule.

    Rules are stored as data, not hardcoded logic. This enables:
    - Adding/updating rules without code changes
    - A/B testing different rule versions
    - Enabling/disabling rules without deployment
    - Audit trail of rule changes

    Each rule defines a pattern of event types to detect within a time window.
    """

    __tablename__ = "sequence_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        unique=True,
        index=True,
        comment="Unique rule identifier (e.g., SEQ-001)",
    )
    version: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="1.0.0",
        comment="Rule version for tracking changes",
    )
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="Human-readable rule name",
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="Description of what the rule detects",
    )
    pattern: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        comment="Event types in sequence order",
    )
    time_window_seconds: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        comment="Maximum time window for sequence detection",
    )
    min_events: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=2,
        comment="Minimum events required to trigger rule",
    )
    severity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="medium",
        comment="Severity: low, medium, high, critical",
    )
    mitre_attack: Mapped[list[str] | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="MITRE ATT&CK technique IDs (e.g., T1078)",
    )
    config_json: Mapped[dict] = mapped_column(
        JSONB,
        nullable=True,
        comment="Additional rule configuration",
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
        comment="Whether rule is active for detection",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Relationships - note: back_populates disabled to avoid circular dependency issues
    # correlations: Mapped[list["EventCorrelation"]] = relationship(
    #     back_populates="sequence_rule",
    #     lazy="select",
    #     primaryjoin="EventCorrelation.rule_id == SequenceRule.rule_id",
    #     foreign_keys="EventCorrelation.rule_id",
    #     viewonly=True,
    # )

    def __repr__(self) -> str:
        return (
            f"SequenceRule(id={self.id}, rule_id={self.rule_id!r}, "
            f"version={self.version!r}, is_active={self.is_active})"
        )
