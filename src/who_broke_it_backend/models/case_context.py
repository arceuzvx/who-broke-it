"""Case context model — stores infrastructure context collected via chat.

This model holds structured infrastructure context that the chat agent
collects from the user (critical assets, network zones, MFA/EDR presence,
normal admin accounts, backup schedule). The orchestrator and agents use
this context to ground their analysis in the organisation's actual
environment.
"""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case


class CaseContext(Base):
    """Infrastructure context for a case.

    Collected via chat agent during investigation scoping.
    Used by Behavioural and Attack Path agents to ground analysis.
    """

    __tablename__ = "case_context"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
        unique=True,  # One context per case
    )
    
    # Infrastructure context fields (collected via chat)
    critical_assets: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Comma-separated or JSON list of critical assets/systems",
    )
    network_zones: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Network zone descriptions (DMZ, internal, restricted, etc.)",
    )
    mfa_present: Mapped[bool | None] = mapped_column(
        nullable=True,
        comment="Whether MFA is enforced in the environment",
    )
    edr_present: Mapped[bool | None] = mapped_column(
        nullable=True,
        comment="Whether EDR is deployed",
    )
    normal_admin_accounts: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Known legitimate admin account patterns or names",
    )
    backup_schedule: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Backup schedule and retention policy",
    )
    
    # Additional free-form context
    additional_context: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Any other infrastructure context the user provided",
    )
    
    # Metadata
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

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="context",
        lazy="select",
    )

    def __repr__(self) -> str:
        return f"CaseContext(case_id={self.case_id}, id={self.id})"
