from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.finding import Finding


class AgentRun(Base):
    """
    Execution record for an agent invocation.

    Tracks each agent run with input/output hashes for reproducibility,
    timing information, and status.
    """

    __tablename__ = "agent_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_agent_runs_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    agent_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of agent: behavioural, forensic, attribution, skeptic, orchestrator",
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="pending",
        index=True,
        comment="Status: pending, running, completed, failed, cancelled",
    )
    input_hash: Mapped[str | None] = mapped_column(
        String(64),
        comment="SHA-256 hash of the input for reproducibility",
    )
    output_hash: Mapped[str | None] = mapped_column(
        String(64),
        comment="SHA-256 hash of the output for reproducibility",
    )
    input_summary: Mapped[str | None] = mapped_column(
        Text,
        comment="Human-readable summary of the input",
    )
    error_message: Mapped[str | None] = mapped_column(
        Text,
        comment="Error message if the run failed",
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        comment="When the agent run started",
    )
    output_summary: Mapped[str | None] = mapped_column(
        Text,
        comment="Human-readable summary of what the agent produced",
    )
    llm_used: Mapped[bool | None] = mapped_column(
        Boolean,
        comment=(
            "True when the LLM stage produced the interpretation; "
            "False/null = deterministic heuristic path"
        ),
    )
    duration_ms: Mapped[int | None] = mapped_column(
        Integer,
        comment="Stage wall-clock duration in milliseconds",
    )
    mode: Mapped[str | None] = mapped_column(
        String(50),
        comment="Execution mode: 'llm', 'heuristic', or 'deterministic'",
    )
    parse_failures: Mapped[int | None] = mapped_column(
        Integer,
        comment="Count of JSON parse failures during LLM output parsing",
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        comment="When the agent run completed",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="agent_runs",
        foreign_keys=[case_id],
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="agent_run",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"AgentRun(id={self.id}, case_id={self.case_id}, "
            f"agent_type={self.agent_type!r}, status={self.status!r})"
        )
