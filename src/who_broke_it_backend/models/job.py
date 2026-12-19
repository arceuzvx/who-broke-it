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
    from who_broke_it_backend.models.case import Case


class Job(Base):
    """
    Background job tracking for async operations.

    Jobs represent long-running or background tasks such as:
    - Evidence ingestion
    - Agent orchestration runs
    - Report generation
    - Data export

    Each job tracks its type, status, payload, and result.
    """

    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_jobs_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    job_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of job: ingest_evidence, run_investigation, generate_report, etc.",
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="pending",
        index=True,
        comment="Status: pending, running, completed, failed, cancelled",
    )
    payload: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Job input parameters and configuration",
    )
    result: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Job output and results",
    )
    error_message: Mapped[str | None] = mapped_column(
        Text,
        comment="Error message if the job failed",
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
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        comment="When the job started execution",
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        comment="When the job completed",
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="jobs",
        foreign_keys=[case_id],
    )

    def __repr__(self) -> str:
        return (
            f"Job(id={self.id}, case_id={self.case_id}, "
            f"type={self.job_type!r}, status={self.status!r})"
        )
