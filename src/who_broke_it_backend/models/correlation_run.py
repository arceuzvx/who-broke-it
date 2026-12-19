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
    from who_broke_it_backend.models.correlation_result import CorrelationResult


class CorrelationRun(Base):
    """
    Correlation execution history for reproducibility and audit.

    Tracks each correlation engine execution with algorithm version,
    configuration, and performance metrics. Enables reproducibility
    (same input → same output) and audit trail.

    This table is IMMUTABLE (append-only) — once created, runs are
    never modified or deleted.
    """

    __tablename__ = "correlation_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_correlation_runs_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the case being correlated",
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        comment="When correlation started",
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="When correlation completed",
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="running",
        comment="Status: running, completed, failed, partial",
    )
    algorithm_version: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        comment="Version of correlation algorithm used (for reproducibility)",
    )
    config_json: Mapped[dict] = mapped_column(
        JSONB,
        nullable=True,
        comment="Configuration used for this correlation run",
    )
    metrics_json: Mapped[dict] = mapped_column(
        JSONB,
        nullable=True,
        comment="Performance metrics: event_count, correlation_count, duration_ms, etc.",
    )
    # P3-05: Input hash for determinism tracking
    input_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
        comment="SHA-256 hash of input events for reproducibility",
    )
    error_message: Mapped[str] = mapped_column(
        Text,
        nullable=True,
        comment="Error message if status is 'failed' or 'partial'",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="correlation_runs",
        foreign_keys=[case_id],
    )
    results: Mapped[list["CorrelationResult"]] = relationship(
        back_populates="correlation_run",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"CorrelationRun(id={self.id}, case_id={self.case_id}, "
            f"status={self.status!r}, algorithm_version={self.algorithm_version!r})"
        )
