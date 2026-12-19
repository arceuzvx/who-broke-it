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
    from who_broke_it_backend.models.finding import Finding


class Review(Base):
    """
    Human review of an AI-generated finding.

    Reviews allow human analysts to validate, challenge, or annotate findings.

    REVIEWER IDENTITY (PROVISIONAL):
    Since authentication is deferred, reviewer_identity is a simple string
    identifier. This could be:
    - A username (when auth is added later)
    - An email address
    - A session identifier
    - A role identifier (e.g., "senior_analyst_1")

    This field is NOT validated against a users table. It is purely
    representational and can be replaced with a proper foreign key when
    authentication is implemented.
    """

    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "findings.id",
            ondelete="CASCADE",
            name="fk_reviews_finding_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the finding being reviewed",
    )
    reviewer_identity: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
        comment="Provisional reviewer identifier (username, email, session ID, etc.)",
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="pending",
        comment="Review status: pending, approved, rejected, needs_revision",
    )
    comments: Mapped[str | None] = mapped_column(
        Text,
        comment="Reviewer comments and rationale",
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

    # Relationships
    finding: Mapped["Finding"] = relationship(
        back_populates="reviews",
        foreign_keys=[finding_id],
    )

    def __repr__(self) -> str:
        return (
            f"Review(id={self.id}, finding_id={self.finding_id}, "
            f"reviewer={self.reviewer_identity!r}, status={self.status!r})"
        )
