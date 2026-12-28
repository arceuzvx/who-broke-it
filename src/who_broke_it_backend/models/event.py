from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    JSON,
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
    from who_broke_it_backend.models.event_entity import EventEntity
    from who_broke_it_backend.models.finding_evidence import FindingEvidence
    from who_broke_it_backend.models.raw_evidence import RawEvidence


class SourceCategory:
    """Source category enum for events.

    Determines routing to analysis agents and provides filtering capabilities.
    """

    EMAIL = "email"
    ENDPOINT = "endpoint"
    FIREWALL = "firewall"
    IDS = "ids"
    AUTH = "auth"
    CLOUD = "cloud"
    APPLICATION = "application"
    UNKNOWN = "unknown"

    # Set of all valid categories for validation
    VALID_CATEGORIES = frozenset({
        EMAIL, ENDPOINT, FIREWALL, IDS, AUTH, CLOUD, APPLICATION, UNKNOWN
    })


class Event(Base):
    """
    Normalised event extracted from raw evidence.

    Events represent structured, normalised occurrences extracted from raw evidence.
    Each event must reference its originating raw evidence record.

    Events are the building blocks for timeline reconstruction and correlation.
    """

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_events_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    raw_evidence_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "raw_evidence.id",
            ondelete="CASCADE",
            name="fk_events_raw_evidence_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the originating raw evidence (immutable)",
    )
    source_category: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=SourceCategory.UNKNOWN,
        index=True,
        comment="Source category: email, endpoint, firewall, ids, auth, cloud, application, unknown",
    )
    # Timestamps for timeline reconstruction (P3-01)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        comment="When the event occurred (normalized to UTC)",
    )
    original_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="Original timestamp as reported in source (before normalization)",
    )
    ingest_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
        comment="When evidence was ingested (for tie-breaking)",
    )
    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of event: login, file_access, process_start, network_connection, etc.",
    )
    summary: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="Human-readable summary of the event",
    )
    structured_data: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
        comment="Structured event data (JSON)",
    )
    confidence: Mapped[float | None] = mapped_column(
        nullable=True,
        comment="Confidence score (0-1) for event extraction accuracy",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="events",
        foreign_keys=[case_id],
    )
    raw_evidence: Mapped["RawEvidence"] = relationship(
        back_populates="events",
        foreign_keys=[raw_evidence_id],
    )
    event_entities: Mapped[list["EventEntity"]] = relationship(
        back_populates="event",
        cascade="all, delete-orphan",
        lazy="select",
    )
    finding_evidence_links: Mapped[list["FindingEvidence"]] = relationship(
        back_populates="event",
        cascade="all, delete-orphan",
        lazy="select",
        foreign_keys="FindingEvidence.event_id",
    )

    def __repr__(self) -> str:
        return (
            f"Event(id={self.id}, case_id={self.case_id}, "
            f"event_type={self.event_type!r}, timestamp={self.timestamp})"
        )
