from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.orm import relationship as rel

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.entity import Entity
    from who_broke_it_backend.models.event import Event


class EventEntity(Base):
    """
    Join table linking events to entities with relationship context.

    This table captures which entities are involved in which events,
    along with the nature of their involvement and confidence level.
    """

    __tablename__ = "event_entities"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "events.id",
            ondelete="CASCADE",
            name="fk_event_entities_event_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the event",
    )
    entity_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "entities.id",
            ondelete="CASCADE",
            name="fk_event_entities_entity_id",
        ),
        nullable=False,
        index=True,
        comment="Reference to the entity",
    )
    relationship: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        comment="Nature of relationship: actor, target, observer, related, etc.",
    )
    confidence: Mapped[float | None] = mapped_column(
        Float,
        comment="Confidence score (0-1) for this relationship",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    event: Mapped["Event"] = rel(
        back_populates="event_entities",
        foreign_keys=[event_id],
    )
    entity: Mapped["Entity"] = rel(
        back_populates="event_entities",
        foreign_keys=[entity_id],
    )

    def __repr__(self) -> str:
        return (
            f"EventEntity(id={self.id}, event_id={self.event_id}, "
            f"entity_id={self.entity_id}, relationship={self.relationship!r})"
        )
