from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    String,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.event_entity import EventEntity


class Entity(Base):
    """
    An entity is a distinct actor, object, or concept in the investigation.

    Entities represent users, hosts, IP addresses, files, processes, domains,
    or any other identifiable element relevant to the investigation.

    Each entity belongs to a case and can be linked to multiple events.
    """

    __tablename__ = "entities"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_entities_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case",
    )
    entity_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of entity: user, host, ip_address, file, process, domain, etc.",
    )
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
        comment="Human-readable identifier for the entity",
    )
    attributes: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Entity-specific attributes (e.g., IP, hostname, file path)",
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
    case: Mapped["Case"] = relationship(
        back_populates="entities",
        foreign_keys=[case_id],
    )
    event_entities: Mapped[list["EventEntity"]] = relationship(
        back_populates="entity",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"Entity(id={self.id}, case_id={self.case_id}, "
            f"type={self.entity_type!r}, name={self.name!r})"
        )
