from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.entity import Entity


class EntityRelationship(Base):
    """
    Entity-to-entity interaction graph.

    Tracks relationships and interactions between entities (users, hosts,
    IPs, resources). Supports graph-based queries and relationship analysis.

    Relationship types:
    - 'interacted_with': General interaction
    - 'accessed': Entity accessed another entity
    - 'modified': Entity modified another entity
    - 'owned_by': Ownership relationship
    - 'connected_to': Network or logical connection
    - 'similar_to': Behavioral or attribute similarity
    """

    __tablename__ = "entity_relationships"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "cases.id", ondelete="CASCADE", name="fk_entity_relationships_case_id"
        ),
        nullable=False,
        index=True,
        comment="Reference to the parent case (for case isolation)",
    )
    entity_id_1: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "entities.id", ondelete="CASCADE", name="fk_entity_relationships_entity_1"
        ),
        nullable=False,
        index=True,
        comment="First entity in the relationship",
    )
    entity_id_2: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "entities.id", ondelete="CASCADE", name="fk_entity_relationships_entity_2"
        ),
        nullable=False,
        index=True,
        comment="Second entity in the relationship",
    )
    relationship_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Type of relationship: interacted_with, accessed, modified, owned_by, etc.",
    )
    interaction_count: Mapped[int] = mapped_column(
        default=1,
        comment="Number of interactions between these entities",
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        comment="First time this relationship was observed",
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        comment="Most recent time this relationship was observed",
    )
    confidence_score: Mapped[float | None] = mapped_column(
        comment="Confidence score (0.0-1.0) for this relationship",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="entity_relationships",
        foreign_keys=[case_id],
    )
    entity_1: Mapped["Entity"] = relationship(
        foreign_keys=[entity_id_1],
        primaryjoin="EntityRelationship.entity_id_1 == Entity.id",
    )
    entity_2: Mapped["Entity"] = relationship(
        foreign_keys=[entity_id_2],
        primaryjoin="EntityRelationship.entity_id_2 == Entity.id",
    )

    def __repr__(self) -> str:
        return (
            f"EntityRelationship(id={self.id}, case_id={self.case_id}, "
            f"entity_1={self.entity_id_1}, entity_2={self.entity_id_2}, "
            f"type={self.relationship_type!r})"
        )
