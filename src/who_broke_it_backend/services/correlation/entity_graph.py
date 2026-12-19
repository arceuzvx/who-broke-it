"""
Entity relationship graph builder.

Builds and queries entity relationship graphs from events and entities.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.entity import Entity
from who_broke_it_backend.models.entity_relationship import EntityRelationship
from who_broke_it_backend.models.event_entity import EventEntity


@dataclass
class GraphNode:
    """Node in entity graph."""

    entity_id: int
    entity_name: str
    entity_type: str
    case_id: int


@dataclass
class GraphEdge:
    """Edge in entity graph."""

    entity_id_1: int
    entity_id_2: int
    relationship_type: str
    interaction_count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    confidence_score: float | None = None


@dataclass
class EntityGraphResult:
    """Entity relationship graph."""

    nodes: list[GraphNode] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)
    total_nodes: int = 0
    total_edges: int = 0


class EntityGraphService:
    """
    Entity relationship graph builder.

    Constructs graphs from event-entity relationships and
    supports graph traversal queries.
    """

    def __init__(self, session: AsyncSession):
        """
        Initialize entity graph service.

        Args:
            session: Async database session
        """
        self.session = session

    async def build_graph(self, case_id: int) -> EntityGraphResult:
        """
        Build entity relationship graph for a case.

        Args:
            case_id: Case ID to build graph for

        Returns:
            EntityGraphResult with nodes and edges
        """
        # Get all entities for the case
        entity_query = select(Entity).where(Entity.case_id == case_id)
        entity_result = await self.session.execute(entity_query)
        entities = entity_result.scalars().all()

        # Get all event-entity relationships for the case
        event_entity_query = (
            select(EventEntity).join(Entity).where(Entity.case_id == case_id)
        )
        event_entity_result = await self.session.execute(event_entity_query)
        event_entities = event_entity_result.scalars().all()

        # Track entity co-occurrences in events
        event_to_entities = defaultdict(list)
        for ee in event_entities:
            event_to_entities[ee.event_id].append(ee.entity_id)

        # Build edges from co-occurrences
        edge_counts = defaultdict(
            lambda: {"count": 0, "first_seen": None, "last_seen": None}
        )

        # We need event timestamps for first_seen/last_seen
        from who_broke_it_backend.models.event import Event

        event_query = select(Event).where(
            Event.case_id == case_id, Event.id.in_(list(event_to_entities.keys()))
        )
        event_result = await self.session.execute(event_query)
        events = {e.id: e for e in event_result.scalars().all()}

        for event_id, entity_ids in event_to_entities.items():
            event = events.get(event_id)
            timestamp = event.timestamp if event else None

            # Create edges between all entity pairs in this event
            for i, entity_id_1 in enumerate(entity_ids):
                for entity_id_2 in entity_ids[i + 1 :]:
                    # Normalize edge key (smaller ID first)
                    edge_key = (
                        min(entity_id_1, entity_id_2),
                        max(entity_id_1, entity_id_2),
                    )

                    edge_counts[edge_key]["count"] += 1
                    if timestamp:
                        if (
                            edge_counts[edge_key]["first_seen"] is None
                            or timestamp < edge_counts[edge_key]["first_seen"]
                        ):
                            edge_counts[edge_key]["first_seen"] = timestamp
                        if (
                            edge_counts[edge_key]["last_seen"] is None
                            or timestamp > edge_counts[edge_key]["last_seen"]
                        ):
                            edge_counts[edge_key]["last_seen"] = timestamp

        # Convert to GraphEdge objects
        edges = []
        for (entity_id_1, entity_id_2), stats in edge_counts.items():
            edges.append(
                GraphEdge(
                    entity_id_1=entity_id_1,
                    entity_id_2=entity_id_2,
                    relationship_type="interacted_with",
                    interaction_count=stats["count"],
                    first_seen=stats["first_seen"],
                    last_seen=stats["last_seen"],
                    confidence_score=min(
                        1.0, stats["count"] / 10.0
                    ),  # Simple confidence based on frequency
                )
            )

        # Convert entities to GraphNode objects
        nodes = [
            GraphNode(
                entity_id=e.id,
                entity_name=e.name,
                entity_type=e.entity_type,
                case_id=e.case_id,
            )
            for e in entities
        ]

        return EntityGraphResult(
            nodes=nodes,
            edges=edges,
            total_nodes=len(nodes),
            total_edges=len(edges),
        )

    async def get_related_entities(
        self,
        entity_id: int,
        relationship_type: str | None = None,
        min_interactions: int = 1,
    ) -> list[GraphEdge]:
        """
        Get entities related to a specific entity.

        Args:
            entity_id: Entity ID to find relationships for
            relationship_type: Optional filter by relationship type
            min_interactions: Minimum interaction count filter

        Returns:
            List of GraphEdge objects
        """
        query = select(EntityRelationship).where(
            (EntityRelationship.entity_id_1 == entity_id)
            | (EntityRelationship.entity_id_2 == entity_id)
        )

        if relationship_type:
            query = query.where(
                EntityRelationship.relationship_type == relationship_type
            )

        if min_interactions > 1:
            query = query.where(
                EntityRelationship.interaction_count >= min_interactions
            )

        result = await self.session.execute(query)
        relationships = result.scalars().all()

        edges = []
        for rel in relationships:
            # Normalize direction
            if rel.entity_id_1 == entity_id:
                other_id = rel.entity_id_2
            else:
                other_id = rel.entity_id_1

            edges.append(
                GraphEdge(
                    entity_id_1=entity_id,
                    entity_id_2=other_id,
                    relationship_type=rel.relationship_type,
                    interaction_count=rel.interaction_count,
                    first_seen=rel.first_seen,
                    last_seen=rel.last_seen,
                    confidence_score=rel.confidence_score,
                )
            )

        return edges

    async def save_relationship(
        self,
        case_id: int,
        entity_id_1: int,
        entity_id_2: int,
        relationship_type: str,
        first_seen: datetime,
        last_seen: datetime,
        interaction_count: int = 1,
        confidence_score: float | None = None,
    ) -> EntityRelationship:
        """
        Save or update an entity relationship.

        Args:
            case_id: Case ID
            entity_id_1: First entity ID
            entity_id_2: Second entity ID
            relationship_type: Type of relationship
            first_seen: First observation time
            last_seen: Most recent observation time
            interaction_count: Number of interactions
            confidence_score: Confidence score

        Returns:
            Saved EntityRelationship object
        """
        # Check if relationship already exists
        query = select(EntityRelationship).where(
            EntityRelationship.case_id == case_id,
            EntityRelationship.entity_id_1 == entity_id_1,
            EntityRelationship.entity_id_2 == entity_id_2,
            EntityRelationship.relationship_type == relationship_type,
        )
        result = await self.session.execute(query)
        existing = result.scalar_one_or_none()

        if existing:
            # Update existing relationship
            existing.interaction_count += interaction_count
            existing.last_seen = last_seen
            if confidence_score:
                existing.confidence_score = confidence_score
            relationship = existing
        else:
            # Create new relationship
            relationship = EntityRelationship(
                case_id=case_id,
                entity_id_1=entity_id_1,
                entity_id_2=entity_id_2,
                relationship_type=relationship_type,
                interaction_count=interaction_count,
                first_seen=first_seen,
                last_seen=last_seen,
                confidence_score=confidence_score,
            )
            self.session.add(relationship)

        await self.session.commit()
        await self.session.refresh(relationship)
        return relationship
