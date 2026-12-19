"""
Event correlation service.

Correlates events based on entity, temporal, and contextual relationships.
"""

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.event_correlation import EventCorrelation
from who_broke_it_backend.models.event_entity import EventEntity


@dataclass
class CorrelationConfig:
    """Configuration for event correlation."""

    temporal_window_seconds: float = 300.0  # 5 minutes
    entity_match_required: bool = True
    min_confidence: float = 0.5


@dataclass
class EventCorrelationResult:
    """Result of event correlation."""

    event_id_1: int
    event_id_2: int
    correlation_type: str  # 'temporal', 'entity', 'causal', 'sequential'
    correlation_strength: float
    reasoning_text: str
    rule_id: str | None = None
    supporting_evidence_ids: list[int] = field(default_factory=list)


class EventLinkerService:
    """
    Event correlation service.

    Links events based on shared entities, temporal proximity,
    and contextual relationships.
    """

    def __init__(self, session: AsyncSession, config: CorrelationConfig | None = None):
        """
        Initialize event linker service.

        Args:
            session: Async database session
            config: Correlation configuration
        """
        self.session = session
        self.config = config or CorrelationConfig()

    async def correlate_events(self, case_id: int) -> list[EventCorrelationResult]:
        """
        Correlate events within a case.

        Args:
            case_id: Case ID to correlate events for

        Returns:
            List of EventCorrelationResult objects
        """
        # Get all events for the case
        event_query = (
            select(Event).where(Event.case_id == case_id).order_by(Event.timestamp)
        )
        event_result = await self.session.execute(event_query)
        events = list(event_result.scalars().all())

        if len(events) < 2:
            return []

        # Get event-entity relationships
        event_entity_query = select(EventEntity).where(
            EventEntity.event_id.in_([e.id for e in events])
        )
        event_entity_result = await self.session.execute(event_entity_query)
        event_entities = list(event_entity_result.scalars().all())

        # Build event-to-entities map
        event_to_entities = {}
        for ee in event_entities:
            if ee.event_id not in event_to_entities:
                event_to_entities[ee.event_id] = []
            event_to_entities[ee.event_id].append(ee.entity_id)

        correlations = []

        # Compare each pair of events
        for i, event_1 in enumerate(events):
            for event_2 in events[i + 1 :]:
                correlation = await self._correlate_event_pair(
                    event_1,
                    event_2,
                    event_to_entities.get(event_1.id, []),
                    event_to_entities.get(event_2.id, []),
                )
                if correlation:
                    correlations.append(correlation)

        return correlations

    async def _correlate_event_pair(
        self,
        event_1: Event,
        event_2: Event,
        entities_1: list[int],
        entities_2: list[int],
    ) -> EventCorrelationResult | None:
        """
        Correlate a pair of events.

        Args:
            event_1: First event
            event_2: Second event
            entities_1: Entity IDs for event_1
            entities_2: Entity IDs for event_2

        Returns:
            EventCorrelationResult if correlated, None otherwise
        """
        # Check temporal proximity
        time_diff = abs((event_2.timestamp - event_1.timestamp).total_seconds())
        temporal_match = time_diff <= self.config.temporal_window_seconds

        # Check entity overlap
        entity_overlap = set(entities_1) & set(entities_2)
        entity_match = (
            len(entity_overlap) > 0 if self.config.entity_match_required else True
        )

        if not temporal_match and not entity_match:
            return None

        # Determine correlation type and strength
        if entity_match and temporal_match:
            correlation_type = "entity"
            strength = min(
                1.0,
                0.5
                + (len(entity_overlap) * 0.1)
                + (1.0 - time_diff / self.config.temporal_window_seconds) * 0.4,
            )
            reasoning = f"Events share {len(entity_overlap)} entity(s) and occurred within {time_diff:.0f}s"
        elif entity_match:
            correlation_type = "entity"
            strength = min(1.0, 0.4 + len(entity_overlap) * 0.15)
            reasoning = f"Events share {len(entity_overlap)} entity(s)"
        else:
            correlation_type = "temporal"
            strength = max(0.0, 1.0 - time_diff / self.config.temporal_window_seconds)
            reasoning = f"Events occurred within {time_diff:.0f}s"

        if strength < self.config.min_confidence:
            return None

        return EventCorrelationResult(
            event_id_1=event_1.id,
            event_id_2=event_2.id,
            correlation_type=correlation_type,
            correlation_strength=strength,
            reasoning_text=reasoning,
            supporting_evidence_ids=[event_1.raw_evidence_id, event_2.raw_evidence_id],
        )

    async def save_correlation(
        self,
        case_id: int,
        correlation: EventCorrelationResult,
    ) -> EventCorrelation:
        """
        Save event correlation to database.

        Args:
            case_id: Case ID
            correlation: EventCorrelationResult to save

        Returns:
            Saved EventCorrelation object
        """
        event_correlation = EventCorrelation(
            case_id=case_id,
            event_id_1=correlation.event_id_1,
            event_id_2=correlation.event_id_2,
            correlation_type=correlation.correlation_type,
            correlation_strength=correlation.correlation_strength,
            reasoning_text=correlation.reasoning_text,
            rule_id=correlation.rule_id,
        )
        self.session.add(event_correlation)
        await self.session.commit()
        await self.session.refresh(event_correlation)
        return event_correlation
