"""
Event correlation service.

Correlates events based on entity, temporal, and contextual relationships.
P3-03: Every correlation must cite evidence via link rows, never ID arrays.
"""

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.correlation_evidence_link import (
    CorrelationEvidenceLink,
)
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

    async def create_identity_chain_correlation(
        self,
        case_id: int,
        event_ids: list[int],
        evidence_ids: list[int],
        identity_chain: str,
    ) -> EventCorrelation:
        """
        Create an identity chain correlation (P3-03, P3-02 prep).

        Links events that share an AWS identity chain (IAM user → role session → access key).
        This is used for AWS identity resolution.

        Args:
            case_id: Case ID
            event_ids: List of event IDs in the chain (ordered)
            evidence_ids: List of supporting evidence IDs
            identity_chain: Human-readable identity chain (e.g., "user/bob → role/Admin → key/AKIA...")

        Returns:
            EventCorrelation with type='identity_chain'

        Raises:
            ValueError: If less than 2 events or no evidence provided
        """
        if len(event_ids) < 2:
            raise ValueError("Identity chain requires at least 2 events")
        if not evidence_ids:
            raise ValueError("P3-03 violation: Identity chain must have evidence links")

        # Create correlation linking first and last event in chain
        correlation = EventCorrelationResult(
            event_id_1=event_ids[0],
            event_id_2=event_ids[-1],
            correlation_type="identity_chain",
            correlation_strength=0.9,  # High confidence for identity chains
            reasoning_text=f"AWS identity chain: {identity_chain}",
            supporting_evidence_ids=evidence_ids,
        )

        return await self.save_correlation(case_id, correlation)

    async def save_correlation(
        self,
        case_id: int,
        correlation: EventCorrelationResult,
    ) -> EventCorrelation:
        """
        Save event correlation to database with evidence links (P3-03).

        P3-03 requirement: Every correlation must cite evidence via link rows,
        never ID arrays. This method automatically creates evidence links for
        the supporting evidence IDs.

        Args:
            case_id: Case ID
            correlation: EventCorrelationResult to save

        Returns:
            Saved EventCorrelation object

        Raises:
            ValueError: If correlation has no supporting evidence
        """
        # P3-03: Enforce evidence links - no correlation without evidence
        if not correlation.supporting_evidence_ids:
            raise ValueError(
                "P3-03 violation: Correlation must have at least one supporting evidence ID. "
                "Correlations cannot exist without evidence links."
            )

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
        await self.session.flush()  # Get the ID before creating links

        # P3-03: Create evidence links (not ID arrays)
        for evidence_id in correlation.supporting_evidence_ids:
            evidence_link = CorrelationEvidenceLink(
                event_correlation_id=event_correlation.id,
                raw_evidence_id=evidence_id,
                relevance_score=correlation.correlation_strength,
            )
            self.session.add(evidence_link)

        await self.session.commit()
        await self.session.refresh(event_correlation)
        return event_correlation
