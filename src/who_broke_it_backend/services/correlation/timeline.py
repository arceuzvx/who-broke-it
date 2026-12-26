"""
Timeline reconstruction service.

Reconstructs chronological timelines from events, detects gaps,
and flags temporal anomalies.
"""

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.event import Event


@dataclass
class TimelineEvent:
    """Event in reconstructed timeline."""

    event_id: int
    timestamp: datetime
    event_type: str
    summary: str
    raw_evidence_id: int
    confidence: float | None = None


@dataclass
class TimelineGap:
    """Gap in timeline where evidence may be missing."""

    start_time: datetime
    end_time: datetime
    duration_seconds: float
    preceding_event_id: int | None = None
    following_event_id: int | None = None


@dataclass
class TemporalAnomaly:
    """Temporal anomaly detected in timeline."""

    anomaly_type: str  # 'out_of_order', 'impossible_sequence', 'time_travel'
    event_ids: list[int]
    description: str
    severity: str  # 'low', 'medium', 'high'


@dataclass
class TimelineResult:
    """Reconstructed timeline with gaps and anomalies."""

    events: list[TimelineEvent] = field(default_factory=list)
    gaps: list[TimelineGap] = field(default_factory=list)
    anomalies: list[TemporalAnomaly] = field(default_factory=list)
    total_events: int = 0
    time_range_start: datetime | None = None
    time_range_end: datetime | None = None
    gap_threshold_seconds: float = 300.0  # 5 minutes default


class TimelineService:
    """
    Timeline reconstruction service.

    Orders events chronologically, detects gaps in evidence,
    and flags temporal anomalies.
    """

    def __init__(self, session: AsyncSession, gap_threshold_seconds: float = 300.0):
        """
        Initialize timeline service.

        Args:
            session: Async database session
            gap_threshold_seconds: Minimum gap duration to report (default: 5 minutes)
        """
        self.session = session
        self.gap_threshold_seconds = gap_threshold_seconds

    async def reconstruct_timeline(
        self,
        case_id: int,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> TimelineResult:
        """
        Reconstruct timeline for a case.

        Timeline ordering rules (P3-01):
        1. Primary sort: timestamp (normalized UTC)
        2. Tie-breaker 1: ingest_timestamp (when evidence was ingested)
        3. Tie-breaker 2: event id (deterministic ordering)

        This ensures reproducible ordering even when events have identical
        timestamps.

        Args:
            case_id: Case ID to reconstruct timeline for
            start_time: Optional start time filter
            end_time: Optional end time filter

        Returns:
            TimelineResult with ordered events, gaps, and anomalies
        """
        # Build query with documented ordering rules
        query = (
            select(Event)
            .where(Event.case_id == case_id)
            .order_by(
                Event.timestamp.asc(),  # Primary: normalized UTC timestamp
                Event.ingest_timestamp.asc(),  # Tie-breaker 1: ingest time
                Event.id.asc(),  # Tie-breaker 2: deterministic by ID
            )
        )

        if start_time:
            query = query.where(Event.timestamp >= start_time)
        if end_time:
            query = query.where(Event.timestamp <= end_time)

        # Execute query
        result = await self.session.execute(query)
        events = result.scalars().all()

        # Convert to TimelineEvent objects
        timeline_events = [
            TimelineEvent(
                event_id=e.id,
                timestamp=e.timestamp,
                event_type=e.event_type,
                summary=e.summary,
                raw_evidence_id=e.raw_evidence_id,
                confidence=e.confidence,
            )
            for e in events
        ]

        # Detect gaps
        gaps = self._detect_gaps(timeline_events)

        # Detect anomalies
        anomalies = self._detect_anomalies(timeline_events)

        # Determine time range
        time_range_start = timeline_events[0].timestamp if timeline_events else None
        time_range_end = timeline_events[-1].timestamp if timeline_events else None

        return TimelineResult(
            events=timeline_events,
            gaps=gaps,
            anomalies=anomalies,
            total_events=len(timeline_events),
            time_range_start=time_range_start,
            time_range_end=time_range_end,
            gap_threshold_seconds=self.gap_threshold_seconds,
        )

    def _detect_gaps(self, events: list[TimelineEvent]) -> list[TimelineGap]:
        """Detect gaps in timeline where evidence may be missing."""
        gaps = []

        if len(events) < 2:
            return gaps

        for i in range(len(events) - 1):
            current_event = events[i]
            next_event = events[i + 1]

            duration = (next_event.timestamp - current_event.timestamp).total_seconds()

            if duration > self.gap_threshold_seconds:
                gaps.append(
                    TimelineGap(
                        start_time=current_event.timestamp,
                        end_time=next_event.timestamp,
                        duration_seconds=duration,
                        preceding_event_id=current_event.event_id,
                        following_event_id=next_event.event_id,
                    )
                )

        return gaps

    def _detect_anomalies(self, events: list[TimelineEvent]) -> list[TemporalAnomaly]:
        """Detect temporal anomalies in timeline."""
        anomalies = []

        if len(events) < 2:
            return anomalies

        # Check for out-of-order events (shouldn't happen after sorting, but validate)
        for i in range(len(events) - 1):
            current_event = events[i]
            next_event = events[i + 1]

            if current_event.timestamp > next_event.timestamp:
                anomalies.append(
                    TemporalAnomaly(
                        anomaly_type="out_of_order",
                        event_ids=[current_event.event_id, next_event.event_id],
                        description=f"Event {current_event.event_id} timestamp is after event {next_event.event_id}",
                        severity="high",
                    )
                )

        # Check for impossible sequences (effect before cause)
        # This is a simplified check - real implementation would need causal knowledge
        for i in range(len(events) - 1):
            current_event = events[i]
            next_event = events[i + 1]

            # Example: resource modification before authentication
            if current_event.event_type in [
                "resource_modification",
                "privilege_escalation",
            ] and next_event.event_type in ["authentication", "login"]:
                time_diff = (
                    next_event.timestamp - current_event.timestamp
                ).total_seconds()
                if abs(time_diff) < 60:  # Within 1 minute
                    anomalies.append(
                        TemporalAnomaly(
                            anomaly_type="impossible_sequence",
                            event_ids=[current_event.event_id, next_event.event_id],
                            description=f"{current_event.event_type} occurred before {next_event.event_type} within {abs(time_diff):.0f}s",
                            severity="medium",
                        )
                    )

        return anomalies
