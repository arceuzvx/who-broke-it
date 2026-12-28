"""Event reduction service for selecting top N events for LLM analysis.

Deterministic reduction (hard rule 2): no LLM calls, no network.
Scores and ranks events based on security relevance factors.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar


@dataclass
class EventScore:
    """Score breakdown for an event.

    Attributes:
        event_id: Event ID
        total_score: Total weighted score
        rarity_score: Score for rare event type
        first_seen_score: Score for first-seen entity
        burst_score: Score for burst detection
        indicator_score: Score for indicator rules
        details: Breakdown of scoring factors
    """

    event_id: int
    total_score: float
    rarity_score: float = 0.0
    first_seen_score: float = 0.0
    burst_score: float = 0.0
    indicator_score: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ReductionResult:
    """Result of event reduction.

    Attributes:
        original_count: Number of input events
        reduced_count: Number of selected events
        selected_event_ids: IDs of selected events
        omitted_event_ids: IDs of omitted events
        stats: Per-source statistics for LLM facts
        scores: Score breakdown for all events
        trace: Reduction trace for audit
    """

    original_count: int
    reduced_count: int
    selected_event_ids: list[int]
    omitted_event_ids: list[int]
    stats: dict[str, Any]
    scores: list[EventScore]
    trace: str


class EventReducer:
    """Deterministic event reducer.

    Selects top N events for LLM analysis based on:
    - Rarity: Unusual event types get higher scores
    - First-seen: First occurrence of an entity gets higher scores
    - Burst: Events in bursts get higher scores
    - Indicators: Events matching indicator rules get higher scores

    Scoring weights (configurable):
    - rarity_weight: 3.0 (rare events are most important)
    - first_seen_weight: 2.0 (new entities are suspicious)
    - burst_weight: 1.5 (bursts indicate automated activity)
    - indicator_weight: 4.0 (indicator matches are critical)
    """

    # Scoring weights
    RARITY_WEIGHT = 3.0
    FIRST_SEEN_WEIGHT = 2.0
    BURST_WEIGHT = 1.5
    INDICATOR_WEIGHT = 4.0

    # High-risk event types (get bonus rarity score)
    HIGH_RISK_EVENTS: frozenset[str] = frozenset(
        {
            "malware_detected",
            "process_injection",
            "lateral_movement",
            "large_data_transfer",
            "phishing_detected",
            "privilege_escalation",
            "ids_alert",
            "exploit_attempt",
        }
    )

    # Indicator rules (simple pattern matching)
    INDICATOR_RULES: ClassVar[dict[str, list[str]]] = {
        "credential_access": ["mimikatz", "lsass", "credential", "password"],
        "defense_evasion": ["obfuscat", "powershell -enc", "base64", "amsi"],
        "execution": ["cmd.exe /c", "powershell", "wscript", "cscript"],
        "persistence": ["registry", "scheduled task", "startup", "service"],
        "exfiltration": ["curl", "wget", "upload", "transfer", "exfil"],
    }

    def __init__(
        self,
        max_events: int = 50,
        rarity_threshold: float = 0.1,
        burst_window_seconds: int = 60,
        burst_threshold: int = 5,
    ):
        """Initialize the event reducer.

        Args:
            max_events: Maximum number of events to select
            rarity_threshold: Minimum frequency to consider an event type rare
            burst_window_seconds: Time window for burst detection
            burst_threshold: Minimum events in window to consider a burst
        """
        self.max_events = max_events
        self.rarity_threshold = rarity_threshold
        self.burst_window_seconds = burst_window_seconds
        self.burst_threshold = burst_threshold

    def reduce(
        self,
        events: list[dict[str, Any]],
        max_events: int | None = None,
    ) -> ReductionResult:
        """Reduce events to top N for LLM analysis.

        Args:
            events: List of event dictionaries with keys:
                - id: Event ID
                - event_type: Canonical event type
                - timestamp: Event timestamp
                - source_category: Source category
                - structured_data: Event data (for indicator matching)
            max_events: Override default max events

        Returns:
            ReductionResult with selected events and statistics
        """
        max_events = max_events or self.max_events

        if not events:
            return ReductionResult(
                original_count=0,
                reduced_count=0,
                selected_event_ids=[],
                omitted_event_ids=[],
                stats={},
                scores=[],
                trace="No events to reduce",
            )

        # Score all events
        scores = self._score_events(events)

        # Sort by score (descending)
        sorted_scores = sorted(scores, key=lambda s: s.total_score, reverse=True)

        # Select top N
        selected = sorted_scores[:max_events]
        omitted = sorted_scores[max_events:]

        # Build statistics
        stats = self._build_stats(events, scores)

        # Build trace
        trace = self._build_trace(events, selected, omitted)

        return ReductionResult(
            original_count=len(events),
            reduced_count=len(selected),
            selected_event_ids=[s.event_id for s in selected],
            omitted_event_ids=[s.event_id for s in omitted],
            stats=stats,
            scores=scores,
            trace=trace,
        )

    def _score_events(self, events: list[dict[str, Any]]) -> list[EventScore]:
        """Score all events.

        Args:
            events: List of event dictionaries

        Returns:
            List of EventScore objects
        """
        scores = []

        # Pre-compute event type frequencies
        event_type_counts = self._count_event_types(events)
        total_events = len(events)

        # Pre-compute entity first-seen
        entity_first_seen = self._find_first_seen_entities(events)

        # Pre-compute burst detection
        burst_events = self._detect_bursts(events)

        for event in events:
            event_id = event.get("id", 0)
            event_type = event.get("event_type", "unknown")

            # Rarity score
            rarity_score = self._score_rarity(
                event_type, event_type_counts, total_events
            )

            # First-seen score
            first_seen_score = self._score_first_seen(event, entity_first_seen)

            # Burst score
            burst_score = 1.0 if event_id in burst_events else 0.0

            # Indicator score
            indicator_score = self._score_indicators(event)

            # Total weighted score
            total_score = (
                rarity_score * self.RARITY_WEIGHT
                + first_seen_score * self.FIRST_SEEN_WEIGHT
                + burst_score * self.BURST_WEIGHT
                + indicator_score * self.INDICATOR_WEIGHT
            )

            scores.append(
                EventScore(
                    event_id=event_id,
                    total_score=total_score,
                    rarity_score=rarity_score,
                    first_seen_score=first_seen_score,
                    burst_score=burst_score,
                    indicator_score=indicator_score,
                    details={
                        "event_type": event_type,
                        "event_type_count": event_type_counts.get(event_type, 0),
                        "is_first_seen": event_id in entity_first_seen,
                        "is_burst": event_id in burst_events,
                        "indicator_matches": self._get_indicator_matches(event),
                    },
                )
            )

        return scores

    def _count_event_types(self, events: list[dict[str, Any]]) -> dict[str, int]:
        """Count occurrences of each event type.

        Args:
            events: List of event dictionaries

        Returns:
            Dictionary mapping event type to count
        """
        counts: dict[str, int] = {}
        for event in events:
            event_type = event.get("event_type", "unknown")
            counts[event_type] = counts.get(event_type, 0) + 1
        return counts

    def _find_first_seen_entities(self, events: list[dict[str, Any]]) -> set[int]:
        """Find events that are first-seen for their entities.

        Args:
            events: List of event dictionaries (should be time-sorted)

        Returns:
            Set of event IDs that are first-seen for at least one entity
        """
        first_seen: set[int] = set()
        seen_entities: set[str] = set()

        for event in events:
            event_id = event.get("id", 0)
            structured_data = event.get("structured_data", {})

            # Check for entity fields
            entity_fields = [
                "user",
                "username",
                "source_ip",
                "hostname",
                "process_name",
            ]
            for field_name in entity_fields:
                value = structured_data.get(field_name)
                if value:
                    entity_key = f"{field_name}:{value}"
                    if entity_key not in seen_entities:
                        seen_entities.add(entity_key)
                        first_seen.add(event_id)

        return first_seen

    def _detect_bursts(self, events: list[dict[str, Any]]) -> set[int]:
        """Detect events that are part of a burst.

        Args:
            events: List of event dictionaries

        Returns:
            Set of event IDs that are part of a burst
        """
        burst_events: set[int] = set()

        # Sort events by timestamp
        sorted_events = sorted(
            events,
            key=lambda e: e.get("timestamp", ""),
        )

        # Sliding window burst detection
        burst_window = timedelta(seconds=self.burst_window_seconds)

        for i, event in enumerate(sorted_events):
            ts_str = event.get("timestamp", "")
            if not ts_str:
                continue

            try:
                ts = datetime.fromisoformat(ts_str)
            except (ValueError, AttributeError):
                continue

            # Count events in window
            count = 0
            event_ids_in_window = []
            for other in sorted_events:
                other_ts_str = other.get("timestamp", "")
                if not other_ts_str:
                    continue
                try:
                    other_ts = datetime.fromisoformat(other_ts_str)
                except (ValueError, AttributeError):
                    continue

                if abs((other_ts - ts).total_seconds()) <= self.burst_window_seconds:
                    count += 1
                    event_ids_in_window.append(other.get("id", 0))

            # If burst threshold met, mark all events in window
            if count >= self.burst_threshold:
                burst_events.update(event_ids_in_window)

        return burst_events

    def _score_rarity(
        self,
        event_type: str,
        event_type_counts: dict[str, int],
        total_events: int,
    ) -> float:
        """Score event rarity.

        Args:
            event_type: Canonical event type
            event_type_counts: Count of each event type
            total_events: Total number of events

        Returns:
            Rarity score (0.0 to 2.0)
        """
        if total_events == 0:
            return 0.0

        count = event_type_counts.get(event_type, 0)
        frequency = count / total_events

        # High-risk events always get maximum score
        if event_type in self.HIGH_RISK_EVENTS:
            return 2.0

        # Rare event types get higher scores
        if frequency <= self.rarity_threshold:
            return 1.5

        # Common events get lower scores
        return 0.5

    def _score_first_seen(
        self,
        event: dict[str, Any],
        first_seen_events: set[int],
    ) -> float:
        """Score first-seen entities.

        Args:
            event: Event dictionary
            first_seen_events: Set of first-seen event IDs

        Returns:
            First-seen score (0.0 or 1.0)
        """
        event_id = event.get("id", 0)
        return 1.0 if event_id in first_seen_events else 0.0

    def _score_indicators(self, event: dict[str, Any]) -> float:
        """Score indicator rule matches.

        Args:
            event: Event dictionary

        Returns:
            Indicator score (0.0 to 2.0)
        """
        matches = self._get_indicator_matches(event)
        if not matches:
            return 0.0

        # Score based on number of matches
        return min(2.0, len(matches) * 0.5)

    def _get_indicator_matches(self, event: dict[str, Any]) -> list[str]:
        """Get indicator rule matches for an event.

        Args:
            event: Event dictionary

        Returns:
            List of matched indicator categories
        """
        matches = []
        structured_data = event.get("structured_data", {})

        # Search in various fields
        search_text = " ".join(
            str(v).lower()
            for v in structured_data.values()
            if isinstance(v, (str, int, float))
        )

        for category, indicators in self.INDICATOR_RULES.items():
            for indicator in indicators:
                if indicator.lower() in search_text:
                    matches.append(category)
                    break  # One match per category

        return matches

    def _build_stats(
        self,
        events: list[dict[str, Any]],
        scores: list[EventScore],
    ) -> dict[str, Any]:
        """Build per-source statistics for LLM facts.

        Args:
            events: List of event dictionaries
            scores: List of EventScore objects

        Returns:
            Statistics dictionary
        """
        # Count by source category
        source_counts: dict[str, int] = {}
        for event in events:
            source = event.get("source_category", "unknown")
            source_counts[source] = source_counts.get(source, 0) + 1

        # Count by event type
        type_counts: dict[str, int] = {}
        for event in events:
            event_type = event.get("event_type", "unknown")
            type_counts[event_type] = type_counts.get(event_type, 0) + 1

        # Score statistics
        avg_score = sum(s.total_score for s in scores) / len(scores) if scores else 0.0
        max_score = max(s.total_score for s in scores) if scores else 0.0

        return {
            "total_events": len(events),
            "source_category_counts": source_counts,
            "event_type_counts": type_counts,
            "average_score": avg_score,
            "max_score": max_score,
            "high_risk_event_count": sum(
                1 for e in events if e.get("event_type") in self.HIGH_RISK_EVENTS
            ),
        }

    def _build_trace(
        self,
        events: list[dict[str, Any]],
        selected: list[EventScore],
        omitted: list[EventScore],
    ) -> str:
        """Build reduction trace for audit.

        Args:
            events: Original event list
            selected: Selected event scores
            omitted: Omitted event scores

        Returns:
            Human-readable trace string
        """
        lines = [
            "Event Reduction Trace",
            "=====================",
            f"Input: {len(events)} events",
            f"Output: {len(selected)} events (reduced by {len(omitted)})",
            "",
            "Selection criteria:",
            f"  - Rarity weight: {self.RARITY_WEIGHT}",
            f"  - First-seen weight: {self.FIRST_SEEN_WEIGHT}",
            f"  - Burst weight: {self.BURST_WEIGHT}",
            f"  - Indicator weight: {self.INDICATOR_WEIGHT}",
            "",
            "Top selected events:",
        ]

        for i, score in enumerate(selected[:10], 1):
            lines.append(
                f"  {i}. Event {score.event_id}: score={score.total_score:.2f} "
                f"(rarity={score.rarity_score:.1f}, first-seen={score.first_seen_score:.1f}, "
                f"burst={score.burst_score:.1f}, indicators={score.indicator_score:.1f})"
            )

        if len(selected) > 10:
            lines.append(f"  ... and {len(selected) - 10} more")

        if omitted:
            lines.append("")
            lines.append(f"Omitted events: {len(omitted)}")

        return "\n".join(lines)


def get_reducer(max_events: int = 50) -> EventReducer:
    """Get an event reducer instance.

    Args:
        max_events: Maximum number of events to select

    Returns:
        EventReducer instance
    """
    return EventReducer(max_events=max_events)
