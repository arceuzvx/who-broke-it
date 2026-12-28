"""
Suspicious sequence detection service.

Detects known attack patterns using rule-based correlation.
Rules are loaded from the database (sequence_rules table) for flexibility.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.sequence_rule import SequenceRule


class SeverityLevel(str, Enum):
    """Severity levels for detected sequences."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class RuntimeSequenceRule:
    """Runtime representation of a sequence rule."""

    rule_id: str
    pattern: list[str]  # Event types in sequence
    time_window_seconds: float
    severity: SeverityLevel
    mitre_attack: list[str]
    description: str
    min_events: int = 2

    @classmethod
    def from_model(cls, rule: SequenceRule) -> "RuntimeSequenceRule":
        """Convert database model to runtime rule."""
        return cls(
            rule_id=rule.rule_id,
            pattern=rule.pattern,
            time_window_seconds=rule.time_window_seconds,
            severity=SeverityLevel(rule.severity),
            mitre_attack=rule.mitre_attack or [],
            description=rule.description,
            min_events=rule.min_events,
        )


@dataclass
class DetectedSequence:
    """Detected suspicious sequence."""

    rule_id: str
    event_ids: list[int]
    timestamps: list[datetime]
    severity: SeverityLevel
    description: str
    mitre_attack: list[str]
    confidence: float
    duration_seconds: float


# Default rules for backward compatibility (used only if DB is empty)
# In production, rules are loaded from the database via load_rules_from_db()
DEFAULT_CORRELATION_RULES = [
    RuntimeSequenceRule(
        rule_id="SEQ-001",
        pattern=["authentication_failure", "authentication_success"],
        time_window_seconds=300,  # 5 minutes
        severity=SeverityLevel.HIGH,
        mitre_attack=["T1078"],  # Valid Accounts
        description="Multiple authentication failures followed by success (compromised credentials)",
        min_events=2,
    ),
    RuntimeSequenceRule(
        rule_id="SEQ-002",
        pattern=["authentication", "privilege_escalation", "resource_modification"],
        time_window_seconds=600,  # 10 minutes
        severity=SeverityLevel.CRITICAL,
        mitre_attack=["T1078", "T1098"],  # Valid Accounts, Account Manipulation
        description="Authentication followed by privilege escalation and resource modification (account takeover)",
        min_events=3,
    ),
    RuntimeSequenceRule(
        rule_id="SEQ-003",
        pattern=["authentication", "sensitive_access"],
        time_window_seconds=900,  # 15 minutes
        severity=SeverityLevel.HIGH,
        mitre_attack=["T1078"],  # Valid Accounts
        description="Authentication from external/unusual source followed by sensitive access",
        min_events=2,
    ),
    RuntimeSequenceRule(
        rule_id="SEQ-004",
        pattern=["iam_change", "security_group_change", "outbound_connection"],
        time_window_seconds=1800,  # 30 minutes
        severity=SeverityLevel.CRITICAL,
        mitre_attack=["T1098", "T1048"],  # Account Manipulation, Exfiltration
        description="IAM change followed by security group modification and outbound connection (exfiltration path)",
        min_events=3,
    ),
    RuntimeSequenceRule(
        rule_id="SEQ-005",
        pattern=["git_workflow_trigger", "infrastructure_change"],
        time_window_seconds=3600,  # 60 minutes
        severity=SeverityLevel.CRITICAL,
        mitre_attack=["T1195"],  # Supply Chain Compromise
        description="Git workflow trigger followed by infrastructure change (supply chain compromise)",
        min_events=2,
    ),
]


class SequenceDetectorService:
    """
    Suspicious sequence detection service.

    Detects known attack patterns using rule-based correlation.
    Rules are loaded from the database for flexibility (P3-04).
    """

    def __init__(
        self,
        session: AsyncSession,
        rules: list[RuntimeSequenceRule] | None = None,
        load_from_db: bool = True,
    ):
        """
        Initialize sequence detector.

        Args:
            session: Async database session
            rules: Custom rules (loads from DB if not provided)
            load_from_db: Whether to load rules from database (default: True)
        """
        self.session = session
        self._cached_rules: list[RuntimeSequenceRule] | None = None

        if rules:
            self._cached_rules = rules
        elif load_from_db:
            # Rules will be loaded on first detect_sequences() call
            pass
        else:
            # Use default rules for backward compatibility
            self._cached_rules = DEFAULT_CORRELATION_RULES

    async def _load_rules_from_db(self) -> list[RuntimeSequenceRule]:
        """Load active sequence rules from database."""
        if self._cached_rules is not None:
            return self._cached_rules

        query = select(SequenceRule).where(SequenceRule.is_active == True)
        result = await self.session.execute(query)
        db_rules = result.scalars().all()

        if not db_rules:
            # Fall back to default rules if DB is empty
            self._cached_rules = DEFAULT_CORRELATION_RULES
        else:
            self._cached_rules = [
                RuntimeSequenceRule.from_model(rule) for rule in db_rules
            ]

        return self._cached_rules

    async def detect_sequences(self, case_id: int) -> list[DetectedSequence]:
        """
        Detect suspicious sequences in a case.

        Args:
            case_id: Case ID to analyze

        Returns:
            List of DetectedSequence objects
        """
        # Load rules from database (P3-04)
        rules = await self._load_rules_from_db()

        # Get all events for the case
        event_query = (
            select(Event).where(Event.case_id == case_id).order_by(Event.timestamp)
        )
        event_result = await self.session.execute(event_query)
        events = list(event_result.scalars().all())

        if len(events) < 2:
            return []

        detected = []

        # Check each rule
        for rule in rules:
            matches = self._match_rule(rule, events)
            detected.extend(matches)

        return detected

    def _match_rule(
        self,
        rule: RuntimeSequenceRule,
        events: list[Event],
    ) -> list[DetectedSequence]:
        """
        Match a rule against events.

        Args:
            rule: Sequence rule to match
            events: Events to check

        Returns:
            List of detected sequences
        """
        detected = []

        # Find events matching each pattern element. A pattern element matches
        # a canonical event type exactly or as a family prefix
        # ("authentication" matches "authentication_success"/"..._failure"),
        # which is what lets SEQ-003 fire on any authentication event.
        pattern_events = {}
        for i, pattern_type in enumerate(rule.pattern):
            matching = [
                e
                for e in events
                if e.event_type == pattern_type
                or e.event_type.startswith(f"{pattern_type}_")
            ]
            pattern_events[i] = matching

        # Try to find sequences
        if len(rule.pattern) == 2:
            # Simple 2-event sequence
            for event_1 in pattern_events.get(0, []):
                for event_2 in pattern_events.get(1, []):
                    if event_1.id >= event_2.id:
                        continue

                    time_diff = (event_2.timestamp - event_1.timestamp).total_seconds()
                    if 0 < time_diff <= rule.time_window_seconds:
                        confidence = min(
                            1.0,
                            0.5 + (1.0 - time_diff / rule.time_window_seconds) * 0.5,
                        )
                        detected.append(
                            DetectedSequence(
                                rule_id=rule.rule_id,
                                event_ids=[event_1.id, event_2.id],
                                timestamps=[event_1.timestamp, event_2.timestamp],
                                severity=rule.severity,
                                description=rule.description,
                                mitre_attack=rule.mitre_attack,
                                confidence=confidence,
                                duration_seconds=time_diff,
                            )
                        )

        elif len(rule.pattern) >= 3:
            # Multi-event sequence - simplified matching
            # Find first event in pattern
            for start_event in pattern_events.get(0, []):
                sequence_events = [start_event]
                current_time = start_event.timestamp

                # Try to find remaining events in sequence
                for i, pattern_type in enumerate(rule.pattern[1:], 1):
                    candidates = [
                        e
                        for e in pattern_events.get(i, [])
                        if e.id > sequence_events[-1].id
                        and 0
                        < (e.timestamp - current_time).total_seconds()
                        <= rule.time_window_seconds
                    ]

                    if candidates:
                        next_event = min(candidates, key=lambda e: e.timestamp)
                        sequence_events.append(next_event)
                        current_time = next_event.timestamp
                    else:
                        break

                # Check if we found a complete sequence
                if len(sequence_events) >= rule.min_events:
                    duration = (
                        sequence_events[-1].timestamp - sequence_events[0].timestamp
                    ).total_seconds()
                    confidence = min(
                        1.0, 0.6 + (len(sequence_events) / len(rule.pattern)) * 0.4
                    )
                    detected.append(
                        DetectedSequence(
                            rule_id=rule.rule_id,
                            event_ids=[e.id for e in sequence_events],
                            timestamps=[e.timestamp for e in sequence_events],
                            severity=rule.severity,
                            description=rule.description,
                            mitre_attack=rule.mitre_attack,
                            confidence=confidence,
                            duration_seconds=duration,
                        )
                    )

        return detected
