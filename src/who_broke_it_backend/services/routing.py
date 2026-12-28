"""Event routing service for directing events to analysis agents.

Deterministic routing (hard rule 2): no LLM calls, no network.
Routes events to appropriate analysis agents based on source category and event type.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar

# Agent role constants - must match models/REGISTRY.md and agent configuration
AGENT_BEHAVIOURAL = "behavioural"
AGENT_FORENSIC = "forensic"
AGENT_ATTACK_PATH = "attack_path"
AGENT_SKEPTIC = "skeptic"


@dataclass(frozen=True)
class RoutingDecision:
    """Routing decision for an event.

    Attributes:
        event_id: ID of the event being routed
        source_category: Source category of the event
        event_type: Canonical event type
        target_agents: List of agent roles that should analyze this event
        reasoning: Brief explanation of routing decision
    """

    event_id: int
    source_category: str
    event_type: str
    target_agents: list[str]
    reasoning: str


class EventRouter:
    """Deterministic event router.

    Routes events to analysis agents based on:
    - Source category (email, endpoint, firewall, ids, auth, cloud, application)
    - Event type (authentication, process_start, ids_alert, etc.)

    Routing rules:
    - email/endpoint -> forensic + attack_path
    - auth -> behavioural
    - firewall/ids -> forensic + attack_path
    - all -> skeptic (for validation)
    """

    # Routing table: source_category -> list of target agents
    SOURCE_CATEGORY_ROUTING: ClassVar[dict[str, list[str]]] = {
        "email": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "endpoint": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "firewall": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "ids": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "auth": [AGENT_BEHAVIOURAL],
        "cloud": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "application": [AGENT_FORENSIC, AGENT_ATTACK_PATH],
        "unknown": [AGENT_FORENSIC],
    }

    # Event types that should always go to behavioural (anomaly detection)
    BEHAVIOURAL_EVENT_TYPES: frozenset[str] = frozenset(
        {
            "authentication_failure",
            "authentication_success",
            "privilege_escalation",
            "account_created",
            "account_modified",
            "account_disabled",
            "password_change",
            "group_membership_change",
            "lateral_movement",
        }
    )

    # Event types that should always go to attack_path (chain building)
    ATTACK_PATH_EVENT_TYPES: frozenset[str] = frozenset(
        {
            "process_start",
            "process_injection",
            "malware_detected",
            "ids_alert",
            "lateral_movement",
            "large_data_transfer",
            "phishing_detected",
            "attachment_opened",
            "link_clicked",
        }
    )

    # Event types that should always go to forensic (timeline building)
    FORENSIC_EVENT_TYPES: frozenset[str] = frozenset(
        {
            "file_created",
            "file_modified",
            "file_deleted",
            "registry_change",
            "service_started",
            "service_stopped",
            "scheduled_task_created",
            "email_received",
            "attachment_opened",
            "link_clicked",
            "outbound_connection",
            "inbound_connection",
            "large_data_transfer",
        }
    )

    def route_event(self, event: dict[str, Any]) -> RoutingDecision:
        """Route a single event to appropriate agents.

        Args:
            event: Event dictionary with keys:
                - id: Event ID
                - source_category: Source category (email, endpoint, etc.)
                - event_type: Canonical event type

        Returns:
            RoutingDecision with target agents and reasoning
        """
        event_id = event.get("id", 0)
        source_category = event.get("source_category", "unknown")
        event_type = event.get("event_type", "unknown")

        # Start with base routing from source category
        target_agents = list(
            self.SOURCE_CATEGORY_ROUTING.get(source_category, [AGENT_FORENSIC])
        )

        # Override based on event type for special cases
        if (
            event_type in self.BEHAVIOURAL_EVENT_TYPES
            and AGENT_BEHAVIOURAL not in target_agents
        ):
            target_agents.append(AGENT_BEHAVIOURAL)

        if (
            event_type in self.ATTACK_PATH_EVENT_TYPES
            and AGENT_ATTACK_PATH not in target_agents
        ):
            target_agents.append(AGENT_ATTACK_PATH)

        if (
            event_type in self.FORENSIC_EVENT_TYPES
            and AGENT_FORENSIC not in target_agents
        ):
            target_agents.append(AGENT_FORENSIC)

        # Always route to skeptic for validation
        if AGENT_SKEPTIC not in target_agents:
            target_agents.append(AGENT_SKEPTIC)

        reasoning = self._build_reasoning(source_category, event_type, target_agents)

        return RoutingDecision(
            event_id=event_id,
            source_category=source_category,
            event_type=event_type,
            target_agents=target_agents,
            reasoning=reasoning,
        )

    def route_events(self, events: list[dict[str, Any]]) -> list[RoutingDecision]:
        """Route multiple events to appropriate agents.

        Args:
            events: List of event dictionaries

        Returns:
            List of RoutingDecision objects
        """
        return [self.route_event(event) for event in events]

    def get_agent_event_counts(
        self, routing_decisions: list[RoutingDecision]
    ) -> dict[str, int]:
        """Count events per agent from routing decisions.

        Args:
            routing_decisions: List of routing decisions

        Returns:
            Dictionary mapping agent role to event count
        """
        counts: dict[str, int] = {}
        for decision in routing_decisions:
            for agent in decision.target_agents:
                counts[agent] = counts.get(agent, 0) + 1
        return counts

    def _build_reasoning(
        self, source_category: str, event_type: str, target_agents: list[str]
    ) -> str:
        """Build human-readable routing reasoning.

        Args:
            source_category: Source category of the event
            event_type: Canonical event type
            target_agents: List of target agent roles

        Returns:
            Human-readable reasoning string
        """
        reasons = []

        # Source category reason
        base_agents = self.SOURCE_CATEGORY_ROUTING.get(source_category, [])
        if base_agents:
            reasons.append(f"source={source_category} -> {', '.join(base_agents)}")

        # Event type overrides
        if event_type in self.BEHAVIOURAL_EVENT_TYPES:
            reasons.append(f"event_type={event_type} -> behavioural")
        if event_type in self.ATTACK_PATH_EVENT_TYPES:
            reasons.append(f"event_type={event_type} -> attack_path")
        if event_type in self.FORENSIC_EVENT_TYPES:
            reasons.append(f"event_type={event_type} -> forensic")

        # Skeptic always included
        reasons.append("skeptic (validation)")

        return "; ".join(reasons)


def get_router() -> EventRouter:
    """Get the singleton event router instance.

    Returns:
        EventRouter instance
    """
    return EventRouter()
