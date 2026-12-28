"""Tests for event routing service."""


from who_broke_it_backend.services.routing import (
    AGENT_ATTACK_PATH,
    AGENT_BEHAVIOURAL,
    AGENT_FORENSIC,
    AGENT_SKEPTIC,
    EventRouter,
)


class TestEventRouter:
    """Tests for EventRouter."""

    def test_route_email_event(self):
        """Test routing of email events."""
        router = EventRouter()
        event = {
            "id": 1,
            "source_category": "email",
            "event_type": "email_received",
        }

        decision = router.route_event(event)

        assert decision.event_id == 1
        assert decision.source_category == "email"
        assert AGENT_FORENSIC in decision.target_agents
        assert AGENT_ATTACK_PATH in decision.target_agents
        assert AGENT_SKEPTIC in decision.target_agents

    def test_route_endpoint_event(self):
        """Test routing of endpoint events."""
        router = EventRouter()
        event = {
            "id": 2,
            "source_category": "endpoint",
            "event_type": "process_start",
        }

        decision = router.route_event(event)

        assert decision.source_category == "endpoint"
        assert AGENT_FORENSIC in decision.target_agents
        assert AGENT_ATTACK_PATH in decision.target_agents

    def test_route_auth_event(self):
        """Test routing of auth events."""
        router = EventRouter()
        event = {
            "id": 3,
            "source_category": "auth",
            "event_type": "authentication_success",
        }

        decision = router.route_event(event)

        assert decision.source_category == "auth"
        assert AGENT_BEHAVIOURAL in decision.target_agents
        assert AGENT_SKEPTIC in decision.target_agents

    def test_route_firewall_event(self):
        """Test routing of firewall events."""
        router = EventRouter()
        event = {
            "id": 4,
            "source_category": "firewall",
            "event_type": "outbound_connection",
        }

        decision = router.route_event(event)

        assert decision.source_category == "firewall"
        assert AGENT_FORENSIC in decision.target_agents
        assert AGENT_ATTACK_PATH in decision.target_agents

    def test_route_ids_event(self):
        """Test routing of IDS events."""
        router = EventRouter()
        event = {
            "id": 5,
            "source_category": "ids",
            "event_type": "ids_alert",
        }

        decision = router.route_event(event)

        assert decision.source_category == "ids"
        assert AGENT_FORENSIC in decision.target_agents
        assert AGENT_ATTACK_PATH in decision.target_agents

    def test_route_behavioural_event_type_override(self):
        """Test that behavioural event types route to behavioural agent."""
        router = EventRouter()
        # Even from a non-auth source, authentication failures go to behavioural
        event = {
            "id": 6,
            "source_category": "application",
            "event_type": "authentication_failure",
        }

        decision = router.route_event(event)

        assert AGENT_BEHAVIOURAL in decision.target_agents

    def test_route_attack_path_event_type_override(self):
        """Test that attack-path event types route to attack_path agent."""
        router = EventRouter()
        event = {
            "id": 7,
            "source_category": "endpoint",
            "event_type": "process_injection",
        }

        decision = router.route_event(event)

        assert AGENT_ATTACK_PATH in decision.target_agents

    def test_route_unknown_source(self):
        """Test routing of unknown source category."""
        router = EventRouter()
        event = {
            "id": 8,
            "source_category": "unknown",
            "event_type": "unknown",
        }

        decision = router.route_event(event)

        assert AGENT_FORENSIC in decision.target_agents
        assert AGENT_SKEPTIC in decision.target_agents

    def test_route_multiple_events(self):
        """Test routing of multiple events."""
        router = EventRouter()
        events = [
            {"id": 1, "source_category": "email", "event_type": "email_received"},
            {
                "id": 2,
                "source_category": "auth",
                "event_type": "authentication_failure",
            },
            {"id": 3, "source_category": "endpoint", "event_type": "process_start"},
        ]

        decisions = router.route_events(events)

        assert len(decisions) == 3
        assert decisions[0].event_id == 1
        assert decisions[1].event_id == 2
        assert decisions[2].event_id == 3

    def test_get_agent_event_counts(self):
        """Test counting events per agent."""
        router = EventRouter()
        events = [
            {"id": 1, "source_category": "email", "event_type": "email_received"},
            {"id": 2, "source_category": "email", "event_type": "attachment_opened"},
            {
                "id": 3,
                "source_category": "auth",
                "event_type": "authentication_failure",
            },
        ]

        decisions = router.route_events(events)
        counts = router.get_agent_event_counts(decisions)

        # Email events go to forensic + attack_path + skeptic
        # Auth event goes to behavioural + skeptic
        assert counts[AGENT_FORENSIC] == 2
        assert counts[AGENT_ATTACK_PATH] == 2
        assert counts[AGENT_BEHAVIOURAL] == 1
        assert counts[AGENT_SKEPTIC] == 3

    def test_routing_reasoning(self):
        """Test that routing decision includes reasoning."""
        router = EventRouter()
        event = {
            "id": 1,
            "source_category": "endpoint",
            "event_type": "process_start",
        }

        decision = router.route_event(event)

        assert decision.reasoning
        assert "source=endpoint" in decision.reasoning
        assert "skeptic" in decision.reasoning


class TestRoutingTable:
    """Tests for routing table configuration."""

    def test_all_source_categories_covered(self):
        """Test that all source categories have routing rules."""
        router = EventRouter()
        categories = [
            "email",
            "endpoint",
            "firewall",
            "ids",
            "auth",
            "cloud",
            "application",
            "unknown",
        ]

        for category in categories:
            assert category in router.SOURCE_CATEGORY_ROUTING
            assert len(router.SOURCE_CATEGORY_ROUTING[category]) > 0

    def test_skeptic_always_included(self):
        """Test that skeptic is always included in routing."""
        router = EventRouter()

        for category, base_agents in router.SOURCE_CATEGORY_ROUTING.items():
            # Base routing may not include skeptic
            # But route_event should always add it
            event = {"id": 1, "source_category": category, "event_type": "test"}
            decision = router.route_event(event)
            assert AGENT_SKEPTIC in decision.target_agents
