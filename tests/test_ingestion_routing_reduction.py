"""Integration tests for ingestion, routing, and reduction pipeline.

Demonstrates:
1. Normalisers parsing sample events from 5 breach-case source formats
2. Routing table output
3. Reduction stats
"""

import json

from who_broke_it_backend.services.evidence.normalizers import (
    AuthADNormalizer,
    EmailGatewayNormalizer,
    EndpointEDRNormalizer,
    FirewallNormalizer,
    IDSNormalizer,
)
from who_broke_it_backend.services.reduction import EventReducer
from who_broke_it_backend.services.routing import EventRouter


class TestBreachCaseSourceFormats:
    """Test normalisers parsing sample events from breach-case source formats."""

    def test_email_gateway_format(self):
        """Test email gateway (JSON) normaliser with realistic breach-case data."""
        normalizer = EmailGatewayNormalizer()

        # Sample from a phishing breach case
        data = [
            {
                "timestamp": "2026-12-28T09:15:00Z",
                "sender": "attacker@evil.com",
                "recipient": "victim@company.com",
                "subject": "Urgent: Verify Your Account",
                "action": "delivered",
                "verdict": "clean",
                "attachment": {
                    "filename": "invoice.pdf.exe",
                    "sha256": "abc123def456",
                    "size": 524288,
                },
                "url": "http://phishing-site.com/login",
            },
            {
                "timestamp": "2026-12-28T09:16:00Z",
                "sender": "victim@company.com",
                "recipient": "it@company.com",
                "subject": "Re: Verify Your Account",
                "event_type": "attachment_opened",
                "attachment": {"filename": "invoice.pdf.exe"},
            },
        ]

        events = normalizer.normalise_events(data)

        assert len(events) == 2
        assert events[0]["event_type"] == "email_received"
        assert events[0]["source_category"] == "email"
        assert events[1]["event_type"] == "attachment_opened"

        # Check entities
        assert len(events[0]["entities"]) >= 3  # sender, recipient, attachment
        entity_types = {e["entity_type"] for e in events[0]["entities"]}
        assert "email_address" in entity_types
        assert "file" in entity_types
        assert "url" in entity_types

    def test_endpoint_edr_format(self):
        """Test endpoint/EDR (JSON) normaliser with realistic breach-case data."""
        normalizer = EndpointEDRNormalizer()

        # Sample from a malware breach case
        data = [
            {
                "timestamp": "2026-12-28T09:20:00Z",
                "event_type": "process",
                "action": "start",
                "process_name": "powershell.exe",
                "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvAGUAdgBpAGwALgBjAG8AbQAvAHAAYQB5AGwAbwBhAGQALgBwAHMAMQAnACkA",
                "user": "victim",
                "hostname": "WORKSTATION-01",
                "parent_process_name": "WINWORD.EXE",
            },
            {
                "timestamp": "2026-12-28T09:21:00Z",
                "event_type": "malware_detection",
                "severity": "critical",
                "process_name": "payload.ps1",
                "signature": "Trojan:PowerShell/CobaltStrike",
                "user": "victim",
                "hostname": "WORKSTATION-01",
            },
        ]

        events = normalizer.normalise_events(data)

        assert len(events) == 2
        assert events[0]["event_type"] == "process_start"
        assert events[0]["source_category"] == "endpoint"
        assert events[1]["event_type"] == "malware_detected"

        # Check entities include command line
        entities = events[0]["entities"]
        assert any(e["entity_type"] == "command" for e in entities)

    def test_firewall_cef_format(self):
        """Test firewall (CEF) normaliser with realistic breach-case data."""
        normalizer = FirewallNormalizer()

        # Sample CEF from a data exfiltration breach case
        # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        cef_logs = [
            "CEF:0|Palo Alto Networks|PAN-OS|10.0|100|Data Transfer|5|src=192.168.1.100 dst=185.123.45.67 dst_port=443 action=allow bytes_sent=157286400",
            "CEF:0|Fortinet|FortiGate|6.0|200|Blocked Connection|3|src=192.168.1.100 dst=185.123.45.67 dst_port=443 action=deny",
        ]

        events = normalizer.normalise_events(cef_logs)

        assert len(events) == 2
        # First event has 150MB (157286400 bytes) which exceeds 100MB threshold
        assert events[0]["event_type"] == "large_data_transfer"
        assert events[0]["source_category"] == "firewall"
        assert events[1]["event_type"] == "outbound_connection"

        # Check entities
        assert any(e["entity_type"] == "ip_address" for e in events[0]["entities"])

    def test_firewall_keyvalue_format(self):
        """Test firewall (key=value syslog) normaliser."""
        normalizer = FirewallNormalizer()

        # Sample key=value format
        kv_logs = [
            "src=10.0.0.50 dst=8.8.8.8 dst_port=53 protocol=UDP action=allow",
            "src=10.0.0.50 dst=192.168.1.1 dst_port=445 protocol=TCP action=allow",
        ]

        events = normalizer.normalise_events(kv_logs)

        assert len(events) == 2
        assert all(e["source_category"] == "firewall" for e in events)

    def test_ids_suricata_eve_format(self):
        """Test IDS (Suricata EVE JSON) normaliser with realistic breach-case data."""
        normalizer = IDSNormalizer()

        # Sample from a lateral movement breach case
        data = [
            {
                "timestamp": "2026-12-28T09:30:00Z",
                "event_type": "alert",
                "src_ip": "192.168.1.100",
                "dest_ip": "192.168.1.200",
                "src_port": 49152,
                "dest_port": 445,
                "proto": "TCP",
                "alert": {
                    "signature": "ET ATTACK_RESPONSE SMB2 NT Create AndX Request For an Executable File",
                    "category": "Potentially Bad Traffic",
                    "severity": 2,
                },
            },
            {
                "timestamp": "2026-12-28T09:31:00Z",
                "event_type": "alert",
                "src_ip": "192.168.1.100",
                "dest_ip": "192.168.1.201",
                "src_port": 49153,
                "dest_port": 135,
                "proto": "TCP",
                "alert": {
                    "signature": "ET TROJAN Possible Lateral Movement SMB C2",
                    "category": "A Network Trojan was detected",
                    "severity": 2,
                },
            },
        ]

        events = normalizer.normalise_events(data)

        assert len(events) == 2
        # All Suricata alerts canonicalise to ids_alert (D-03: signature
        # substrings misclassified ET rule-family names); the differing
        # semantics live in structured_data and the summary.
        assert events[0]["event_type"] == "ids_alert"
        assert events[1]["event_type"] == "ids_alert"
        assert "SMB2" in events[0]["structured_data"]["alert"]["signature"]
        assert "Lateral Movement" in events[1]["structured_data"]["alert"]["signature"]
        assert all(e["source_category"] == "ids" for e in events)

    def test_auth_ad_format(self):
        """Test auth/AD (JSON) normaliser with realistic breach-case data."""
        normalizer = AuthADNormalizer()

        # Sample from a credential compromise breach case
        data = [
            {
                "timestamp": "2026-12-28T09:00:00Z",
                "event_id": 4625,
                "user": "bob",
                "source_ip": "203.0.113.50",
                "logon_type": 3,
                "outcome": "failure",
                "failure_reason": "Unknown user name or bad password",
            },
            {
                "timestamp": "2026-12-28T09:01:00Z",
                "event_id": 4625,
                "user": "bob",
                "source_ip": "203.0.113.50",
                "logon_type": 3,
                "outcome": "failure",
            },
            {
                "timestamp": "2026-12-28T09:02:00Z",
                "event_id": 4624,
                "user": "bob",
                "source_ip": "203.0.113.50",
                "logon_type": 3,
                "outcome": "success",
            },
            {
                "timestamp": "2026-12-28T09:05:00Z",
                "event_id": 4732,
                "user": "bob",
                "target_user": "bob",
                "group": "Domain Admins",
                "action": "add",
            },
        ]

        events = normalizer.normalise_events(data)

        assert len(events) == 4
        assert events[0]["event_type"] == "authentication_failure"
        assert events[2]["event_type"] == "authentication_success"
        assert events[3]["event_type"] == "group_membership_change"
        assert all(e["source_category"] == "auth" for e in events)


class TestRoutingTableOutput:
    """Test routing table output for breach-case events."""

    def test_routing_table_all_sources(self):
        """Test routing decisions for all source categories."""
        router = EventRouter()

        # Create representative events from each source
        events = [
            {"id": 1, "source_category": "email", "event_type": "phishing_detected"},
            {"id": 2, "source_category": "endpoint", "event_type": "malware_detected"},
            {
                "id": 3,
                "source_category": "firewall",
                "event_type": "large_data_transfer",
            },
            {"id": 4, "source_category": "ids", "event_type": "ids_alert"},
            {
                "id": 5,
                "source_category": "auth",
                "event_type": "authentication_failure",
            },
            {"id": 6, "source_category": "cloud", "event_type": "iam_change"},
            {
                "id": 7,
                "source_category": "application",
                "event_type": "git_workflow_trigger",
            },
        ]

        decisions = router.route_events(events)
        counts = router.get_agent_event_counts(decisions)

        # Verify routing table output
        assert len(decisions) == 7

        # Print routing table for inspection
        print("\nRouting Table Output:")
        print("=" * 80)
        for decision in decisions:
            print(
                f"Event {decision.event_id} ({decision.source_category}/{decision.event_type}):"
            )
            print(f"  -> {', '.join(decision.target_agents)}")
            print(f"  Reasoning: {decision.reasoning}")
        print("=" * 80)
        print(f"Agent event counts: {counts}")

        # Verify expected routing
        # Email -> forensic + attack_path + skeptic
        email_decision = next(d for d in decisions if d.event_id == 1)
        assert "forensic" in email_decision.target_agents
        assert "attack_path" in email_decision.target_agents
        assert "skeptic" in email_decision.target_agents

        # Auth -> behavioural + skeptic
        auth_decision = next(d for d in decisions if d.event_id == 5)
        assert "behavioural" in auth_decision.target_agents
        assert "skeptic" in auth_decision.target_agents

    def test_routing_special_event_types(self):
        """Test routing for special event types that override source-based routing."""
        router = EventRouter()

        # Authentication failure from email source (should still go to behavioural)
        event = {
            "id": 1,
            "source_category": "email",
            "event_type": "authentication_failure",
        }
        decision = router.route_event(event)

        # Should include both forensic (from email) and behavioural (from event type)
        assert "forensic" in decision.target_agents
        assert "behavioural" in decision.target_agents


class TestReductionStats:
    """Test reduction stats for breach-case events."""

    def test_reduction_with_breach_case_events(self):
        """Test reduction stats with realistic breach-case event mix."""
        reducer = EventReducer(max_events=10)

        # Create a realistic breach-case event mix
        events = [
            # Auth events (common)
            {
                "id": i,
                "event_type": "authentication_success",
                "timestamp": f"2026-12-28T09:0{i}:00Z",
                "source_category": "auth",
            }
            for i in range(20)
        ]
        events.extend(
            [
                # Rare high-risk events
                {
                    "id": 20,
                    "event_type": "malware_detected",
                    "timestamp": "2026-12-28T09:20:00Z",
                    "source_category": "endpoint",
                    "structured_data": {"process_name": "cobaltstrike.exe"},
                },
                {
                    "id": 21,
                    "event_type": "lateral_movement",
                    "timestamp": "2026-12-28T09:21:00Z",
                    "source_category": "ids",
                    "structured_data": {"dest_ip": "192.168.1.200"},
                },
                {
                    "id": 22,
                    "event_type": "large_data_transfer",
                    "timestamp": "2026-12-28T09:22:00Z",
                    "source_category": "firewall",
                    "structured_data": {"bytes_sent": 500000000},
                },
                # Events with indicators
                {
                    "id": 23,
                    "event_type": "process_start",
                    "timestamp": "2026-12-28T09:23:00Z",
                    "source_category": "endpoint",
                    "structured_data": {"command_line": "powershell -enc SGVsbG8="},
                },
                {
                    "id": 24,
                    "event_type": "process_start",
                    "timestamp": "2026-12-28T09:24:00Z",
                    "source_category": "endpoint",
                    "structured_data": {"command_line": "mimikatz.exe"},
                },
            ]
        )

        result = reducer.reduce(events)

        # Print reduction stats
        print("\nReduction Stats:")
        print("=" * 80)
        print(f"Original count: {result.original_count}")
        print(f"Reduced count: {result.reduced_count}")
        print(f"Omitted count: {len(result.omitted_event_ids)}")
        print(f"\nStats: {json.dumps(result.stats, indent=2)}")
        print(f"\n{result.trace}")
        print("=" * 80)

        # Verify reduction occurred
        assert result.original_count == 25
        assert result.reduced_count == 10
        assert len(result.omitted_event_ids) == 15

        # Verify high-risk events were selected
        assert 20 in result.selected_event_ids  # malware
        assert 21 in result.selected_event_ids  # lateral movement
        assert 22 in result.selected_event_ids  # large transfer

        # Verify stats include source breakdown
        assert "source_category_counts" in result.stats
        assert result.stats["source_category_counts"]["auth"] == 20
        assert result.stats["high_risk_event_count"] >= 3

    def test_reduction_trace_message(self):
        """Test that reduction trace includes 'X events reduced to N' message."""
        reducer = EventReducer(max_events=5)
        events = [
            {"id": i, "event_type": "test", "timestamp": "2026-12-28T10:00:00Z"}
            for i in range(20)
        ]

        result = reducer.reduce(events)

        # Verify trace contains reduction message
        assert "Input: 20 events" in result.trace
        assert "Output: 5 events" in result.trace
        assert "reduced by 15" in result.trace
