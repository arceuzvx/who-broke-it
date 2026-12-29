"""Tests for new normalizers (email, endpoint, firewall, IDS, auth)."""

from who_broke_it_backend.services.evidence.normalizers import (
    AuthADNormalizer,
    EmailGatewayNormalizer,
    EndpointEDRNormalizer,
    FirewallNormalizer,
    IDSNormalizer,
)


class TestEmailGatewayNormalizer:
    """Tests for EmailGatewayNormalizer."""

    def test_normalise_email_received(self):
        """Test normalisation of delivered email."""
        normalizer = EmailGatewayNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "sender": "alice@example.com",
            "recipient": "bob@company.com",
            "subject": "Meeting Notes",
            "action": "delivered",
            "verdict": "clean",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "email_received"
        assert events[0]["source_category"] == "email"
        assert events[0]["timestamp"] == "2026-12-28T10:00:00Z"
        assert "alice@example.com" in events[0]["summary"]

    def test_normalise_phishing_detected(self):
        """Test normalisation of phishing email."""
        normalizer = EmailGatewayNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "sender": "attacker@evil.com",
            "recipient": "victim@company.com",
            "subject": "Urgent: Reset Your Password",
            "action": "blocked",
            "verdict": "phishing",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "phishing_detected"
        assert events[0]["source_category"] == "email"

    def test_normalise_attachment_opened(self):
        """Test normalisation of attachment open event."""
        normalizer = EmailGatewayNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "sender": "alice@example.com",
            "recipient": "bob@company.com",
            "event_type": "attachment_opened",
            "attachment": {"filename": "invoice.pdf", "sha256": "abc123"},
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "attachment_opened"
        entities = events[0]["entities"]
        assert any(
            e["entity_type"] == "file" and e["name"] == "invoice.pdf" for e in entities
        )
        assert any(
            e["entity_type"] == "file_hash" and e["name"] == "abc123" for e in entities
        )

    def test_extract_email_entities(self):
        """Test entity extraction from email events."""
        normalizer = EmailGatewayNormalizer()
        data = {
            "sender": "alice@example.com",
            "recipient": "bob@company.com",
            "source_ip": "192.168.1.100",
            "attachment": {"filename": "doc.pdf"},
            "url": "http://malicious.com",
        }

        entities = normalizer.extract_entities(data)

        assert len(entities) >= 4
        entity_types = {e["entity_type"] for e in entities}
        assert "email_address" in entity_types
        assert "ip_address" in entity_types
        assert "file" in entity_types
        assert "url" in entity_types


class TestEndpointEDRNormalizer:
    """Tests for EndpointEDRNormalizer."""

    def test_normalise_process_start(self):
        """Test normalisation of process start event."""
        normalizer = EndpointEDRNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "process",
            "action": "start",
            "process_name": "powershell.exe",
            "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "user": "bob",
            "hostname": "WORKSTATION-01",
            "command_line": "powershell -enc SGVsbG8gV29ybGQ=",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "process_start"
        assert events[0]["source_category"] == "endpoint"
        assert "powershell.exe" in events[0]["summary"]

    def test_normalise_malware_detected(self):
        """Test normalisation of malware detection."""
        normalizer = EndpointEDRNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "malware_detection",
            "severity": "critical",
            "process_name": "malware.exe",
            "user": "bob",
            "hostname": "WORKSTATION-01",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "malware_detected"
        assert events[0]["source_category"] == "endpoint"

    def test_normalise_file_created(self):
        """Test normalisation of file creation event."""
        normalizer = EndpointEDRNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "file",
            "action": "create",
            "file_path": "C:\\Users\\bob\\Downloads\\suspicious.exe",
            "user": "bob",
            "hostname": "WORKSTATION-01",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "file_created"

    def test_extract_endpoint_entities(self):
        """Test entity extraction from EDR events."""
        normalizer = EndpointEDRNormalizer()
        data = {
            "user": "bob",
            "hostname": "WORKSTATION-01",
            "process_name": "cmd.exe",
            "parent_process_name": "explorer.exe",
            "file_path": "C:\\temp\\script.bat",
        }

        entities = normalizer.extract_entities(data)

        assert len(entities) >= 4
        entity_types = {e["entity_type"] for e in entities}
        assert "user" in entity_types
        assert "host" in entity_types
        assert "process" in entity_types
        assert "file" in entity_types


class TestFirewallNormalizer:
    """Tests for FirewallNormalizer."""

    def test_normalise_json_firewall_event(self):
        """Test normalisation of JSON firewall event."""
        normalizer = FirewallNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "src": "192.168.1.100",
            "dst": "8.8.8.8",
            "dst_port": 443,
            "action": "allow",
            "protocol": "TCP",
            "device_vendor": "Palo Alto Networks",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "outbound_connection"
        assert events[0]["source_category"] == "firewall"
        assert "192.168.1.100" in events[0]["summary"]

    def test_parse_cef_format(self):
        """Test parsing of CEF format logs."""
        normalizer = FirewallNormalizer()
        # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        # Proper CEF format with 8 pipe-separated fields before extension
        cef_line = "CEF:0|Palo Alto Networks|PAN-OS|10.0|100|Threat Detected|5|src=192.168.1.100 dst=8.8.8.8"

        parsed = normalizer._parse_syslog(cef_line)

        assert parsed is not None
        assert parsed["device_vendor"] == "Palo Alto Networks"
        assert parsed["device_product"] == "PAN-OS"
        assert parsed["device_version"] == "10.0"
        assert parsed["src"] == "192.168.1.100"
        assert parsed["dst"] == "8.8.8.8"

    def test_parse_key_value_format(self):
        """Test parsing of key=value format logs."""
        normalizer = FirewallNormalizer()
        kv_line = "src=10.0.0.1 dst=10.0.0.2 dst_port=443 action=deny"

        parsed = normalizer._parse_syslog(kv_line)

        assert parsed is not None
        assert parsed["src"] == "10.0.0.1"
        assert parsed["dst"] == "10.0.0.2"
        assert parsed["dst_port"] == "443"

    def test_extract_firewall_entities(self):
        """Test entity extraction from firewall events."""
        normalizer = FirewallNormalizer()
        data = {
            "src": "192.168.1.100",
            "dst": "8.8.8.8",
            "src_port": 54321,
            "dst_port": 443,
            "protocol": "TCP",
        }

        entities = normalizer.extract_entities(data)

        assert len(entities) >= 4
        entity_types = {e["entity_type"] for e in entities}
        assert "ip_address" in entity_types
        assert "port" in entity_types
        assert "protocol" in entity_types


class TestIDSNormalizer:
    """Tests for IDSNormalizer."""

    def test_normalise_suricata_alert(self):
        """Test normalisation of Suricata alert."""
        normalizer = IDSNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.168.1.100",
            "dest_ip": "10.0.0.1",
            "src_port": 54321,
            "dest_port": 445,
            "proto": "TCP",
            "alert": {
                "signature": "ET ATTACK_RESPONSE SMB2 NT Create AndX Request For an Executable File",
                "category": "Potentially Bad Traffic",
                "severity": 2,
            },
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "ids_alert"
        assert events[0]["source_category"] == "ids"
        assert "SMB2" in events[0]["summary"]

    def test_normalise_malware_signature(self):
        """Suricata alerts canonicalise to ids_alert; semantics stay in payload.

        Contract change (status.md D-03, 2026-12-29): classifying by
        signature substrings misfired on Emerging Threats rule-family names
        ("ET POLICY ..." is a name prefix, not a policy violation), which
        split the demo's attack alerts across event types and broke
        sequence matching. All Suricata alerts are now ids_alert; the
        signature/category stay in structured_data and the summary.
        """
        normalizer = IDSNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.168.1.100",
            "dest_ip": "10.0.0.1",
            "alert": {
                "signature": "ET MALWARE Trojan Generic",
                "category": "A Network Trojan was detected",
                "severity": 1,
            },
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "ids_alert"
        # The specificity is preserved in the payload, not lost.
        assert "Trojan" in events[0]["structured_data"]["alert"]["signature"]
        assert "MALWARE" in events[0]["summary"] or "Trojan" in events[0]["summary"]

    def test_normalise_lateral_movement(self):
        """Lateral-movement alerts are ids_alert with semantics in payload."""
        normalizer = IDSNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.168.1.100",
            "dest_ip": "192.168.1.200",
            "alert": {
                "signature": "ET POLICY Possible Lateral Movement SMB",
                "category": "Potentially Bad Traffic",
                "severity": 2,
            },
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "ids_alert"
        assert "Lateral Movement" in events[0]["structured_data"]["alert"]["signature"]

    def test_extract_ids_entities(self):
        """Test entity extraction from IDS events."""
        normalizer = IDSNormalizer()
        data = {
            "src_ip": "192.168.1.100",
            "dest_ip": "10.0.0.1",
            "src_port": 54321,
            "dest_port": 445,
            "proto": "TCP",
            "alert": {"signature": "Test Alert"},
        }

        entities = normalizer.extract_entities(data)

        assert len(entities) >= 4
        entity_types = {e["entity_type"] for e in entities}
        assert "ip_address" in entity_types
        assert "port" in entity_types
        assert "protocol" in entity_types
        assert "signature" in entity_types


class TestAuthADNormalizer:
    """Tests for AuthADNormalizer."""

    def test_normalise_windows_logon_success(self):
        """Test normalisation of successful Windows logon."""
        normalizer = AuthADNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_id": 4624,
            "user": "bob",
            "source_ip": "192.168.1.100",
            "logon_type": 3,
            "outcome": "success",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "authentication_success"
        assert events[0]["source_category"] == "auth"

    def test_normalise_windows_logon_failure(self):
        """Test normalisation of failed Windows logon."""
        normalizer = AuthADNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_id": 4625,
            "user": "bob",
            "source_ip": "192.168.1.100",
            "outcome": "failure",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "authentication_failure"

    def test_normalise_account_created(self):
        """Test normalisation of account creation."""
        normalizer = AuthADNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_id": 4720,
            "user": "admin",
            "target_user": "new_user",
            "action": "create",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "account_created"

    def test_normalise_group_membership_change(self):
        """Test normalisation of group membership change."""
        normalizer = AuthADNormalizer()
        data = {
            "timestamp": "2026-12-28T10:00:00Z",
            "event_id": 4732,
            "user": "admin",
            "target_user": "bob",
            "group": "Domain Admins",
            "action": "add",
        }

        events = normalizer.normalise_events(data)

        assert len(events) == 1
        assert events[0]["event_type"] == "group_membership_change"

    def test_extract_auth_entities(self):
        """Test entity extraction from auth events."""
        normalizer = AuthADNormalizer()
        data = {
            "user": "bob",
            "target_user": "admin",
            "source_ip": "192.168.1.100",
            "group": "Domain Admins",
            "domain": "CORP",
        }

        entities = normalizer.extract_entities(data)

        assert len(entities) >= 3
        entity_types = {e["entity_type"] for e in entities}
        assert "user" in entity_types
        assert "ip_address" in entity_types
        assert "group" in entity_types
