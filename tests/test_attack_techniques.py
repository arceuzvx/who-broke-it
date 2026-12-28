"""Tests for ATT&CK techniques service (Workstream C)."""

import pytest

from who_broke_it_backend.services.attack_techniques import (
    AttackTechniqueService,
    MITRE_ATTACK_TECHNIQUES,
    TechniqueMatch,
)


class TestAttackTechniqueService:
    """Test ATT&CK technique lookup service."""

    def test_get_techniques_for_authentication_failure(self):
        """Test getting techniques for authentication failure."""
        techniques = AttackTechniqueService.get_techniques_for_event_type(
            "authentication_failure"
        )

        assert len(techniques) > 0
        assert techniques[0]["technique_id"] == "T1110"
        assert techniques[0]["name"] == "Brute Force"
        assert techniques[0]["tactic"] == "Credential Access"

    def test_get_techniques_for_authentication_success(self):
        """Test getting techniques for authentication success."""
        techniques = AttackTechniqueService.get_techniques_for_event_type(
            "authentication_success"
        )

        assert len(techniques) > 0
        assert techniques[0]["technique_id"] == "T1078"
        assert techniques[0]["name"] == "Valid Accounts"

    def test_get_techniques_for_privilege_escalation(self):
        """Test getting techniques for privilege escalation."""
        techniques = AttackTechniqueService.get_techniques_for_event_type(
            "privilege_escalation"
        )

        assert len(techniques) > 0
        assert techniques[0]["technique_id"] == "T1068"

    def test_get_techniques_for_exfiltration(self):
        """Test getting techniques for exfiltration events."""
        techniques = AttackTechniqueService.get_techniques_for_event_type(
            "large_data_transfer"
        )

        assert len(techniques) > 0
        assert techniques[0]["technique_id"] == "T1048"
        assert techniques[0]["tactic"] == "Exfiltration"

    def test_get_techniques_for_unknown_event_type(self):
        """Test getting techniques for unknown event type."""
        techniques = AttackTechniqueService.get_techniques_for_event_type(
            "unknown_event_type"
        )

        assert techniques == []

    def test_get_all_techniques(self):
        """Test getting all techniques."""
        all_techniques = AttackTechniqueService.get_all_techniques()

        assert isinstance(all_techniques, dict)
        assert len(all_techniques) > 0
        assert "authentication_failure" in all_techniques

    def test_get_technique_by_id(self):
        """Test looking up technique by ID."""
        technique = AttackTechniqueService.get_technique_by_id("T1110")

        assert technique is not None
        assert technique["technique_id"] == "T1110"
        assert technique["name"] == "Brute Force"

    def test_get_technique_by_id_not_found(self):
        """Test looking up nonexistent technique."""
        technique = AttackTechniqueService.get_technique_by_id("T9999")

        assert technique is None

    def test_get_techniques_by_tactic(self):
        """Test getting techniques by tactic."""
        techniques = AttackTechniqueService.get_techniques_by_tactic(
            "Credential Access"
        )

        assert len(techniques) > 0
        for technique in techniques:
            assert technique["tactic"] == "Credential Access"

    def test_map_events_to_techniques(self):
        """Test mapping multiple events to techniques."""
        events = [
            {"event_type": "authentication_failure", "event_id": 1},
            {"event_type": "authentication_success", "event_id": 2},
            {"event_type": "sensitive_access", "event_id": 3},
        ]

        matches = AttackTechniqueService.map_events_to_techniques(events)

        assert len(matches) > 0
        assert all(isinstance(m, TechniqueMatch) for m in matches)

        # Check first match
        first_match = matches[0]
        assert first_match.technique_id == "T1110"
        assert first_match.event_id == 1

    def test_get_attack_narrative(self):
        """Test generating attack narrative."""
        events = [
            {"event_type": "authentication_failure", "event_id": 1},
            {"event_type": "authentication_success", "event_id": 2},
            {"event_type": "sensitive_access", "event_id": 3},
        ]

        matches = AttackTechniqueService.map_events_to_techniques(events)
        narrative = AttackTechniqueService.get_attack_narrative(matches)

        assert isinstance(narrative, str)
        assert len(narrative) > 0
        # Should mention tactics
        assert "Credential Access" in narrative or "Initial Access" in narrative

    def test_get_attack_narrative_empty(self):
        """Test generating narrative with no techniques."""
        narrative = AttackTechniqueService.get_attack_narrative([])

        assert narrative == "No ATT&CK techniques mapped."

    def test_mitre_mapping_has_required_fields(self):
        """Test that MITRE mapping has required fields."""
        for event_type, techniques in MITRE_ATTACK_TECHNIQUES.items():
            for technique in techniques:
                assert "technique_id" in technique
                assert "name" in technique
                assert "tactic" in technique
                assert "description" in technique

                # Technique ID should be in T#### format
                assert technique["technique_id"].startswith("T")
                assert len(technique["technique_id"]) >= 5

    def test_all_techniques_have_valid_ids(self):
        """Test that all technique IDs are valid MITRE format."""
        import re

        pattern = re.compile(r"^T\d{4}(\.\d{3})?$")

        for techniques in MITRE_ATTACK_TECHNIQUES.values():
            for technique in techniques:
                assert pattern.match(technique["technique_id"])


class TestTechniqueCoverage:
    """Test coverage of event types in ATT&CK mapping."""

    def test_common_event_types_covered(self):
        """Test that common event types have technique mappings."""
        common_types = [
            "authentication_failure",
            "authentication_success",
            "privilege_escalation",
            "iam_change",
            "sensitive_access",
            "large_data_transfer",
        ]

        for event_type in common_types:
            assert event_type in MITRE_ATTACK_TECHNIQUES
            techniques = MITRE_ATTACK_TECHNIQUES[event_type]
            assert len(techniques) > 0

    def test_tactics_covered(self):
        """Test that major tactics are covered."""
        all_techniques = AttackTechniqueService.get_all_techniques()

        tactics_found = set()
        for techniques in all_techniques.values():
            for technique in techniques:
                tactics_found.add(technique["tactic"])

        # Should cover major attack phases
        expected_tactics = {
            "Initial Access",
            "Credential Access",
            "Privilege Escalation",
            "Exfiltration",
            "Collection",
        }

        for tactic in expected_tactics:
            assert tactic in tactics_found, f"Missing tactic: {tactic}"
