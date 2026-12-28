"""ATT&CK technique lookup service.

Provides a deterministic mapping from event types to MITRE ATT&CK techniques.
This is a code-based lookup table, not LLM-generated.
"""

from dataclasses import dataclass

# MITRE ATT&CK technique lookup table
# Maps canonical event types to ATT&CK techniques
# Reference: https://attack.mitre.org/techniques/enterprise/

MITRE_ATTACK_TECHNIQUES: dict[str, list[dict]] = {
    # Credential Access
    "authentication_failure": [
        {
            "technique_id": "T1110",
            "name": "Brute Force",
            "tactic": "Credential Access",
            "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.",
        },
    ],
    "authentication_success": [
        {
            "technique_id": "T1078",
            "name": "Valid Accounts",
            "tactic": "Initial Access",
            "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        },
    ],
    # Privilege Escalation
    "privilege_escalation": [
        {
            "technique_id": "T1068",
            "name": "Exploitation for Privilege Escalation",
            "tactic": "Privilege Escalation",
            "description": "Adversaries may exploit software vulnerabilities in an attempt to elevate privileges.",
        },
    ],
    "iam_change": [
        {
            "technique_id": "T1098",
            "name": "Account Manipulation",
            "tactic": "Persistence",
            "description": "Adversaries may manipulate accounts to maintain access to victim systems. Account manipulation may consist of any action that permits adversary to use existing accounts which may include account manipulation done through cloud API.",
        },
    ],
    "security_group_change": [
        {
            "technique_id": "T1098",
            "name": "Account Manipulation",
            "tactic": "Defense Evasion",
            "description": "Adversaries may manipulate security groups to maintain access to victim systems or evade detection.",
        },
    ],
    "role_assumption": [
        {
            "technique_id": "T1078.001",
            "name": "Valid Accounts: Default Accounts",
            "tactic": "Persistence",
            "description": "Adversaries may use default accounts to maintain access or assume roles.",
        },
    ],
    # Initial Access
    "git_workflow_trigger": [
        {
            "technique_id": "T1195",
            "name": "Supply Chain Compromise",
            "tactic": "Initial Access",
            "description": "Adversaries may manipulate supply chains to compromise software or hardware before delivery to victims.",
        },
    ],
    "infrastructure_change": [
        {
            "technique_id": "T1098",
            "name": "Account Manipulation",
            "tactic": "Persistence",
            "description": "Adversaries may manipulate infrastructure to maintain access.",
        },
    ],
    # Exfiltration
    "outbound_connection": [
        {
            "technique_id": "T1048",
            "name": "Exfiltration Over Alternative Protocol",
            "tactic": "Exfiltration",
            "description": "Adversaries may steal data by exfiltrating it over a different protocol than that of the existing command and control channel.",
        },
    ],
    "large_data_transfer": [
        {
            "technique_id": "T1048",
            "name": "Exfiltration Over Alternative Protocol",
            "tactic": "Exfiltration",
            "description": "Large data transfers may indicate exfiltration activity.",
        },
    ],
    "data_transfer": [
        {
            "technique_id": "T1041",
            "name": "Exfiltration Over C2 Channel",
            "tactic": "Exfiltration",
            "description": "Adversaries may steal data by exfiltrating it over an existing command and control channel.",
        },
    ],
    # Collection
    "sensitive_access": [
        {
            "technique_id": "T1078",
            "name": "Valid Accounts",
            "tactic": "Collection",
            "description": "Adversaries may use valid accounts to access and collect sensitive data.",
        },
        {
            "technique_id": "T1005",
            "name": "Data from Local System",
            "tactic": "Collection",
            "description": "Adversaries may gather sensitive data from the local system.",
        },
    ],
    "file_access": [
        {
            "technique_id": "T1005",
            "name": "Data from Local System",
            "tactic": "Collection",
            "description": "Adversaries may gather sensitive data from the local system.",
        },
    ],
    "data_access": [
        {
            "technique_id": "T1005",
            "name": "Data from Local System",
            "tactic": "Collection",
            "description": "Adversaries may gather sensitive data from the local system.",
        },
    ],
    # Discovery
    "api_call": [
        {
            "technique_id": "T1526",
            "name": "Cloud Service Discovery",
            "tactic": "Discovery",
            "description": "Adversaries may attempt to enumerate the cloud services running on a system after gaining access.",
        },
    ],
    "resource_enumeration": [
        {
            "technique_id": "T1526",
            "name": "Cloud Service Discovery",
            "tactic": "Discovery",
            "description": "Adversaries may enumerate cloud resources to understand the environment.",
        },
    ],
    # Execution
    "process_execution": [
        {
            "technique_id": "T1059",
            "name": "Command and Scripting Interpreter",
            "tactic": "Execution",
            "description": "Adversaries may employ command and scripting interpreters to execute commands.",
        },
    ],
    "script_execution": [
        {
            "technique_id": "T1059",
            "name": "Command and Scripting Interpreter",
            "tactic": "Execution",
            "description": "Adversaries may use scripts to execute commands.",
        },
    ],
    # Defense Evasion
    "log_deletion": [
        {
            "technique_id": "T1070",
            "name": "Indicator Removal",
            "tactic": "Defense Evasion",
            "description": "Adversaries may delete or alter log data to hide their activities.",
        },
    ],
    "log_modification": [
        {
            "technique_id": "T1070",
            "name": "Indicator Removal",
            "tactic": "Defense Evasion",
            "description": "Adversaries may modify log data to hide their activities.",
        },
    ],
    # Command and Control
    "c2_communication": [
        {
            "technique_id": "T1071",
            "name": "Application Layer Protocol",
            "tactic": "Command and Control",
            "description": "Adversaries may use application layer protocols to avoid detection.",
        },
    ],
    "dns_query": [
        {
            "technique_id": "T1071.004",
            "name": "Application Layer Protocol: DNS",
            "tactic": "Command and Control",
            "description": "Adversaries may use DNS for command and control.",
        },
    ],
}


@dataclass
class TechniqueMatch:
    """A matched ATT&CK technique with context."""

    technique_id: str
    name: str
    tactic: str
    description: str
    event_type: str
    event_id: int | None = None


class AttackTechniqueService:
    """Service for mapping event types to ATT&CK techniques."""

    @staticmethod
    def get_techniques_for_event_type(event_type: str) -> list[dict]:
        """
        Get ATT&CK techniques for a given event type.

        Args:
            event_type: Canonical event type (e.g., 'authentication_failure')

        Returns:
            List of technique dictionaries with technique_id, name, tactic, description
        """
        return MITRE_ATTACK_TECHNIQUES.get(event_type, [])

    @staticmethod
    def get_all_techniques() -> dict[str, list[dict]]:
        """Get the complete technique mapping."""
        return MITRE_ATTACK_TECHNIQUES.copy()

    @staticmethod
    def get_technique_by_id(technique_id: str) -> dict | None:
        """
        Look up a technique by its ID.

        Args:
            technique_id: MITRE ATT&CK technique ID (e.g., 'T1110')

        Returns:
            Technique dictionary or None if not found
        """
        for techniques in MITRE_ATTACK_TECHNIQUES.values():
            for technique in techniques:
                if technique["technique_id"] == technique_id:
                    return technique
        return None

    @staticmethod
    def get_techniques_by_tactic(tactic: str) -> list[dict]:
        """
        Get all techniques for a given tactic.

        Args:
            tactic: ATT&CK tactic name (e.g., 'Credential Access')

        Returns:
            List of technique dictionaries
        """
        results = []
        for techniques in MITRE_ATTACK_TECHNIQUES.values():
            for technique in techniques:
                if technique["tactic"] == tactic:
                    results.append(technique)
        return results

    @staticmethod
    def map_events_to_techniques(events: list[dict]) -> list[TechniqueMatch]:
        """
        Map a list of events to ATT&CK techniques.

        Args:
            events: List of event dictionaries with 'event_type' and optionally 'event_id'

        Returns:
            List of TechniqueMatch objects
        """
        matches = []
        for event in events:
            event_type = event.get("event_type", "")
            event_id = event.get("event_id")
            techniques = MITRE_ATTACK_TECHNIQUES.get(event_type, [])
            for technique in techniques:
                matches.append(
                    TechniqueMatch(
                        technique_id=technique["technique_id"],
                        name=technique["name"],
                        tactic=technique["tactic"],
                        description=technique["description"],
                        event_type=event_type,
                        event_id=event_id,
                    )
                )
        return matches

    @staticmethod
    def get_attack_narrative(
        techniques: list[TechniqueMatch],
    ) -> str:
        """
        Generate a narrative description of an attack chain from techniques.

        Args:
            techniques: List of TechniqueMatch objects in chronological order

        Returns:
            Narrative string describing the attack progression
        """
        if not techniques:
            return "No ATT&CK techniques mapped."

        narrative_parts = []
        current_tactic = None

        for tech in techniques:
            if tech.tactic != current_tactic:
                if current_tactic is not None:
                    narrative_parts.append(".")
                narrative_parts.append(f"\n{tech.tactic}: ")
                current_tactic = tech.tactic

            narrative_parts.append(
                f"{tech.name} ({tech.technique_id}) via {tech.event_type}"
            )

        if narrative_parts:
            narrative_parts.append(".")

        return "".join(narrative_parts).strip()
