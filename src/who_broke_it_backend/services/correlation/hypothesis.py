"""
Hypothesis generation service.

Generates evidence-backed hypothesis skeletons with alternative explanations.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import ClassVar

from who_broke_it_backend.models.event_correlation import EventCorrelation


@dataclass
class Hypothesis:
    """
    Evidence-backed hypothesis.

    Follows AGENTS.md epistemic discipline:
    - Uses "may have been", "potential", "consistent with" language
    - Never asserts attribution without evidence
    - Includes alternative explanations
    - Confidence capped at 0.9
    """

    hypothesis_text: str
    supporting_evidence_ids: list[int] = field(default_factory=list)
    contradicting_evidence_ids: list[int] = field(default_factory=list)
    alternative_explanations: list[str] = field(default_factory=list)
    confidence_score: float = 0.5  # Capped at 0.9 per AGENTS.md
    recommended_investigations: list[str] = field(default_factory=list)
    rule_id: str | None = None
    mitre_attack: list[str] = field(default_factory=list)
    created_at: datetime | None = None


class HypothesisService:
    """
    Hypothesis generation service.

    Generates structured hypothesis skeletons based on
    detected sequences and correlations.
    """

    # Hypothesis templates based on detected patterns
    HYPOTHESIS_TEMPLATES: ClassVar[dict] = {
        "CORR-001": {
            "hypothesis": "Potential compromised credentials detected - multiple authentication failures followed by successful login may indicate credential guessing or brute force attack",
            "alternatives": [
                "User may have forgotten password and successfully remembered after multiple attempts",
                "MFA fatigue attack followed by accidental approval",
                "Legitimate user accessing from new device/location",
            ],
            "investigations": [
                "Verify IP geolocation of successful login",
                "Check if user reported password issues",
                "Review MFA logs for push fatigue patterns",
                "Compare login time to user's typical pattern",
            ],
        },
        "CORR-002": {
            "hypothesis": "Potential account takeover detected - authentication followed by privilege escalation and resource modification is consistent with compromised account abuse",
            "alternatives": [
                "Legitimate administrator performing planned maintenance",
                "Automated script or CI/CD pipeline execution",
                "User following documented escalation procedure",
            ],
            "investigations": [
                "Verify if change was part of approved change request",
                "Check if user has admin role in typical work hours",
                "Review approval workflow for privilege escalation",
                "Compare resource changes to documented baseline",
            ],
        },
        "CORR-003": {
            "hypothesis": "Potential unauthorized access from unusual source - external IP authentication followed by sensitive data access may indicate credential compromise",
            "alternatives": [
                "Legitimate remote work from new location",
                "User traveling or working from different office",
                "VPN connection from expected user",
            ],
            "investigations": [
                "Verify IP against known VPN ranges",
                "Check user travel requests or remote work approval",
                "Review historical login locations for this user",
                "Correlate with badge access or physical presence",
            ],
        },
        "CORR-004": {
            "hypothesis": "Potential data exfiltration path detected - IAM changes followed by network security modifications and outbound connections is consistent with preparation for data exfiltration",
            "alternatives": [
                "Legitimate infrastructure expansion or migration",
                "DevOps team deploying new services",
                "Security team testing network controls",
            ],
            "investigations": [
                "Review change approval tickets",
                "Verify destination IP reputation",
                "Check data volume transferred",
                "Correlate with business projects or initiatives",
            ],
        },
        "CORR-005": {
            "hypothesis": "Potential supply chain compromise detected - git workflow trigger followed by infrastructure changes may indicate CI/CD pipeline abuse",
            "alternatives": [
                "Legitimate deployment via CI/CD",
                "Automated infrastructure updates",
                "Developer testing changes in staging",
            ],
            "investigations": [
                "Review git commit author and approval chain",
                "Check if workflow was triggered from expected branch",
                "Verify infrastructure changes match pull request",
                "Audit recent changes to workflow definitions",
            ],
        },
        "CORR-006": {
            "hypothesis": "Potential credential spraying attack detected - multiple authentication failures from different IPs targeting same account is consistent with distributed brute force",
            "alternatives": [
                "User attempting login from multiple devices",
                "Saved credentials being retried across services",
                "Legitimate password reset attempts",
            ],
            "investigations": [
                "Check if IPs are from same geographic region",
                "Verify user agent strings for consistency",
                "Review account lockout policies",
                "Check for password spray against other accounts",
            ],
        },
        "CORR-007": {
            "hypothesis": "Potential insider threat or data exfiltration detected - privilege grant followed by large data transfer may indicate unauthorized data access",
            "alternatives": [
                "Legitimate data backup or migration",
                "Approved data export for analysis",
                "Automated reporting or sync process",
            ],
            "investigations": [
                "Review privilege grant approval",
                "Check data destination and classification",
                "Verify business justification for transfer",
                "Compare transfer size to user's typical pattern",
            ],
        },
    }

    def generate_hypothesis(
        self,
        rule_id: str,
        supporting_evidence_ids: list[int],
        contradicting_evidence_ids: list[int] | None = None,
        confidence_score: float | None = None,
        mitre_attack: list[str] | None = None,
    ) -> Hypothesis:
        """
        Generate hypothesis from detected pattern.

        Args:
            rule_id: Rule ID that triggered hypothesis
            supporting_evidence_ids: Evidence supporting hypothesis
            contradicting_evidence_ids: Evidence contradicting hypothesis
            confidence_score: Confidence (capped at 0.9)
            mitre_attack: MITRE ATT&CK technique IDs

        Returns:
            Hypothesis object
        """
        template = self.HYPOTHESIS_TEMPLATES.get(
            rule_id,
            {
                "hypothesis": "Suspicious pattern detected requiring investigation",
                "alternatives": [
                    "Benign explanation possible",
                    "Further investigation needed",
                ],
                "investigations": [
                    "Review supporting evidence",
                    "Interview relevant personnel",
                ],
            },
        )

        # Cap confidence at 0.9 per AGENTS.md
        if confidence_score is None:
            confidence_score = 0.7  # Default
        confidence_score = min(0.9, confidence_score)

        return Hypothesis(
            hypothesis_text=template["hypothesis"],
            supporting_evidence_ids=supporting_evidence_ids,
            contradicting_evidence_ids=contradicting_evidence_ids or [],
            alternative_explanations=template["alternatives"],
            confidence_score=confidence_score,
            recommended_investigations=template["investigations"],
            rule_id=rule_id,
            mitre_attack=mitre_attack or [],
            created_at=datetime.now(UTC),
        )

    def generate_hypotheses_from_sequences(
        self,
        detected_sequences: list,
    ) -> list[Hypothesis]:
        """
        Generate hypotheses from detected sequences.

        Args:
            detected_sequences: List of DetectedSequence objects

        Returns:
            List of Hypothesis objects
        """
        hypotheses = []

        for sequence in detected_sequences:
            # Collect evidence IDs from events
            # (In real implementation, would fetch from database)

            hypothesis = self.generate_hypothesis(
                rule_id=sequence.rule_id,
                supporting_evidence_ids=sequence.event_ids,  # Simplified
                confidence_score=sequence.confidence,
                mitre_attack=sequence.mitre_attack,
            )
            hypotheses.append(hypothesis)

        return hypotheses

    def generate_hypotheses_from_correlations(
        self,
        correlations: list[EventCorrelation],
    ) -> list[Hypothesis]:
        """
        Generate hypotheses from event correlations.

        Args:
            correlations: List of EventCorrelation objects

        Returns:
            List of Hypothesis objects
        """
        hypotheses = []

        # Group correlations by rule
        rule_correlations = {}
        for corr in correlations:
            if corr.rule_id:
                if corr.rule_id not in rule_correlations:
                    rule_correlations[corr.rule_id] = []
                rule_correlations[corr.rule_id].append(corr)

        # Generate hypothesis for each rule group
        for rule_id, corrs in rule_correlations.items():
            evidence_ids = []
            for corr in corrs:
                evidence_ids.append(corr.event_id_1)
                evidence_ids.append(corr.event_id_2)

            # Calculate average confidence
            avg_confidence = sum(c.correlation_strength or 0.5 for c in corrs) / len(
                corrs
            )

            hypothesis = self.generate_hypothesis(
                rule_id=rule_id,
                supporting_evidence_ids=list(set(evidence_ids)),
                confidence_score=avg_confidence,
            )
            hypotheses.append(hypothesis)

        return hypotheses
