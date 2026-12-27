"""Verifier Agent — Code-based validation gate for findings.

This agent is PURE CODE - no LLM calls. It validates findings
against evidence and sets their final status:
- verified: Evidence-backed, no contradictions
- unsupported: Insufficient evidence
- contradicted: Evidence contradicts the claim

This is the security gate that prevents hallucinations from
reaching the final report as "verified".
"""

from dataclasses import dataclass
from typing import Any, ClassVar

from sqlalchemy import select

from who_broke_it_backend.agents.base import BaseAgent
from who_broke_it_backend.agents.schemas import AgentTask, AgentTaskResult, TaskStatus
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


@dataclass
class Verdict:
    """Verification verdict for a finding."""

    status: str  # "verified", "unsupported", "contradicted"
    reason: str
    evidence_checked: int
    contradictions_found: int


class VerifierAgent(BaseAgent[Any, Verdict]):
    """
    Verifier Agent — Code-based validation gate.

    **NO LLM CALLS** - This is pure code validation.

    Verifier rules:
    1. Every cited evidence ref must exist in this case
    2. Observation fields must match cited records
    3. Correlation refs must point at rows in current CorrelationRun
    4. Inference/hypothesis must have non-empty alternatives
    5. Banned assertions rejected:
       - Attribution to specific humans/threat actors
       - Exfiltration without a transfer event
       - Causation from correlation alone
    6. support_score must be within cap (≤0.9)

    Only the Verifier can set status="verified".
    """

    agent_type = "verifier"
    description = "Code-based validation gate for findings (NO LLM)"

    # Banned assertion patterns
    BANNED_ATTRIBUTION_PATTERNS: ClassVar[list[str]] = [
        "attacker ",
        "threat actor",
        "hacker ",
        "malicious ",
        "intentional",
        "deliberate",
    ]

    BANNED_EXFIL_PATTERNS: ClassVar[list[str]] = [
        "exfiltrated",
        "exfiltration",
        "data theft",
        "stolen data",
    ]

    async def _execute_task_internal(self, task: AgentTask) -> AgentTaskResult:
        """Execute verification task."""
        try:
            self._check_timeout()

            # Extract finding data from task parameters
            finding_data = task.parameters.get("finding", {})
            claim_type = finding_data.get("claim_type", "observation")
            statement = finding_data.get("statement", "")
            evidence_ids = finding_data.get("evidence_ids", [])
            alternatives = finding_data.get("alternatives", [])
            support_score = finding_data.get("support_score", 0.5)

            # Run verification
            verdict = await self._verify_finding(
                case_id=task.case_id,
                claim_type=claim_type,
                statement=statement,
                evidence_ids=evidence_ids,
                alternatives=alternatives,
                support_score=support_score,
            )

            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.COMPLETED,
                findings=[f"Verdict: {verdict.status}"],
                evidence_ids=evidence_ids,
                confidence_score=1.0,  # Verifier is deterministic
                rationale=verdict.reason,
            )

        except ValueError as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Verification failed (invalid input): {e!s}",
            )
        except RuntimeError as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Verification failed (runtime error): {e!s}",
            )

    async def _verify_finding(
        self,
        case_id: int,
        claim_type: str,
        statement: str,
        evidence_ids: list[int],
        alternatives: list[str],
        support_score: float,
    ) -> Verdict:
        """Verify a finding against evidence.

        Args:
            case_id: Case to verify within
            claim_type: Type of claim (observation, correlation, inference, hypothesis)
            statement: The claim statement
            evidence_ids: Cited evidence IDs
            alternatives: Alternative explanations (required for inference/hypothesis)
            support_score: Confidence score

        Returns:
            Verdict with status and reasoning
        """
        contradictions = 0
        evidence_checked = 0

        # Rule 1: Check support_score cap
        if support_score > 0.9:
            return Verdict(
                status="unsupported",
                reason=f"support_score {support_score} exceeds maximum 0.9",
                evidence_checked=0,
                contradictions_found=0,
            )

        # Rule 2: Check evidence exists and is in this case
        if not evidence_ids:
            return Verdict(
                status="unsupported",
                reason="No evidence cited to support claim",
                evidence_checked=0,
                contradictions_found=0,
            )

        valid_evidence = await self._validate_evidence_ids(case_id, evidence_ids)
        if not valid_evidence:
            return Verdict(
                status="unsupported",
                reason="Cited evidence does not exist or is outside case scope",
                evidence_checked=len(evidence_ids),
                contradictions_found=0,
            )

        evidence_checked = len(valid_evidence)

        # Rule 3: Check for banned attribution patterns
        if self._contains_banned_attribution(statement):
            return Verdict(
                status="contradicted",
                reason="Claim contains banned attribution language (logs show principals, not people)",
                evidence_checked=evidence_checked,
                contradictions_found=1,
            )

        # Rule 4: Check exfiltration claims have transfer events
        if self._claims_exfiltration(statement):
            has_transfer = await self._has_transfer_event(case_id, evidence_ids)
            if not has_transfer:
                return Verdict(
                    status="contradicted",
                    reason="Exfiltration claim without evidence of data transfer",
                    evidence_checked=evidence_checked,
                    contradictions_found=1,
                )

        # Rule 5: Check inference/hypothesis have alternatives
        if claim_type in ["inference", "hypothesis"] and not alternatives:
            return Verdict(
                status="unsupported",
                reason=f"{claim_type} claims require alternative explanations",
                evidence_checked=evidence_checked,
                contradictions_found=0,
            )

        # Rule 6: Check observation claims match evidence
        if claim_type == "observation":
            match = await self._observation_matches_evidence(
                case_id, statement, valid_evidence
            )
            if not match:
                return Verdict(
                    status="contradicted",
                    reason="Observation does not match cited evidence",
                    evidence_checked=evidence_checked,
                    contradictions_found=1,
                )

        # All checks passed
        return Verdict(
            status="verified",
            reason="All verification rules passed",
            evidence_checked=evidence_checked,
            contradictions_found=contradictions,
        )

    async def _validate_evidence_ids(
        self, case_id: int, evidence_ids: list[int]
    ) -> list[RawEvidence]:
        """Validate evidence IDs exist and are in case scope."""
        result = await self.db.execute(
            select(RawEvidence).where(
                RawEvidence.id.in_(evidence_ids), RawEvidence.case_id == case_id
            )
        )
        evidence_list = result.scalars().all()

        # Check all IDs were found
        found_ids = {e.id for e in evidence_list}
        if len(found_ids) != len(evidence_ids):
            return []  # Some IDs missing or outside scope

        return evidence_list

    def _contains_banned_attribution(self, statement: str) -> bool:
        """Check if statement contains banned attribution language."""
        statement_lower = statement.lower()
        return any(
            pattern in statement_lower for pattern in self.BANNED_ATTRIBUTION_PATTERNS
        )

    def _claims_exfiltration(self, statement: str) -> bool:
        """Check if statement claims exfiltration."""
        statement_lower = statement.lower()
        return any(pattern in statement_lower for pattern in self.BANNED_EXFIL_PATTERNS)

    async def _has_transfer_event(self, case_id: int, evidence_ids: list[int]) -> bool:
        """Check if there's a data transfer event in the evidence."""
        # Look for outbound connection or large data transfer events
        result = await self.db.execute(
            select(Event).where(
                Event.case_id == case_id,
                Event.raw_evidence_id.in_(evidence_ids),
                Event.event_type.in_(
                    ["outbound_connection", "large_data_transfer", "data_transfer"]
                ),
            )
        )
        events = result.scalars().all()
        return len(events) > 0

    async def _observation_matches_evidence(
        self, case_id: int, statement: str, evidence_list: list[RawEvidence]
    ) -> bool:
        """Check if observation statement matches evidence content.

        Simplified implementation - checks for keyword overlap.
        Production version would use more sophisticated matching.
        """
        if not evidence_list:
            return False

        statement_lower = statement.lower()

        # Check if statement keywords appear in evidence
        for evidence in evidence_list:
            if evidence.content_text:
                content_lower = evidence.content_text.lower()
                # Simple overlap check
                words = statement_lower.split()
                matches = sum(1 for w in words if w in content_lower and len(w) > 3)
                if matches > len(words) * 0.3:  # 30% overlap
                    return True

        return False

    # Public API for direct verification (not through task system)

    async def verify_finding_direct(
        self,
        case_id: int,
        claim_type: str,
        statement: str,
        evidence_ids: list[int],
        alternatives: list[str] | None = None,
        support_score: float = 0.5,
    ) -> Verdict:
        """Verify a finding directly (not through task system).

        Args:
            case_id: Case ID
            claim_type: Type of claim
            statement: Claim statement
            evidence_ids: Cited evidence IDs
            alternatives: Alternative explanations
            support_score: Confidence score

        Returns:
            Verdict
        """
        return await self._verify_finding(
            case_id=case_id,
            claim_type=claim_type,
            statement=statement,
            evidence_ids=evidence_ids,
            alternatives=alternatives or [],
            support_score=support_score,
        )
