"""Investigation Pipeline — Multi-agent workflow orchestration.

This module orchestrates the multi-agent investigation pipeline:
- Parallel: Behavioural + Forensic analysis
- Sequential: Attack Path reconstruction
- Loop: Skeptic validation (max 2 iterations)
- Verifier: Code-based gate (no LLM) that sets final status

Pipeline flow:
1. Parallel[Behavioural, Forensic] → aggregate findings
2. Attack Path → reconstruct timeline and map techniques
3. Loop[Skeptic] (max 2 iterations) → challenge and refine
4. Verifier (code) → set verified/unsupported/contradicted
"""

from typing import ClassVar

from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent
from who_broke_it_backend.agents.behavioural_agent import BehaviouralAgent
from who_broke_it_backend.agents.forensic_agent import ForensicAgent
from who_broke_it_backend.agents.schemas import AgentTask, AgentType
from who_broke_it_backend.agents.skeptic_agent import SkepticAgent
from who_broke_it_backend.agents.verifier_agent import VerifierAgent

# Tool allowlists per agent (P4-05)
# Each agent can only call tools from its allowlist
TOOL_ALLOWLISTS: ClassVar[dict[str, list[str]]] = {
    "behavioural": [
        "get_user_activity_timeline",
        "get_anomaly_scores",
        "compare_to_baseline",
    ],
    "forensic": [
        "get_evidence_chain",
        "verify_evidence_integrity",
        "extract_technical_indicators",
    ],
    "attack_path": [
        "get_timeline",
        "get_principal_chain",
        "map_to_mitre_technique",
        "find_path_between_events",
    ],
    "skeptic": [
        "get_evidence_for_claim",
        "find_contradictions",
        "generate_alternatives",
    ],
    "verifier": [],  # Verifier has no tools - pure code validation
}


class InvestigationPipeline:
    """Orchestrates the multi-agent investigation pipeline.

    Manages the complete flow:
    1. Run behavioural and forensic analysis in parallel
    2. Run attack path reconstruction
    3. Run skeptic loop (max 2 iterations)
    4. Run verifier on all findings
    """

    def __init__(
        self,
        db_session: AsyncSession,
        case_id: int,
        max_skeptic_iterations: int = 2,
    ):
        """Initialize pipeline.

        Args:
            db_session: Async database session
            case_id: Case to investigate
            max_skeptic_iterations: Max skeptic loop iterations (default 2)
        """
        self.db_session = db_session
        self.case_id = case_id
        self.max_skeptic_iterations = max_skeptic_iterations

        # Initialize agents with db session
        self.behavioural = BehaviouralAgent(db_session)
        self.forensic = ForensicAgent(db_session)
        self.attack_path = AttackPathAgent(db_session)
        self.skeptic = SkepticAgent(db_session)
        self.verifier = VerifierAgent(db_session)

    async def run_investigation(self) -> dict:
        """Run the full investigation pipeline.

        Returns:
            Investigation results with verified findings
        """
        results = {
            "case_id": self.case_id,
            "findings": [],
            "verified_findings": [],
            "unsupported_findings": [],
            "contradicted_findings": [],
            "agent_runs": [],
        }

        # Stage 1: Parallel behavioural and forensic analysis
        behavioural_result = await self._run_behavioural()
        forensic_result = await self._run_forensic()

        results["agent_runs"].extend([behavioural_result, forensic_result])
        results["findings"].extend(behavioural_result.get("findings", []))
        results["findings"].extend(forensic_result.get("findings", []))

        # Stage 2: Attack path reconstruction
        attack_path_result = await self._run_attack_path()
        results["agent_runs"].append(attack_path_result)
        results["findings"].extend(attack_path_result.get("findings", []))

        # Stage 3: Skeptic loop (max 2 iterations)
        skeptic_results = await self._run_skeptic_loop()
        results["agent_runs"].extend(skeptic_results)

        # Stage 4: Verifier gate (validates ALL findings)
        verification_results = await self._run_verifier(results["findings"])
        results["verified_findings"] = verification_results["verified"]
        results["unsupported_findings"] = verification_results["unsupported"]
        results["contradicted_findings"] = verification_results["contradicted"]

        return results

    async def _run_behavioural(self) -> dict:
        """Run behavioural analysis."""
        task = AgentTask(
            task_id="behavioural-1",
            agent_type=AgentType.BEHAVIOURAL,
            case_id=self.case_id,
            description="Analyse user and entity behaviour patterns",
            parameters={
                "analysis_type": "anomaly_detection",
            },
        )
        result = await self.behavioural.execute_task(task)
        return {
            "agent": "behavioural",
            "status": result.status.value,
            "findings": result.findings,
            "evidence_ids": result.evidence_ids,
        }

    async def _run_forensic(self) -> dict:
        """Run forensic analysis."""
        task = AgentTask(
            task_id="forensic-1",
            agent_type=AgentType.FORENSIC,
            case_id=self.case_id,
            description="Examine technical artifacts and validate evidence",
            parameters={
                "analysis_type": "integrity_verification",
            },
        )
        result = await self.forensic.execute_task(task)
        return {
            "agent": "forensic",
            "status": result.status.value,
            "findings": result.findings,
            "evidence_ids": result.evidence_ids,
        }

    async def _run_attack_path(self) -> dict:
        """Run attack path reconstruction."""
        task = AgentTask(
            task_id="attack-path-1",
            agent_type=AgentType.ATTACK_PATH,
            case_id=self.case_id,
            description="Reconstruct attack path and map techniques",
            parameters={
                "analysis_type": "path_reconstruction",
            },
        )
        result = await self.attack_path.execute_task(task)
        return {
            "agent": "attack_path",
            "status": result.status.value,
            "findings": result.findings,
            "evidence_ids": result.evidence_ids,
        }

    async def _run_skeptic_loop(self) -> list[dict]:
        """Run skeptic loop with max iterations."""
        results = []
        iteration = 0

        while iteration < self.max_skeptic_iterations:
            task = AgentTask(
                task_id=f"skeptic-{iteration}",
                agent_type=AgentType.SKEPTIC,
                case_id=self.case_id,
                description=f"Challenge findings (iteration {iteration + 1})",
                parameters={
                    "validation_type": "contradiction_check",
                    "iteration": iteration,
                },
            )
            result = await self.skeptic.execute_task(task)
            results.append(
                {
                    "agent": "skeptic",
                    "iteration": iteration,
                    "status": result.status.value,
                    "findings": result.findings,
                }
            )

            # Exit early if skeptic found no issues
            if not result.findings:
                break

            iteration += 1

        return results

    async def _run_verifier(self, findings: list[str]) -> dict:
        """Run verifier gate on all findings.

        Args:
            findings: List of finding statements to verify

        Returns:
            Dict with verified/unsupported/contradicted lists
        """
        verified = []
        unsupported = []
        contradicted = []

        for i, finding in enumerate(findings):
            # Simplified verification - in production, each finding would have
            # structured data (claim_type, evidence_ids, alternatives, etc.)
            verdict = await self.verifier.verify_finding_direct(
                case_id=self.case_id,
                claim_type="observation",
                statement=finding,
                evidence_ids=[1],  # Placeholder - would come from finding
                alternatives=[],
                support_score=0.5,
            )

            result = {
                "finding": finding,
                "verdict": verdict.status,
                "reason": verdict.reason,
            }

            if verdict.status == "verified":
                verified.append(result)
            elif verdict.status == "unsupported":
                unsupported.append(result)
            else:  # contradicted
                contradicted.append(result)

        return {
            "verified": verified,
            "unsupported": unsupported,
            "contradicted": contradicted,
        }


def build_investigation_pipeline(
    db_session: AsyncSession,
    case_id: int,
    max_skeptic_iterations: int = 2,
) -> InvestigationPipeline:
    """Build the investigation pipeline.

    Args:
        db_session: Async database session
        case_id: Case to investigate
        max_skeptic_iterations: Max skeptic loop iterations

    Returns:
        InvestigationPipeline instance
    """
    return InvestigationPipeline(db_session, case_id, max_skeptic_iterations)


def get_verifier(db_session: AsyncSession) -> VerifierAgent:
    """Get the verifier agent for post-pipeline validation.

    Args:
        db_session: Async database session

    Returns:
        VerifierAgent instance
    """
    return VerifierAgent(db_session)


class PipelineOrchestrator:
    """Orchestrates the full investigation pipeline with verifier gate.

    This class manages the complete flow:
    1. Run the pipeline
    2. Collect all findings from agent runs
    3. Run verifier on each finding
    4. Return final report with verified/unsupported/contradicted status
    """

    def __init__(
        self,
        db_session: AsyncSession,
        case_id: int,
        max_skeptic_iterations: int = 2,
    ):
        """Initialize orchestrator.

        Args:
            db_session: Async database session
            case_id: Case to investigate
            max_skeptic_iterations: Max skeptic loop iterations
        """
        self.db_session = db_session
        self.case_id = case_id
        self.max_skeptic_iterations = max_skeptic_iterations
        self.pipeline = build_investigation_pipeline(
            db_session, case_id, max_skeptic_iterations
        )

    async def run_investigation(self) -> dict:
        """Run the full investigation pipeline.

        Returns:
            Investigation results with verified findings
        """
        return await self.pipeline.run_investigation()
