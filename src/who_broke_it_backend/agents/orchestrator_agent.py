"""Orchestrator Agent — Coordinates multi-agent investigation workflows."""

from datetime import UTC, datetime
from typing import Any

from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent
from who_broke_it_backend.agents.base import BaseAgent
from who_broke_it_backend.agents.behavioural_agent import BehaviouralAgent
from who_broke_it_backend.agents.forensic_agent import ForensicAgent
from who_broke_it_backend.agents.schemas import (
    AgentTask,
    AgentTaskResult,
    InvestigationState,
    TaskStatus,
)
from who_broke_it_backend.agents.skeptic_agent import SkepticAgent
from who_broke_it_backend.models.case import Case


class OrchestratorAgent(BaseAgent[Any, InvestigationState]):
    """
    Orchestrator Agent — Coordinates specialist agents.

    **Not an investigator itself** — coordinates work distribution,
    manages investigation state, and aggregates findings.

    Responsibilities:
    - Assign tasks to specialist agents
    - Aggregate findings from all agents
    - Manage investigation state
    - Coordinate skeptic validation
    - Track overall progress

    Tools:
    - assign_task()
    - aggregate_findings()
    - manage_investigation_state()
    """

    agent_type = "orchestrator"
    description = "Coordinates work distribution, manages investigation state"

    def __init__(
        self, db_session: Any, timeout_seconds: int = 300, max_iterations: int = 10
    ):
        """Initialize orchestrator with specialist agents."""
        super().__init__(db_session, timeout_seconds, max_iterations)

        # Initialize specialist agents
        self.behavioural_agent = BehaviouralAgent(
            db_session, timeout_seconds, max_iterations
        )
        self.forensic_agent = ForensicAgent(db_session, timeout_seconds, max_iterations)
        self.attack_path_agent = AttackPathAgent(
            db_session, timeout_seconds, max_iterations
        )
        self.skeptic_agent = SkepticAgent(db_session, timeout_seconds, max_iterations)

        # Agent registry
        self._agents = {
            "behavioural": self.behavioural_agent,
            "forensic": self.forensic_agent,
            "attack_path": self.attack_path_agent,
            "skeptic": self.skeptic_agent,
        }

    async def _execute_task_internal(self, task: AgentTask) -> AgentTaskResult:
        """Execute orchestration task."""
        try:
            self._check_timeout()

            # Verify case exists
            case = await self.db.get(Case, task.case_id)
            if not case:
                return AgentTaskResult(
                    task_id=task.task_id,
                    agent_type=self.agent_type,
                    status=TaskStatus.FAILED,
                    error_message=f"Case {task.case_id} not found",
                )

            # Initialize investigation state
            state = InvestigationState(
                case_id=task.case_id,
                status="in_progress",
                started_at=datetime.now(UTC),
            )

            # Execute task based on description
            if "investigate" in task.description.lower():
                await self._run_full_investigation(state, task.parameters)
            elif "validate" in task.description.lower():
                await self._run_validation(state, task.parameters)
            else:
                await self._run_targeted_analysis(state, task.parameters)

            # Update state
            state.completed_at = datetime.now(UTC)
            state.status = "completed"

            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.COMPLETED,
                findings=state.aggregated_findings,
                evidence_ids=self._extract_all_evidence_ids(state),
                confidence_score=self._calculate_overall_confidence(state),
                rationale=f"Coordinated investigation with {len(state.completed_tasks)} agent tasks",
            )

        except (ValueError, KeyError, TypeError) as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Invalid input: {e!s}",
            )
        except Exception as e:  # noqa: BLE001 - Catch-all for unexpected agent errors
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=self.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Unexpected error: {e!s}",
            )

    async def _run_full_investigation(
        self,
        state: InvestigationState,
        parameters: dict,
    ) -> InvestigationState:
        """Run full multi-agent investigation."""
        case_id = parameters.get("case_id", state.case_id)

        # Phase 1: Behavioural analysis
        behavioural_task = AgentTask(
            task_id=f"{state.case_id}-behavioural-1",
            agent_type="behavioural",
            case_id=case_id,
            description="Analyse entity behaviour patterns",
            parameters={
                "case_id": case_id,
                "analysis_type": "anomaly_detection",
            },
        )
        behavioural_result = await self.behavioural_agent.execute_task(behavioural_task)
        state.completed_tasks.append(behavioural_result)
        if behavioural_result.findings:
            state.aggregated_findings.extend(behavioural_result.findings)

        # Phase 2: Forensic analysis
        forensic_task = AgentTask(
            task_id=f"{state.case_id}-forensic-1",
            agent_type="forensic",
            case_id=case_id,
            description="Verify evidence integrity",
            parameters={
                "case_id": case_id,
                "analysis_type": "integrity_verification",
            },
        )
        forensic_result = await self.forensic_agent.execute_task(forensic_task)
        state.completed_tasks.append(forensic_result)
        if forensic_result.findings:
            state.aggregated_findings.extend(forensic_result.findings)

        # Phase 3: Attack path analysis
        attack_path_task = AgentTask(
            task_id=f"{state.case_id}-attack_path-1",
            agent_type="attack_path",
            case_id=case_id,
            description="Reconstruct attack paths",
            parameters={
                "case_id": case_id,
                "analysis_type": "path_reconstruction",
            },
        )
        attack_path_result = await self.attack_path_agent.execute_task(attack_path_task)
        state.completed_tasks.append(attack_path_result)
        if attack_path_result.findings:
            state.aggregated_findings.extend(attack_path_result.findings)

        # Phase 4: Skeptic validation
        if state.aggregated_findings:
            skeptic_task = AgentTask(
                task_id=f"{state.case_id}-skeptic-1",
                agent_type="skeptic",
                case_id=case_id,
                description="Validate findings",
                parameters={
                    "case_id": case_id,
                    "claim": state.aggregated_findings[0],
                    "supporting_evidence_ids": self._extract_all_evidence_ids(state),
                    "validation_type": "contradiction_search",
                },
            )
            skeptic_result = await self.skeptic_agent.execute_task(skeptic_task)
            state.completed_tasks.append(skeptic_result)
            if skeptic_result.findings:
                state.aggregated_findings.extend(skeptic_result.findings)

        return state

    async def _run_validation(
        self,
        state: InvestigationState,
        parameters: dict,
    ) -> InvestigationState:
        """Run validation-focused investigation."""
        case_id = parameters.get("case_id", state.case_id)
        claim = parameters.get("claim", "Claim under review")
        evidence_ids = parameters.get("evidence_ids", [])

        # Run skeptic validation
        skeptic_task = AgentTask(
            task_id=f"{state.case_id}-skeptic-validation",
            agent_type="skeptic",
            case_id=case_id,
            description="Validate claim",
            parameters={
                "case_id": case_id,
                "claim": claim,
                "supporting_evidence_ids": evidence_ids,
                "validation_type": "contradiction_search",
            },
        )
        skeptic_result = await self.skeptic_agent.execute_task(skeptic_task)
        state.completed_tasks.append(skeptic_result)
        state.aggregated_findings.extend(skeptic_result.findings)

        return state

    async def _run_targeted_analysis(
        self,
        state: InvestigationState,
        parameters: dict,
    ) -> InvestigationState:
        """Run targeted analysis based on parameters."""
        case_id = parameters.get("case_id", state.case_id)
        agent_type = parameters.get("agent_type", "behavioural")
        analysis_params = parameters.get("analysis_params", {})

        if agent_type in self._agents:
            agent = self._agents[agent_type]
            task = AgentTask(
                task_id=f"{state.case_id}-{agent_type}-targeted",
                agent_type=agent_type,  # type: ignore[arg-type]
                case_id=case_id,
                description=f"Targeted {agent_type} analysis",
                parameters={"case_id": case_id, **analysis_params},
            )
            result = await agent.execute_task(task)
            state.completed_tasks.append(result)
            state.aggregated_findings.extend(result.findings)

        return state

    def _extract_all_evidence_ids(self, state: InvestigationState) -> list[int]:
        """Extract all unique evidence IDs from task results."""
        evidence_ids = set()
        for task_result in state.completed_tasks:
            evidence_ids.update(task_result.evidence_ids)
        return list(evidence_ids)

    def _calculate_overall_confidence(self, state: InvestigationState) -> float:
        """Calculate overall confidence from task results."""
        if not state.completed_tasks:
            return 0.5

        valid_results = [
            r for r in state.completed_tasks if r.status == TaskStatus.COMPLETED
        ]
        if not valid_results:
            return 0.0

        avg_confidence = sum(r.confidence_score for r in valid_results) / len(
            valid_results
        )
        return min(0.9, avg_confidence)

    # Tool methods for agent tool interface

    async def assign_task(
        self,
        case_id: int,
        agent_type: str,
        task_description: str,
        parameters: dict | None = None,
        priority: int = 0,
        timeout_seconds: int = 300,
    ) -> AgentTaskResult:
        """
        Assign a task to a specialist agent.

        Tool: assign_task
        """
        self._validate_case_scope(case_id, case_id)

        if agent_type not in self._agents:
            return AgentTaskResult(
                task_id=f"task-{datetime.now(UTC).isoformat()}",
                agent_type=agent_type,  # type: ignore[arg-type]
                status=TaskStatus.FAILED,
                error_message=f"Unknown agent type: {agent_type}",
            )

        agent = self._agents[agent_type]
        task = AgentTask(
            task_id=f"task-{datetime.now(UTC).isoformat()}",
            agent_type=agent_type,  # type: ignore[arg-type]
            case_id=case_id,
            description=task_description,
            parameters=parameters or {},
            priority=priority,
            timeout_seconds=timeout_seconds,
        )

        return await agent.execute_task(task)

    async def aggregate_findings(
        self,
        case_id: int,
        task_results: list[AgentTaskResult],
    ) -> dict:
        """
        Aggregate findings from multiple agent tasks.

        Tool: aggregate_findings
        """
        self._validate_case_scope(case_id, case_id)

        all_findings = []
        all_evidence_ids = set()
        all_event_ids = set()
        all_entity_ids = set()

        for result in task_results:
            all_findings.extend(result.findings)
            all_evidence_ids.update(result.evidence_ids)
            all_event_ids.update(result.event_ids)
            all_entity_ids.update(result.entity_ids)

        # Calculate overall confidence
        valid_results = [r for r in task_results if r.status == TaskStatus.COMPLETED]
        avg_confidence = (
            sum(r.confidence_score for r in valid_results) / len(valid_results)
            if valid_results
            else 0.0
        )

        return {
            "case_id": case_id,
            "findings": all_findings,
            "evidence_ids": list(all_evidence_ids),
            "event_ids": list(all_event_ids),
            "entity_ids": list(all_entity_ids),
            "task_count": len(task_results),
            "completed_tasks": len(valid_results),
            "overall_confidence": min(0.9, avg_confidence),
        }

    async def manage_investigation_state(
        self,
        case_id: int,
        action: str,
        state_data: dict | None = None,
    ) -> InvestigationState:
        """
        Manage investigation state.

        Tool: manage_investigation_state
        """
        self._validate_case_scope(case_id, case_id)

        state = InvestigationState(
            case_id=case_id,
            status=action,
            started_at=datetime.now(UTC),
        )

        if state_data:
            if "tasks" in state_data:
                state.assigned_tasks = [AgentTask(**t) for t in state_data["tasks"]]
            if "findings" in state_data:
                state.aggregated_findings = state_data["findings"]

        return state

    async def run_coordinated_investigation(
        self,
        case_id: int,
        focus_areas: list[str] | None = None,
    ) -> InvestigationState:
        """
        Run full coordinated investigation.

        This is the main entry point for multi-agent investigations.
        """
        self._validate_case_scope(case_id, case_id)

        state = InvestigationState(
            case_id=case_id,
            status="initializing",
            started_at=datetime.now(UTC),
        )

        # Default focus areas if not specified
        if not focus_areas:
            focus_areas = ["behavioural", "forensic", "attack_path", "skeptic"]

        # Run investigations for each focus area
        for focus in focus_areas:
            if focus == "behavioural":
                await self._run_full_investigation(
                    state,
                    {"case_id": case_id},
                )
            elif focus == "validation":
                await self._run_validation(
                    state,
                    {
                        "case_id": case_id,
                        "claim": "Initial hypothesis",
                        "evidence_ids": [],
                    },
                )

        state.status = "completed"
        state.completed_at = datetime.now(UTC)

        return state
