"""Agent API routes."""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.agents import (
    AttackPathAgent,
    BehaviouralAgent,
    ForensicAgent,
    OrchestratorAgent,
    SkepticAgent,
)
from who_broke_it_backend.agents.schemas import (
    AgentTask,
)
from who_broke_it_backend.api.schemas.evidence import (
    AgentInvestigationRequest,
    AgentInvestigationResponse,
    AgentTaskRequest,
    AgentTaskResponse,
)
from who_broke_it_backend.database.session import get_db
from who_broke_it_backend.models.case import Case

router = APIRouter(prefix="/cases/{case_id}/agents", tags=["Agents"])


@router.post(
    "/investigate",
    response_model=AgentInvestigationResponse,
    summary="Run multi-agent investigation",
    description="Coordinate a full multi-agent investigation across all specialist agents.",
)
async def run_investigation(
    case_id: int,
    request: AgentInvestigationRequest,
    db: AsyncSession = Depends(get_db),  # noqa: B008 - FastAPI standard pattern
) -> AgentInvestigationResponse:
    """
    Run coordinated multi-agent investigation.

    This endpoint orchestrates all specialist agents:
    1. Behavioural Agent - Analyses entity behaviour
    2. Forensic Agent - Verifies evidence integrity
    3. Attack Path Agent - Reconstructs attack sequences
    4. Skeptic Agent - Validates findings

    All agents query Phase 3 deterministic outputs (timelines, correlations, entity graphs).
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Create orchestrator
    orchestrator = OrchestratorAgent(
        db,
        timeout_seconds=request.timeout_seconds or 300,
        max_iterations=request.max_iterations or 10,
    )

    # Run investigation
    state = await orchestrator.run_coordinated_investigation(
        case_id=case_id,
        focus_areas=request.focus_areas,
    )

    # Convert to response
    return AgentInvestigationResponse(
        case_id=case_id,
        status=state.status,
        findings=state.aggregated_findings,
        task_count=len(state.completed_tasks),
        evidence_ids=orchestrator._extract_all_evidence_ids(state),
        overall_confidence=orchestrator._calculate_overall_confidence(state),
        started_at=state.started_at,
        completed_at=state.completed_at,
    )


@router.post(
    "/task",
    response_model=AgentTaskResponse,
    summary="Assign task to agent",
    description="Assign a specific task to a specialist agent.",
)
async def assign_agent_task(
    case_id: int,
    request: AgentTaskRequest,
    db: AsyncSession = Depends(get_db),  # noqa: B008 - FastAPI standard pattern
) -> AgentTaskResponse:
    """
    Assign a task to a specific agent.

    Available agent types:
    - behavioural: User/entity behaviour analysis
    - forensic: Evidence integrity verification
    - attack_path: Attack sequence reconstruction
    - skeptic: Claim validation and alternative explanations
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Create appropriate agent
    agent: Any
    if request.agent_type == "behavioural":
        agent = BehaviouralAgent(db, timeout_seconds=request.timeout_seconds or 300)
    elif request.agent_type == "forensic":
        agent = ForensicAgent(db, timeout_seconds=request.timeout_seconds or 300)
    elif request.agent_type == "attack_path":
        agent = AttackPathAgent(db, timeout_seconds=request.timeout_seconds or 300)
    elif request.agent_type == "skeptic":
        agent = SkepticAgent(db, timeout_seconds=request.timeout_seconds or 300)
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown agent type: {request.agent_type}",
        )

    # Create and execute task
    task = AgentTask(
        task_id=f"task-{datetime.now(UTC).isoformat()}",
        agent_type=request.agent_type,  # type: ignore[arg-type]
        case_id=case_id,
        description=request.description,
        parameters=request.parameters or {},
        priority=request.priority or 0,
        timeout_seconds=request.timeout_seconds or 300,
        max_iterations=request.max_iterations or 10,
    )

    result = await agent.execute_task(task)

    return AgentTaskResponse(
        task_id=result.task_id,
        agent_type=result.agent_type,
        status=result.status,
        findings=result.findings,
        evidence_ids=result.evidence_ids,
        event_ids=result.event_ids,
        entity_ids=result.entity_ids,
        confidence_score=result.confidence_score,
        rationale=result.rationale,
        error_message=result.error_message,
        execution_time_ms=result.execution_time_ms,
    )


@router.get(
    "/status",
    response_model=dict,
    summary="Get agent system status",
    description="Get status of the multi-agent system.",
)
async def get_agent_status(
    case_id: int,
    db: AsyncSession = Depends(get_db),  # noqa: B008 - FastAPI standard pattern
) -> dict:
    """Get agent system status and capabilities."""
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    return {
        "case_id": case_id,
        "available_agents": [
            {
                "type": "orchestrator",
                "description": "Coordinates multi-agent investigations",
                "tools": [
                    "assign_task",
                    "aggregate_findings",
                    "manage_investigation_state",
                ],
            },
            {
                "type": "behavioural",
                "description": "Analyses user and entity behaviour patterns",
                "tools": [
                    "get_user_activity_timeline",
                    "get_anomaly_scores",
                    "compare_to_baseline",
                ],
            },
            {
                "type": "forensic",
                "description": "Examines technical artifacts and validates evidence",
                "tools": [
                    "get_evidence_chain",
                    "verify_evidence_integrity",
                    "extract_technical_indicators",
                ],
            },
            {
                "type": "attack_path",
                "description": "Maps attack sequences and correlates events",
                "tools": [
                    "get_correlated_events",
                    "get_entity_relationships",
                    "find_path_between_events",
                    "map_to_mitre_technique",
                ],
            },
            {
                "type": "skeptic",
                "description": "Challenges assumptions and tests robustness",
                "tools": [
                    "find_contradictions",
                    "check_evidence_count",
                    "detect_temporal_impossibility",
                    "find_contradictory_evidence",
                    "run_statistical_sanity_check",
                ],
            },
        ],
        "execution_bounds": {
            "default_timeout_seconds": 300,
            "default_max_iterations": 10,
            "confidence_cap": 0.9,
        },
        "architecture": "Peer specialist agents coordinated by orchestrator",
    }
