"""Pydantic schemas for agent inputs and outputs."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class AgentType(str, Enum):
    """Agent types in the multi-agent system."""

    ORCHESTRATOR = "orchestrator"
    BEHAVIOURAL = "behavioural"
    FORENSIC = "forensic"
    ATTACK_PATH = "attack_path"
    SKEPTIC = "skeptic"


class TaskStatus(str, Enum):
    """Task execution status."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentTask(BaseModel):
    """Task assignment for an agent."""

    task_id: str = Field(..., description="Unique task identifier")
    agent_type: AgentType = Field(..., description="Target agent type")
    case_id: int = Field(..., description="Case ID to investigate")
    description: str = Field(..., description="Task description")
    parameters: dict = Field(default_factory=dict, description="Task parameters")
    priority: int = Field(default=0, description="Task priority (higher = more urgent)")
    timeout_seconds: int = Field(default=300, description="Task timeout in seconds")
    max_iterations: int = Field(default=10, description="Maximum iteration count")
    created_at: datetime = Field(default_factory=datetime.now)


class AgentTaskResult(BaseModel):
    """Result from agent task execution."""

    task_id: str = Field(..., description="Task identifier")
    agent_type: AgentType = Field(..., description="Agent that executed the task")
    status: TaskStatus = Field(..., description="Execution status")
    findings: list[str] = Field(default_factory=list, description="Key findings")
    evidence_ids: list[int] = Field(
        default_factory=list,
        description="Supporting evidence IDs",
    )
    event_ids: list[int] = Field(default_factory=list, description="Related event IDs")
    entity_ids: list[int] = Field(
        default_factory=list, description="Related entity IDs"
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence score (capped at 0.9)",
    )
    rationale: str = Field(default="", description="Concise decision rationale")
    error_message: str | None = Field(None, description="Error message if failed")
    llm_interpreted: bool = Field(
        default=False, description="Whether an LLM interpreted the deterministic facts"
    )
    model_name: str | None = Field(
        default=None, description="Model that produced the interpretation"
    )
    structured_findings: list[dict] = Field(
        default_factory=list,
        description=(
            "Structured findings: {claim_type, statement, evidence_ids, "
            "alternatives, confidence}. The verifier gates these and the "
            "pipeline persists them."
        ),
    )
    execution_time_ms: float = Field(
        default=0.0, description="Execution time in milliseconds"
    )
    iteration_count: int = Field(default=0, description="Number of iterations used")


class InvestigationState(BaseModel):
    """Current state of an investigation."""

    case_id: int = Field(..., description="Case ID")
    status: str = Field(default="initializing", description="Investigation status")
    assigned_tasks: list[AgentTask] = Field(
        default_factory=list,
        description="Tasks assigned to agents",
    )
    completed_tasks: list[AgentTaskResult] = Field(
        default_factory=list,
        description="Completed task results",
    )
    aggregated_findings: list[str] = Field(
        default_factory=list,
        description="Aggregated findings from all agents",
    )
    started_at: datetime | None = Field(None, description="Investigation start time")
    completed_at: datetime | None = Field(
        None, description="Investigation completion time"
    )


# Agent-specific request/response schemas


class BehaviouralAnalysisRequest(BaseModel):
    """Request for behavioural analysis."""

    case_id: int = Field(..., description="Case ID")
    entity_id: int | None = Field(None, description="Specific entity to analyze")
    time_range_start: datetime | None = Field(None, description="Start of time range")
    time_range_end: datetime | None = Field(None, description="End of time range")
    analysis_type: str = Field(
        default="anomaly_detection",
        description="Type of analysis: anomaly_detection, pattern_analysis, baseline_comparison",
    )


class BehaviouralAnalysisResponse(BaseModel):
    """Response from behavioural analysis."""

    entity_id: int | None = Field(None, description="Analyzed entity ID")
    anomaly_count: int = Field(default=0, description="Number of anomalies detected")
    anomaly_scores: list[dict] = Field(
        default_factory=list,
        description="Anomaly scores per metric",
    )
    behavioural_patterns: list[str] = Field(
        default_factory=list,
        description="Identified behavioural patterns",
    )
    deviations_from_baseline: list[str] = Field(
        default_factory=list,
        description="Deviations from normal behaviour",
    )
    evidence_ids: list[int] = Field(
        default_factory=list, description="Supporting evidence IDs"
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence score",
    )
    # LLM interpretation metadata (False = heuristic result only)
    llm_interpreted: bool = Field(
        default=False,
        description="Whether an LLM interpreted the deterministic facts",
    )
    model_name: str | None = Field(
        default=None, description="Model that produced the interpretation"
    )


class ForensicAnalysisRequest(BaseModel):
    """Request for forensic analysis."""

    case_id: int = Field(..., description="Case ID")
    event_id: int | None = Field(None, description="Specific event to examine")
    evidence_id: int | None = Field(None, description="Specific evidence to verify")
    analysis_type: str = Field(
        default="integrity_verification",
        description="Type: integrity_verification, chain_reconstruction, indicator_extraction",
    )


class ForensicAnalysisResponse(BaseModel):
    """Response from forensic analysis."""

    event_id: int | None = Field(None, description="Analyzed event ID")
    evidence_chain: list[dict] = Field(
        default_factory=list, description="Evidence chain"
    )
    integrity_verified: bool = Field(
        default=True, description="Whether integrity was verified"
    )
    technical_indicators: list[dict] = Field(
        default_factory=list,
        description="Extracted technical indicators",
    )
    timeline_sequence: list[dict] = Field(
        default_factory=list, description="Reconstructed sequence"
    )
    evidence_ids: list[int] = Field(
        default_factory=list, description="Supporting evidence IDs"
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence score",
    )


class AttackPathAnalysisRequest(BaseModel):
    """Request for attack path analysis."""

    case_id: int = Field(..., description="Case ID")
    start_event_id: int | None = Field(None, description="Starting event ID")
    end_event_id: int | None = Field(None, description="Ending event ID")
    entity_id: int | None = Field(None, description="Entity to trace")
    chain_event_ids: list[int] | None = Field(
        None,
        description=(
            "Ordered event IDs forming the chain to reconstruct (from "
            "deterministic sequence correlations). Takes precedence over "
            "start/end/entity when present."
        ),
    )
    analysis_type: str = Field(
        default="path_reconstruction",
        description="Type: path_reconstruction, technique_mapping, correlation_analysis",
    )


class AttackPathAnalysisResponse(BaseModel):
    """Response from attack path analysis."""

    path_events: list[dict] = Field(
        default_factory=list, description="Events in the attack path"
    )
    mitre_techniques: list[dict] = Field(
        default_factory=list,
        description="Mapped MITRE ATT&CK techniques",
    )
    entity_relationships: list[dict] = Field(
        default_factory=list,
        description="Entity relationships in path",
    )
    correlations: list[dict] = Field(
        default_factory=list, description="Event correlations"
    )
    evidence_ids: list[int] = Field(
        default_factory=list, description="Supporting evidence IDs"
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence score",
    )
    rationale: str = Field(default="", description="Analysis rationale")
    # LLM interpretation metadata (False = heuristic result only)
    llm_interpreted: bool = Field(
        default=False,
        description="Whether an LLM interpreted the deterministic facts",
    )
    model_name: str | None = Field(
        default=None, description="Model that produced the interpretation"
    )


class SkepticValidationRequest(BaseModel):
    """Request for skeptic validation."""

    case_id: int = Field(..., description="Case ID")
    claim: str = Field(..., description="Claim to validate")
    supporting_evidence_ids: list[int] = Field(
        default_factory=list,
        description="Evidence supporting the claim",
    )
    validation_type: str = Field(
        default="contradiction_search",
        description="Type: contradiction_search, evidence_count, temporal_check, alternative_explanation",
    )


class SkepticValidationResponse(BaseModel):
    """Response from skeptic validation."""

    claim: str = Field(..., description="Validated claim")
    is_valid: bool = Field(default=False, description="Whether claim is validated")
    contradictions: list[str] = Field(
        default_factory=list, description="Found contradictions"
    )
    contradictory_evidence_ids: list[int] = Field(
        default_factory=list,
        description="Contradictory evidence IDs",
    )
    evidence_count: int = Field(
        default=0, description="Number of supporting evidence items"
    )
    temporal_issues: list[str] = Field(
        default_factory=list, description="Temporal impossibilities"
    )
    alternative_explanations: list[str] = Field(
        default_factory=list,
        description="Alternative explanations",
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence in validation result",
    )
    rationale: str = Field(default="", description="Validation rationale")
    caveats: list[str] = Field(
        default_factory=list,
        description=(
            "Caveats from the LLM interpretation (e.g. truncated evidence). "
            "Not contradictions — the verifier treats them as context only."
        ),
    )
    # LLM interpretation metadata (False = heuristic result only)
    llm_interpreted: bool = Field(
        default=False,
        description="Whether an LLM interpreted the deterministic facts",
    )
    model_name: str | None = Field(
        default=None, description="Model that produced the interpretation"
    )
