"""Pydantic schemas for evidence ingestion and validation."""

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class NormalisationStatus(str, Enum):
    """Status of evidence normalisation."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    SCHEMA_MAPPING_REQUIRED = "schema_mapping_required"


class EvidenceIngestRequest(BaseModel):
    """
    Request schema for evidence ingestion.

    Supports both text content and references to external storage.
    """

    case_id: int = Field(..., description="ID of the case this evidence belongs to")
    source_type: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Type of source: log_file, config, network_capture, etc.",
    )
    source_id: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="External identifier or path to the original source",
    )
    content: str | None = Field(
        None,
        description="Text content of the evidence (for text-based evidence)",
    )
    metadata: dict[str, Any] | None = Field(
        None,
        description="Additional metadata about the evidence",
    )

    @field_validator("content")
    @classmethod
    def validate_content_size(cls, v: str | None) -> str | None:
        """Validate content size is within limits (10MB max)."""
        if v is not None and len(v.encode("utf-8")) > 10 * 1024 * 1024:
            raise ValueError("Content exceeds maximum size of 10MB")
        return v


class EvidenceIngestResponse(BaseModel):
    """Response schema for evidence ingestion."""

    id: int = Field(..., description="ID of the ingested evidence")
    case_id: int = Field(..., description="Case ID")
    source_type: str = Field(..., description="Source type")
    source_id: str = Field(..., description="Source identifier")
    sha256_hash: str = Field(..., description="SHA-256 hash of the content")
    content_size_bytes: int | None = Field(None, description="Size of content in bytes")
    ingested_at: datetime = Field(..., description="Timestamp of ingestion")
    is_duplicate: bool = Field(
        False,
        description="Whether this evidence was already ingested (same hash)",
    )


class RawEvidenceResponse(BaseModel):
    """Response schema for raw evidence retrieval."""

    id: int
    case_id: int
    source_type: str
    source_id: str
    sha256_hash: str
    content_size_bytes: int | None
    storage_path: str | None
    metadata_json: dict | None
    ingested_at: datetime
    is_immutable: bool

    model_config = {"from_attributes": True}


class EventResponse(BaseModel):
    """Response schema for normalised events."""

    id: int
    case_id: int
    raw_evidence_id: int
    timestamp: datetime
    event_type: str
    summary: str
    structured_data: dict | None
    confidence: float | None
    created_at: datetime

    model_config = {"from_attributes": True}


class EntityResponse(BaseModel):
    """Response schema for entities."""

    id: int
    case_id: int
    entity_type: str
    name: str
    attributes: dict | None
    created_at: datetime

    model_config = {"from_attributes": True}


class NormalisationResult(BaseModel):
    """Result of evidence normalisation."""

    status: NormalisationStatus = Field(
        ...,
        description="Normalisation status: complete, partial, failed, or "
        "schema_mapping_required (unknown schema — approve a mapping)",
    )
    events_created: int = Field(default=0, description="Number of events created")
    entities_created: int = Field(default=0, description="Number of entities created")
    event_ids: list[int] = Field(
        default_factory=list,
        description="IDs of created events",
    )
    entity_ids: list[int] = Field(
        default_factory=list,
        description="IDs of created entities",
    )
    errors: list[str] = Field(
        default_factory=list,
        description="Normalisation errors encountered",
    )


class SchemaMappingRequired(BaseModel):
    """Unknown schema: a mapping artifact needs human approval.

    Returned by the normalise endpoint (in union with NormalisationResult)
    when the evidence schema is not recognised and no approved mapping
    exists for its fingerprint. ``proposal`` is the declarative mapping
    artifact for review; approve it via POST /schema-mappings/{id}/approve,
    then re-run normalisation.
    """

    status: Literal[NormalisationStatus.SCHEMA_MAPPING_REQUIRED] = Field(
        ...,
        description="Always schema_mapping_required",
    )
    schema_mapping_id: int = Field(..., description="ID of the proposed schema mapping")
    schema_fingerprint: str = Field(
        ..., description="Fingerprint of the unknown schema"
    )
    evidence_id: int = Field(..., description="Evidence that triggered the proposal")
    proposal: dict = Field(..., description="The proposed mapping artifact for review")
    validation_errors: list[str] = Field(
        default_factory=list,
        description="Validation errors on the proposal (empty = approvable)",
    )
    message: str = Field(..., description="Guidance for the approval flow")


# Correlation API schemas


class CorrelationRunResponse(BaseModel):
    """Response schema for correlation run."""

    id: int = Field(..., description="Correlation run ID")
    case_id: int = Field(..., description="Case ID")
    status: str = Field(..., description="Status: running, completed, failed, partial")
    algorithm_version: str = Field(..., description="Algorithm version used")
    metrics: dict | None = Field(None, description="Performance metrics")
    created_at: datetime | None = Field(None, description="Created timestamp")

    model_config = {"from_attributes": True}


class CorrelationResultResponse(BaseModel):
    """Response schema for correlation result."""

    id: int = Field(..., description="Correlation result ID")
    run_id: int = Field(..., description="Parent correlation run ID")
    result_type: str = Field(
        ..., description="Result type: timeline, entity_graph, etc."
    )
    confidence_score: float | None = Field(
        None, description="Confidence score (0.0-0.9)"
    )
    evidence_count: int | None = Field(
        None, description="Number of supporting evidence items"
    )
    summary: str | None = Field(None, description="Human-readable summary")
    created_at: datetime = Field(..., description="Created timestamp")

    model_config = {"from_attributes": True}


class TimelineResponse(BaseModel):
    """Response schema for timeline."""

    total_events: int = Field(..., description="Total number of events")
    time_range_start: datetime | None = Field(
        None, description="Earliest event timestamp"
    )
    time_range_end: datetime | None = Field(None, description="Latest event timestamp")
    gap_count: int = Field(..., description="Number of gaps detected")
    anomaly_count: int = Field(..., description="Number of temporal anomalies")

    model_config = {"from_attributes": True}


class EntityGraphResponse(BaseModel):
    """Response schema for entity graph."""

    total_nodes: int = Field(..., description="Number of entities")
    total_edges: int = Field(..., description="Number of relationships")

    model_config = {"from_attributes": True}


class HypothesisResponse(BaseModel):
    """Response schema for hypothesis."""

    hypothesis_text: str = Field(..., description="Hypothesis statement")
    supporting_evidence_ids: list[int] = Field(
        default_factory=list,
        description="Evidence IDs supporting this hypothesis",
    )
    contradicting_evidence_ids: list[int] = Field(
        default_factory=list,
        description="Evidence IDs contradicting this hypothesis",
    )
    alternative_explanations: list[str] = Field(
        default_factory=list,
        description="Alternative explanations",
    )
    confidence_score: float = Field(..., description="Confidence score (capped at 0.9)")
    recommended_investigations: list[str] = Field(
        default_factory=list,
        description="Recommended follow-up investigations",
    )
    rule_id: str | None = Field(
        None, description="Rule ID that triggered this hypothesis"
    )
    mitre_attack: list[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK technique IDs",
    )

    model_config = {"from_attributes": True}


# Agent API schemas


class AgentType(str, Enum):
    """Agent types."""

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


class AgentTaskRequest(BaseModel):
    """Request to assign a task to an agent."""

    agent_type: AgentType = Field(..., description="Target agent type")
    description: str = Field(..., description="Task description")
    parameters: dict | None = Field(None, description="Task parameters")
    priority: int = Field(default=0, description="Task priority")
    timeout_seconds: int = Field(default=300, description="Task timeout")
    max_iterations: int = Field(default=10, description="Maximum iterations")

    model_config = {"from_attributes": True}


class AgentTaskResponse(BaseModel):
    """Response from agent task execution."""

    task_id: str = Field(..., description="Task identifier")
    agent_type: AgentType = Field(..., description="Agent type")
    status: TaskStatus = Field(..., description="Execution status")
    findings: list[str] = Field(default_factory=list, description="Key findings")
    evidence_ids: list[int] = Field(
        default_factory=list,
        description="Supporting evidence IDs",
    )
    event_ids: list[int] = Field(default_factory=list, description="Related event IDs")
    entity_ids: list[int] = Field(
        default_factory=list,
        description="Related entity IDs",
    )
    confidence_score: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Confidence score (capped at 0.9)",
    )
    rationale: str = Field(default="", description="Decision rationale")
    error_message: str | None = Field(None, description="Error message if failed")
    execution_time_ms: float = Field(
        default=0.0,
        description="Execution time in milliseconds",
    )

    model_config = {"from_attributes": True}


class AgentInvestigationRequest(BaseModel):
    """Request to run multi-agent investigation."""

    focus_areas: list[str] | None = Field(
        None,
        description="Focus areas: behavioural, forensic, attack_path, skeptic, validation",
    )
    timeout_seconds: int | None = Field(300, description="Overall timeout")
    max_iterations: int | None = Field(10, description="Maximum iterations per agent")

    model_config = {"from_attributes": True}


class AgentInvestigationResponse(BaseModel):
    """Response from multi-agent investigation."""

    case_id: int = Field(..., description="Case ID")
    status: str = Field(..., description="Investigation status")
    findings: list[str] = Field(default_factory=list, description="Aggregated findings")
    task_count: int = Field(default=0, description="Number of agent tasks executed")
    evidence_ids: list[int] = Field(
        default_factory=list,
        description="All supporting evidence IDs",
    )
    overall_confidence: float = Field(
        default=0.5,
        ge=0.0,
        le=0.9,
        description="Overall confidence score",
    )
    started_at: datetime | None = Field(None, description="Investigation start time")
    completed_at: datetime | None = Field(
        None,
        description="Investigation completion time",
    )

    model_config = {"from_attributes": True}
