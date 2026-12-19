"""Pydantic schemas for ADK spike testing."""

from pydantic import BaseModel, Field


class SpikeTestResponse(BaseModel):
    """Expected JSON response from spike test agent.

    This schema validates that the LLM returns properly structured JSON
    with the required fields after completing a tool call.
    """

    case_id: int = Field(
        ...,
        description="Case ID being investigated",
        ge=1,
    )
    tool_call_result: str = Field(
        ...,
        description="Result or summary from the tool call",
        min_length=1,
    )
    reasoning: str = Field(
        ...,
        description="Brief reasoning explaining the tool selection and result",
        min_length=1,
    )
    confidence: float = Field(
        default=0.5,
        description="Confidence in the response (0.0-0.9)",
        ge=0.0,
        le=0.9,
    )


class CaseInfoResponse(BaseModel):
    """Response schema for case information tool."""

    case_id: int = Field(..., description="Case ID")
    case_name: str = Field(..., description="Case name or title")
    status: str = Field(..., description="Case status")
    evidence_count: int = Field(..., description="Number of evidence items")
    event_count: int = Field(..., description="Number of events")
