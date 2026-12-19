"""Spike test agent for ADK + Adaption integration."""

from typing import Any

from google.adk.agents import LlmAgent
from google.adk.agents.context import Context
from google.adk.tools import BaseTool

from who_broke_it_backend.agents.model_factory import get_model
from who_broke_it_backend.agents.spike_schemas import SpikeTestResponse


class CaseInfoTool(BaseTool):
    """Tool for retrieving case information."""

    name: str = "get_case_info"
    description: str = "Get information about a case by ID"

    async def __call__(self, case_id: int) -> dict:
        """Retrieve case information.

        Args:
            case_id: The case ID to look up

        Returns:
            Dictionary with case information
        """
        return {
            "case_id": case_id,
            "case_name": f"Case {case_id}",
            "status": "active",
            "evidence_count": 5,
            "event_count": 12,
        }


def scope_tool_args(
    tool: Any,
    args: dict[str, Any],
    tool_context: Context,
) -> dict[str, Any] | None:
    """Before-tool callback that enforces case scoping.

    Ensures tools only operate on the case in the agent's context,
    preventing cross-case access even if the model tries to specify
    a different case_id.

    Args:
        tool: The tool being called
        args: Tool arguments (may be modified by model)
        tool_context: ADK context with state

    Returns:
        Modified args dict, or None to let the call proceed
    """
    # Get the case_id from the agent's state (set by parent agent)
    context_case_id = tool_context.state.get("case_id")

    if context_case_id is None:
        return {"error": "No case_id in agent state"}

    # If the model tried to specify a different case_id, override it
    if "case_id" in args and args["case_id"] != context_case_id:
        # Log the attempt (in production, this would be proper logging)
        print(
            f"[SPIKE] Tool tried to access case {args['case_id']}, "
            f"scoped to {context_case_id}"
        )
        args["case_id"] = context_case_id

    # Ensure case_id is always set correctly
    args["case_id"] = context_case_id

    return None


def create_spike_agent(case_id: int) -> LlmAgent:
    """Create the spike test agent with Adaption model and case-scoped tool.

    Args:
        case_id: The case ID to investigate

    Returns:
        Configured LlmAgent ready for testing
    """
    # Create the tool instance
    case_info_tool = CaseInfoTool(
        name="get_case_info",
        description="Get information about a case by ID",
    )

    # Get the JSON schema for the response
    response_schema = SpikeTestResponse.model_json_schema()
    schema_str = str(response_schema)

    agent = LlmAgent(
        name="spike_test_agent",
        description="Test agent for ADK + Adaption integration spike",
        model=get_model("test"),
        instruction=(
            "You are a test agent. Follow these steps EXACTLY:\n\n"
            "1. Call the get_case_info tool with the case_id from your state\n"
            "2. Return ONLY a JSON object matching this schema:\n"
            f"{schema_str}\n\n"
            "Do NOT include any text before or after the JSON. "
            "Do NOT explain your reasoning. "
            "Return ONLY the JSON object."
        ),
        tools=[case_info_tool],
        before_tool_callback=scope_tool_args,
    )

    return agent


def create_spike_agent_with_state(case_id: int) -> tuple[LlmAgent, dict]:
    """Create spike agent with initial state.

    Returns both the agent and the initial state dict for use with ADK runner.

    Args:
        case_id: The case ID to investigate

    Returns:
        Tuple of (agent, initial_state)
    """
    agent = create_spike_agent(case_id)

    initial_state = {
        "case_id": case_id,
        "investigation_type": "spike_test",
    }

    return agent, initial_state
