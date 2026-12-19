"""Fake LLM for offline testing.

Provides a mock model that returns canned responses for testing
without requiring network access or API keys.
"""

from typing import Any

from google.adk.models.base_llm import BaseLlm
from google.genai import types


class FakeLlm(BaseLlm):
    """Fake LLM for offline testing.

    Returns predetermined responses based on role or prompt patterns.
    Useful for unit tests that need to verify agent behaviour without
    making real API calls.
    """

    model: str = "fake-model"  # Required by BaseLlm
    responses: dict[str, Any] | None = None
    call_count: int = 0
    last_prompt: str | None = None

    def __init__(
        self,
        model: str = "fake-model",
        responses: dict[str, Any] | None = None,
        **kwargs: Any,
    ):
        """Initialize fake LLM.

        Args:
            model: Model identifier (for logging/testing)
            responses: Dict mapping prompt patterns to responses.
                      If None, uses default canned responses.
        """
        # Call parent with required model field
        super().__init__(model=model)
        self.responses = responses or self._default_responses()
        self.call_count = 0
        self.last_prompt = None

    def _default_responses(self) -> dict[str, Any]:
        """Default canned responses for common agent roles."""
        return {
            "behavioural": {
                "text": "Behavioural analysis complete. Found 2 anomalies in user activity.",
                "tool_calls": [],
            },
            "forensic": {
                "text": "Forensic analysis complete. Evidence integrity verified for 5 items.",
                "tool_calls": [],
            },
            "attack_path": {
                "text": "Attack path reconstructed. 3 events mapped to MITRE ATT&CK techniques.",
                "tool_calls": [],
            },
            "skeptic": {
                "text": "Skeptic review complete. No contradictions found. 2 alternative explanations generated.",
                "tool_calls": [],
            },
            "default": {
                "text": "Task completed successfully.",
                "tool_calls": [],
            },
        }

    async def generate_content_async(
        self,
        contents: list[types.Content] | str,
        **kwargs: Any,
    ) -> types.GenerateContentResponse:
        """Generate fake content response.

        Args:
            contents: Prompt contents
            **kwargs: Additional generation params (ignored)

        Returns:
            Fake GenerateContentResponse
        """
        self.call_count += 1

        # Extract prompt text
        if isinstance(contents, str):
            self.last_prompt = contents
        elif isinstance(contents, list) and contents:
            first_content = contents[0]
            if hasattr(first_content, "parts") and first_content.parts:
                self.last_prompt = (
                    first_content.parts[0].text
                    if hasattr(first_content.parts[0], "text")
                    else str(first_content)
                )
            else:
                self.last_prompt = str(first_content)
        else:
            self.last_prompt = str(contents)

        # Determine response based on role or prompt
        response_data = self._get_response_for_prompt(self.last_prompt)

        # Build fake response
        from google.genai.types import Candidate, Content, GenerateContentResponse, Part

        response_parts = [Part(text=response_data.get("text", "OK"))]
        response_content = Content(role="model", parts=response_parts)

        candidate = Candidate(
            content=response_content,
            finish_reason="STOP",
        )

        return GenerateContentResponse(
            candidates=[candidate],
        )

    def _get_response_for_prompt(self, prompt: str) -> dict[str, Any]:
        """Get response based on prompt pattern matching."""
        # Check for role-specific patterns
        prompt_lower = prompt.lower()

        # Behavioural: match behaviour, behavioral, behaviour analysis, etc.
        if "behaviour" in prompt_lower or "behavior" in prompt_lower:
            return self.responses.get("behavioural", self.responses["default"])
        elif "forensic" in prompt_lower:
            return self.responses.get("forensic", self.responses["default"])
        elif "attack" in prompt_lower or "attack path" in prompt_lower:
            return self.responses.get("attack_path", self.responses["default"])
        elif "skeptic" in prompt_lower or "skeptic" in prompt_lower:
            return self.responses.get("skeptic", self.responses["default"])

        # Default response
        return self.responses.get("default", {"text": "OK"})

    async def generate_content_stream(
        self,
        contents: list[types.Content] | str,
        **kwargs: Any,
    ):
        """Fake streaming response (yields single chunk)."""
        response = await self.generate_content(contents, **kwargs)
        yield response


def get_fake_model(role: str = "default") -> FakeLlm:
    """Get a fake model for a specific role.

    Args:
        role: Agent role name

    Returns:
        FakeLlm instance configured for the role
    """
    return FakeLlm(model=f"fake-{role}")
