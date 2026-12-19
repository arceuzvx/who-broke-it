"""Tests for FakeLlm and offline testing capabilities.

P4-07: Offline test mode uses a fake model so unit tests need no network.
"""

import pytest

from who_broke_it_backend.agents.fake_model import FakeLlm, get_fake_model


class TestFakeLlm:
    """Tests for FakeLlm offline testing."""

    def test_fake_llm_initialization(self):
        """FakeLlm initializes without API key."""
        model = FakeLlm()
        assert model.model == "fake-model"
        assert model.call_count == 0
        assert model.last_prompt is None

    def test_fake_llm_custom_responses(self):
        """FakeLlm accepts custom responses."""
        custom_responses = {"test": {"text": "Custom test response", "tool_calls": []}}
        model = FakeLlm(responses=custom_responses)
        assert model.responses == custom_responses

    def test_fake_llm_call_tracking(self):
        """FakeLlm tracks call count."""
        model = FakeLlm()
        assert model.call_count == 0

    def test_get_fake_model_helper(self):
        """get_fake_model helper creates role-specific models."""
        behavioural_model = get_fake_model("behavioural")
        assert behavioural_model.model == "fake-behavioural"

        forensic_model = get_fake_model("forensic")
        assert forensic_model.model == "fake-forensic"


class TestFakeLlmRoleResponses:
    """Test role-specific canned responses."""

    @pytest.mark.asyncio
    async def test_behavioural_response(self):
        """Behavioural role returns appropriate response."""
        from google.genai import types

        model = get_fake_model("behavioural")
        content = types.Content(
            role="user",
            parts=[types.Part(text="Run behavioural analysis")],
        )

        response = await model.generate_content_async([content])

        assert response.candidates is not None
        assert len(response.candidates) > 0
        assert "Behavioural" in response.candidates[0].content.parts[0].text

    @pytest.mark.asyncio
    async def test_forensic_response(self):
        """Forensic role returns appropriate response."""
        from google.genai import types

        model = get_fake_model("forensic")
        content = types.Content(
            role="user",
            parts=[types.Part(text="Run forensic analysis")],
        )

        response = await model.generate_content_async([content])

        assert "Forensic" in response.candidates[0].content.parts[0].text

    @pytest.mark.asyncio
    async def test_attack_path_response(self):
        """Attack path role returns appropriate response."""
        from google.genai import types

        model = get_fake_model("attack_path")
        content = types.Content(
            role="user",
            parts=[types.Part(text="Reconstruct attack path")],
        )

        response = await model.generate_content_async([content])

        assert (
            "Attack" in response.candidates[0].content.parts[0].text
            or "path" in response.candidates[0].content.parts[0].text.lower()
        )

    @pytest.mark.asyncio
    async def test_skeptic_response(self):
        """Skeptic role returns appropriate response."""
        from google.genai import types

        model = get_fake_model("skeptic")
        content = types.Content(
            role="user",
            parts=[types.Part(text="Run skeptic review")],
        )

        response = await model.generate_content_async([content])

        assert "Skeptic" in response.candidates[0].content.parts[0].text


class TestFakeLlmDeterminism:
    """Test FakeLlm determinism for reproducible tests."""

    @pytest.mark.asyncio
    async def test_same_input_same_output(self):
        """Same input produces same output (determinism)."""
        from google.genai import types

        model = FakeLlm()
        content = types.Content(
            role="user",
            parts=[types.Part(text="Test prompt")],
        )

        response1 = await model.generate_content_async([content])
        response2 = await model.generate_content_async([content])

        text1 = response1.candidates[0].content.parts[0].text
        text2 = response2.candidates[0].content.parts[0].text

        assert text1 == text2

    @pytest.mark.asyncio
    async def test_call_count_increments(self):
        """Call count increments correctly."""
        from google.genai import types

        model = FakeLlm()
        content = types.Content(
            role="user",
            parts=[types.Part(text="Test")],
        )

        await model.generate_content_async([content])
        assert model.call_count == 1

        await model.generate_content_async([content])
        assert model.call_count == 2


class TestFakeLlmPatternMatching:
    """Test FakeLlm prompt pattern matching."""

    @pytest.mark.asyncio
    async def test_pattern_matching_behavioural(self):
        """Behavioural pattern detected in prompt."""
        from google.genai import types

        model = FakeLlm()
        content = types.Content(
            role="user",
            parts=[types.Part(text="Analyse user behaviour patterns")],
        )

        response = await model.generate_content_async([content])

        # Should use behavioural response
        assert "Behavioural" in response.candidates[0].content.parts[0].text

    @pytest.mark.asyncio
    async def test_pattern_matching_default(self):
        """Default response when no pattern matches."""
        from google.genai import types

        model = FakeLlm()
        content = types.Content(
            role="user",
            parts=[types.Part(text="Random unrelated prompt")],
        )

        response = await model.generate_content_async([content])

        # Should use default response
        assert (
            response.candidates[0].content.parts[0].text
            == "Task completed successfully."
        )
