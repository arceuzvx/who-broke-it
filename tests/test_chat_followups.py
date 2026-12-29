"""Follow-up continuity: turn 2 must see turn 1's context.

The reported failure: "I can start a chat but follow-up questions don't
work". Two regressions are pinned here:

1. In-cap continuity — a follow-up within the history cap reuses the SAME
   ADK session (no reset, full prior context visible to the model). The old
   MAX_CHAT_HISTORY_EVENTS=40 counted every tool-call event, so ~4 turns
   wiped the session mid-conversation.
2. Empty-reply guard — a model turn that ends without a text part must not
   surface as an empty chat bubble (it raised instead, so the endpoint
   returns a visible error rather than a blank message).
"""

import pytest
import pytest_asyncio
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from pydantic import Field
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from who_broke_it_backend.agents import chat_agent as chat_agent_module
from who_broke_it_backend.agents.chat_agent import (
    MAX_CHAT_HISTORY_EVENTS,
    ChatAgentRunner,
    get_or_create_chat_session,
    reset_chat_sessions,
)
from who_broke_it_backend.database.connection import Base


@pytest_asyncio.fixture
async def db_env(tmp_path):
    db_file = tmp_path / "chat_followup.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(
        chat_agent_module.settings, "adaption_api_key", "", raising=False
    )


class MemoryProbeLlm(BaseLlm):
    """Fake ADK model that echoes whether it saw a marker in its context."""

    model: str = "memory-probe-fake"
    seen_markers: list = Field(default_factory=list)
    empty_reply: bool = False

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ):
        texts = [
            part.text
            for content in llm_request.contents
            for part in (content.parts or [])
            if part.text
        ]
        joined = "\n".join(texts)
        self.seen_markers.append(joined)
        if self.empty_reply:
            # Model "only made tool calls": no text part in the final event.
            yield LlmResponse(content=None)
            return
        yield LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        text="REMEMBERED" if "turn-one-marker" in joined else "FORGOT"
                    )
                ],
            )
        )


@pytest.fixture
def probe(monkeypatch):
    model = MemoryProbeLlm()
    monkeypatch.setattr(chat_agent_module, "get_model", lambda role: model)
    return model


async def test_follow_up_sees_first_turn(db_env, probe):
    """THE regression: turn 2's model request contains turn 1 verbatim."""
    maker = db_env
    reset_chat_sessions()

    runner = ChatAgentRunner(maker(), "shreya", case_id=7, session_factory=maker)
    await runner("turn-one-marker: we are investigating case 7.")
    await runner("why did that happen?")

    assert probe.seen_markers[-2].count("turn-one-marker") >= 1, (
        "turn-1 content must reach the model on turn 2"
    )
    assert "why did that happen?" in probe.seen_markers[-1]
    reset_chat_sessions()


async def test_session_survives_several_turns_without_reset(db_env, probe):
    """With the raised cap, several turns share ONE ADK session."""
    maker = db_env
    reset_chat_sessions()

    runner = ChatAgentRunner(maker(), "shreya", case_id=7, session_factory=maker)
    await runner("first turn with turn-one-marker.")
    entry_before = await get_or_create_chat_session("shreya", 7, maker)
    session_id_before = entry_before.session_id

    for i in range(4):
        await runner(f"follow-up {i}.")

    entry = await get_or_create_chat_session("shreya", 7, maker)
    assert entry.session_id == session_id_before, (
        "follow-up turns must reuse the SAME session (no mid-chat reset)"
    )
    session = await entry.service.get_session(
        app_name=chat_agent_module._CHAT_APP_NAME,
        user_id="shreya",
        session_id=entry.session_id,
    )
    assert len(session.events) < MAX_CHAT_HISTORY_EVENTS, (
        "5 plain turns must stay under the cap (no silent reset)"
    )
    reset_chat_sessions()


async def test_empty_model_reply_raises_instead_of_blank_bubble(db_env):
    """A text-less model turn must not return '' to the endpoint."""
    maker = db_env
    reset_chat_sessions()

    model = MemoryProbeLlm(empty_reply=True)

    original_get_model = chat_agent_module.get_model
    chat_agent_module.get_model = lambda role: model
    try:
        runner = ChatAgentRunner(maker(), "shreya", case_id=7, session_factory=maker)
        with pytest.raises(RuntimeError, match="no text"):
            await runner("hello")
    finally:
        chat_agent_module.get_model = original_get_model
        reset_chat_sessions()


async def test_case_scoped_messages_not_prefixed(db_env):
    """No '[Case #N]' prefix: the route passes case context via state."""
    maker = db_env
    reset_chat_sessions()

    seen_prompts: list[str] = []

    async def fake_runner(prompt: str) -> str:
        seen_prompts.append(prompt)
        return "ok"

    runner = ChatAgentRunner(
        maker(), "shreya", case_id=9, session_factory=maker, runner_fn=fake_runner
    )
    await runner("what happened here?")

    assert seen_prompts == ["what happened here?"], (
        "message text must reach the agent verbatim (no [Case #N] wrapper)"
    )
    reset_chat_sessions()
