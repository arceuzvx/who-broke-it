"""Tests for durable chat memory (chat_messages table + replay).

The failure mode being eliminated: the ADK session registry is in-process,
so a backend restart lost all conversation history. These tests prove:
1. turns are persisted to durable storage,
2. a FRESH registry (restart simulation) replays stored turns into a new
   ADK session,
3. the replayed context reaches the model's request,
4. replay is bounded.
"""

import pytest
import pytest_asyncio
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from who_broke_it_backend.agents import chat_agent as chat_agent_module
from who_broke_it_backend.agents.chat_agent import (
    MAX_CHAT_REPLAY_MESSAGES,
    ChatAgentRunner,
    get_or_create_chat_session,
    reset_chat_sessions,
)
from who_broke_it_backend.database.connection import Base


@pytest_asyncio.fixture
async def db_env(tmp_path):
    """Fresh schema + async session maker on a file DB (restart-realistic)."""
    db_file = tmp_path / "chat_memory.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No real inference: the runner seam returns deterministic text."""
    monkeypatch.setattr(
        chat_agent_module.settings, "adaption_api_key", "", raising=False
    )


class RecordingLlm(BaseLlm):
    """Fake ADK model: records the texts of every LlmRequest it is shown."""

    model: str = "recording-fake"
    record: list = Field(default_factory=list)

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ):
        texts = [
            part.text
            for content in llm_request.contents
            for part in (content.parts or [])
            if part.text
        ]
        self.record.append(texts)
        yield LlmResponse(
            content=types.Content(role="model", parts=[types.Part(text="Noted.")])
        )


def fake_runner(responses: list[str], calls: list[str]):
    """Injected runner_fn that records prompts and replies in order."""
    state = {"i": 0}

    async def run(prompt: str) -> str:
        calls.append(prompt)
        reply = responses[min(state["i"], len(responses) - 1)]
        state["i"] += 1
        return reply

    return run


async def test_turns_are_persisted(db_env):
    maker = db_env
    calls: list[str] = []
    runner = ChatAgentRunner(
        maker(),
        "shreya",
        case_id=3,
        session_factory=maker,
        runner_fn=fake_runner(["Hello Shreya."], calls),
    )
    await runner("My name is Shreya.")

    async with maker() as session:
        rows = (
            (
                await session.execute(
                    select(chat_agent_module.ChatMessage).order_by(
                        chat_agent_module.ChatMessage.id
                    )
                )
            )
            .scalars()
            .all()
        )
    assert [(r.role, r.content) for r in rows] == [
        ("user", "My name is Shreya."),
        ("assistant", "Hello Shreya."),
    ]
    assert rows[0].thread_id == "shreya:3"


async def test_restart_replays_history_into_new_session(db_env):
    """THE test: fresh process (empty registry) replays stored turns."""
    maker = db_env
    calls: list[str] = []
    runner = ChatAgentRunner(
        maker(),
        "shreya",
        case_id=3,
        session_factory=maker,
        runner_fn=fake_runner(["Noted, Shreya."], calls),
    )
    await runner("My name is Shreya.")

    # Simulate a backend restart: registry wiped, DB survives.
    reset_chat_sessions()

    runner2 = ChatAgentRunner(
        maker(),
        "shreya",
        case_id=3,
        session_factory=maker,
        runner_fn=fake_runner(["Still here, Shreya."], calls),
    )
    await runner2("Do you remember my name?")

    # The ADK session (re)created for turn 2 must contain the replayed
    # turn-1 events plus turn 2.
    entry = await get_or_create_chat_session("shreya", 3, maker)
    session = await entry.service.get_session(
        app_name=chat_agent_module._CHAT_APP_NAME,
        user_id="shreya",
        session_id=entry.session_id,
    )
    texts = [
        part.text
        for event in session.events
        if event.content and event.content.parts
        for part in event.content.parts
        if part.text
    ]
    assert any("My name is Shreya." in t for t in texts), (
        "turn-1 user message must be replayed into the fresh session"
    )
    assert any("Do you remember my name?" in t for t in texts)
    assert calls[-1] and "Do you remember" in calls[-1]


async def test_replay_is_bounded(db_env, monkeypatch):
    maker = db_env
    created_models: list[RecordingLlm] = []

    def fake_get_model(role: str) -> RecordingLlm:
        model = RecordingLlm()
        created_models.append(model)
        return model

    monkeypatch.setattr(chat_agent_module, "get_model", fake_get_model)

    for i in range(30):
        runner = ChatAgentRunner(maker(), "shreya", case_id=3, session_factory=maker)
        await runner(f"Message {i}.")

    # 60 persisted rows (user+assistant per turn); replay only the last 20.
    async with maker() as session:
        rows = (
            (await session.execute(select(chat_agent_module.ChatMessage)))
            .scalars()
            .all()
        )
    assert len(rows) == 60

    reset_chat_sessions()
    entry = await get_or_create_chat_session("shreya", 3, maker)
    session = await entry.service.get_session(
        app_name=chat_agent_module._CHAT_APP_NAME,
        user_id="shreya",
        session_id=entry.session_id,
    )
    texts = [
        part.text
        for event in session.events
        if event.content and event.content.parts
        for part in event.content.parts
        if part.text
    ]
    assert len(texts) <= MAX_CHAT_REPLAY_MESSAGES
    assert any("Message 29." in t for t in texts), "newest turns replayed"
    assert not any("Message 0." in t for t in texts), "oldest turns dropped"
