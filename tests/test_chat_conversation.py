"""Offline tests for chat conversation memory.

Covers the module-level session registry in
``who_broke_it_backend.agents.chat_agent``:

- one ADK session per ``(user_id, case_id or "general")`` conversation,
  reused across ``ChatAgentRunner`` calls (that reuse is the memory: ADK
  replays the session's events into every LLM request),
- the per-conversation history cap (fresh session past the cap) and the
  registry LRU cap,
- ``reset_chat_sessions()``,
- the ``runner_fn`` test seam (bypasses the ADK path entirely).

Everything here runs offline: the ADK path is exercised against a
recording fake ``BaseLlm`` (no network, no API key), and the registry is
cleared around every test.
"""

from typing import Any

import pytest
from google.adk.events import Event
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from pydantic import Field

from who_broke_it_backend.agents import chat_agent
from who_broke_it_backend.agents.chat_agent import (
    ChatAgentRunner,
    get_or_create_chat_session,
    reset_chat_sessions,
    run_chat_bounded,
)

REPLY = "ack from model"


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
            content=types.Content(role="model", parts=[types.Part(text=REPLY)])
        )


async def _noop_turn(prompt: str) -> str:
    return "ok"


def _session_texts(session: Any) -> list[str]:
    texts = []
    for event in session.events:
        for part in (event.content.parts if event.content else None) or []:
            if part.text:
                texts.append(part.text)
    return texts


@pytest.fixture(autouse=True)
def _offline_and_clean(monkeypatch):
    """No API key, and a clean session registry around every test."""
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)
    reset_chat_sessions()
    yield
    reset_chat_sessions()


@pytest.mark.asyncio
async def test_registry_reuses_session_for_same_key(db_session):
    """Same (user, case) conversation -> the same stored ADK session."""
    runner = ChatAgentRunner(db_session, "reuse-user", case_id=9, runner_fn=_noop_turn)

    first = await get_or_create_chat_session(runner.user_id, runner.case_id)
    second = await get_or_create_chat_session(runner.user_id, runner.case_id)

    assert first.session_id == second.session_id
    assert first.service is second.service

    # A different case, a case-less chat, and a different user are all
    # separate conversations with their own sessions.
    other_case = await get_or_create_chat_session("reuse-user", 10)
    general = await get_or_create_chat_session("reuse-user", None)
    other_user = await get_or_create_chat_session("someone-else", 9)
    for entry in (other_case, general, other_user):
        assert entry.session_id != first.session_id
        assert entry.service is not first.service


@pytest.mark.asyncio
async def test_second_turn_sees_first_turn(monkeypatch, db_session):
    """Endpoint-level flow, two turns: turn 2 reaches the model with turn 1.

    Mirrors what the chat endpoints do per request — construct a
    ChatAgentRunner, run the turn through run_chat_bounded — against the
    recording fake model, then assert the second LLM request carried the
    first turn and the stored session holds both.
    """
    records: list[list[str]] = []
    created_models: list[RecordingLlm] = []

    def fake_get_model(role: str) -> RecordingLlm:
        model = RecordingLlm()
        created_models.append(model)
        return model

    monkeypatch.setattr(chat_agent, "get_model", fake_get_model)

    first_reply = await run_chat_bounded(
        ChatAgentRunner(db_session, "mem-user", case_id=4),
        "what happened in case 4?",
    )
    second_reply = await run_chat_bounded(
        ChatAgentRunner(db_session, "mem-user", case_id=4),
        "and what did I just ask?",
    )

    assert first_reply == REPLY  # final answer text still extracted
    assert second_reply == REPLY
    assert len(created_models) == 2
    # One RecordingLlm per runner; each recorded the texts of the LlmRequest
    # it was shown (pydantic copies init-provided lists, so the recordings
    # are read off the created instances).
    records = [model.record for model in created_models]
    assert all(len(record) == 1 for record in records)
    first_request, second_request = records[0][0], records[1][0]
    assert any("what happened in case 4?" in text for text in first_request)
    assert any("and what did I just ask?" in text for text in second_request)
    # Memory: the second turn's request includes the first turn's user
    # message (and the assistant's reply to it).
    assert any("what happened in case 4?" in text for text in second_request)
    assert any(REPLY in text for text in second_request)

    # The stored conversation itself holds both turns as session events.
    entry = await get_or_create_chat_session("mem-user", 4)
    session = await entry.service.get_session(
        app_name=chat_agent._CHAT_APP_NAME,
        user_id="mem-user",
        session_id=entry.session_id,
    )
    texts = _session_texts(session)
    assert any("what happened in case 4?" in text for text in texts)
    assert any("and what did I just ask?" in text for text in texts)
    assert any(REPLY in text for text in texts)


@pytest.mark.asyncio
async def test_history_cap_starts_fresh_session(monkeypatch):
    """A conversation past the event cap continues in a fresh session."""
    monkeypatch.setattr(chat_agent, "MAX_CHAT_HISTORY_EVENTS", 2)

    entry = await get_or_create_chat_session("cap-user", None)
    old_session_id = entry.session_id
    session = await entry.service.get_session(
        app_name=chat_agent._CHAT_APP_NAME,
        user_id="cap-user",
        session_id=old_session_id,
    )
    for i in range(2):
        await entry.service.append_event(
            session,
            Event(
                author="user",
                content=types.Content(
                    role="user", parts=[types.Part(text=f"filler {i}")]
                ),
            ),
        )

    refreshed = await get_or_create_chat_session("cap-user", None)

    # Fresh session: new id, empty history; the old one was deleted.
    assert refreshed.session_id != old_session_id
    fresh = await refreshed.service.get_session(
        app_name=chat_agent._CHAT_APP_NAME,
        user_id="cap-user",
        session_id=refreshed.session_id,
    )
    assert len(fresh.events) == 0
    assert (
        await entry.service.get_session(
            app_name=chat_agent._CHAT_APP_NAME,
            user_id="cap-user",
            session_id=old_session_id,
        )
        is None
    )


@pytest.mark.asyncio
async def test_registry_lru_evicts_oldest(monkeypatch):
    """At most MAX_CHAT_SESSIONS conversations are kept, LRU-ordered."""
    monkeypatch.setattr(chat_agent, "MAX_CHAT_SESSIONS", 2)

    await get_or_create_chat_session("lru-a", None)
    await get_or_create_chat_session("lru-b", None)
    assert len(chat_agent._chat_sessions) == 2

    # Touching lru-a makes it the most recently used...
    await get_or_create_chat_session("lru-a", None)

    # ...so adding a third conversation evicts lru-b, not lru-a.
    await get_or_create_chat_session("lru-c", None)
    assert len(chat_agent._chat_sessions) == 2
    assert ("lru-a", "general") in chat_agent._chat_sessions
    assert ("lru-b", "general") not in chat_agent._chat_sessions
    assert ("lru-c", "general") in chat_agent._chat_sessions


@pytest.mark.asyncio
async def test_reset_chat_sessions_clears_registry():
    """reset_chat_sessions() drops every stored conversation."""
    first = await get_or_create_chat_session("reset-user", 5)
    await get_or_create_chat_session("reset-user", 6)

    reset_chat_sessions()

    assert len(chat_agent._chat_sessions) == 0
    recreated = await get_or_create_chat_session("reset-user", 5)
    assert recreated.session_id != first.session_id


@pytest.mark.asyncio
async def test_runner_fn_receives_prompts_and_bypasses_registry(db_session):
    """Injected runner_fn gets each turn's prompt; the ADK path is skipped."""
    seen: list[str] = []

    async def recording_turn(prompt: str) -> str:
        seen.append(prompt)
        return f"echo: {prompt}"

    first = ChatAgentRunner(db_session, "fn-user", case_id=3, runner_fn=recording_turn)
    second = ChatAgentRunner(db_session, "fn-user", case_id=3, runner_fn=recording_turn)

    reply = await run_chat_bounded(first, "turn one")
    assert reply == "echo: turn one"
    reply = await run_chat_bounded(second, "turn two")
    assert reply == "echo: turn two"

    assert seen == ["turn one", "turn two"]
    # The ADK agent is never built and the registry is never touched.
    assert first._agent is None
    assert len(chat_agent._chat_sessions) == 0
