"""Tests for the chat entry point (P6-03 keyword router + Phase B agent).

The chat endpoints are async and read through AsyncDbSession; these tests run
the app with dependency overrides pointing at a shared file-based SQLite DB,
and force the offline (keyword-router) path — the chat agent itself is
covered separately with injected fakes.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.main import app
from who_broke_it_backend.models.case import Case

USER = "chat-tester"


@pytest.fixture(scope="module")
def chat_db(tmp_path_factory):
    """Shared file-based SQLite DB for the app (async) and seeding (sync)."""
    db_file = tmp_path_factory.mktemp("chat") / "chat.db"
    async_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")

    import asyncio

    async def _create_tables():
        async with async_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_create_tables())
    sync_maker = sessionmaker(create_engine(f"sqlite:///{db_file}"))

    from who_broke_it_backend.database.session import get_async_db
    from who_broke_it_backend.services.auth import get_current_user_optional

    async def override_async_db():
        maker = async_sessionmaker(async_engine, expire_on_commit=False)
        async with maker() as session:
            yield session

    app.dependency_overrides[get_async_db] = override_async_db
    app.dependency_overrides[get_current_user_optional] = lambda: USER

    yield sync_maker

    app.dependency_overrides.clear()

    async def _dispose():
        await async_engine.dispose()

    asyncio.run(_dispose())


@pytest.fixture(scope="module")
def client(chat_db):
    with TestClient(app) as test_client:
        yield test_client


def seed_case(sync_maker, name: str, owner: str | None = USER) -> int:
    session = sync_maker()
    try:
        case = Case(name=name, description="chat test", owner_id=owner)
        session.add(case)
        session.commit()
        session.refresh(case)
        return case.id
    finally:
        session.close()


def test_chat_start_investigation(client):
    response = client.post(
        "/chat/investigate",
        params={"message": "Investigate suspicious login activity for user bob"},
    )
    data = response.json()
    assert response.status_code == 200
    assert "response" in data
    assert "case_id" in data


def test_chat_detects_entities(client):
    response = client.post(
        "/chat/investigate",
        params={"message": "alice and bob logged in at midnight"},
    )
    data = response.json()
    assert "entities_detected" in data


def test_chat_view_report_request(client, chat_db):
    case_id = seed_case(chat_db, "Report request case")
    response = client.post(
        "/chat/investigate",
        params={"message": f"Show me the report for case {case_id}"},
    )
    data = response.json()
    assert data["action"] == "view_report"
    assert str(case_id) in str(data["case_id"])


def test_chat_view_status_request(client, chat_db):
    case_id = seed_case(chat_db, "Status request case")
    response = client.post(
        "/chat/investigate",
        params={"message": f"What is the status of case {case_id}?"},
    )
    data = response.json()
    assert "status" in str(data).lower() or "response" in data


def test_list_cases(client, chat_db):
    seed_case(chat_db, "Listable case")
    response = client.get("/chat/cases", params={"limit": 10})
    data = response.json()
    assert "cases" in data
    assert data["total"] >= 1


def test_case_message_summary(client, chat_db):
    case_id = seed_case(chat_db, "Summary case")
    response = client.post(
        f"/chat/case/{case_id}/message", params={"message": "give me a summary"}
    )
    data = response.json()
    assert "response" in data
    assert str(case_id) in str(data.get("case_id", case_id))


def test_case_message_findings(client, chat_db):
    case_id = seed_case(chat_db, "Findings message case")
    response = client.post(
        f"/chat/case/{case_id}/message", params={"message": "what are the findings?"}
    )
    data = response.json()
    assert "response" in data


def test_case_message_evidence(client, chat_db):
    case_id = seed_case(chat_db, "Evidence message case")
    response = client.post(
        f"/chat/case/{case_id}/message", params={"message": "show me the evidence"}
    )
    data = response.json()
    assert "response" in data


def test_case_message_investigate(client, chat_db):
    case_id = seed_case(chat_db, "Investigate message case")
    response = client.post(
        f"/chat/case/{case_id}/message", params={"message": "run the investigation"}
    )
    data = response.json()
    assert "response" in data
    assert "run_investigation" in str(data)


def test_case_message_not_found(client):
    response = client.post("/chat/case/999999/message", params={"message": "summary"})
    assert response.status_code == 404


def test_case_message_other_users_case_blocked(client, chat_db):
    case_id = seed_case(chat_db, "Other user case", owner="someone-else")
    response = client.post(
        f"/chat/case/{case_id}/message", params={"message": "summary"}
    )
    assert response.status_code == 403


@pytest.fixture(autouse=True)
def _offline_chat(monkeypatch):
    """Force the keyword-router path: the chat agent is covered separately
    with injected fakes; unit tests must not make real LLM calls."""
    from who_broke_it_backend.api.routes import chat as chat_routes
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)
    monkeypatch.setattr(chat_routes, "chat_llm_enabled", lambda: False)
