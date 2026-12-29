"""Phase 6: Chat entry point for investigations.

P6-03: Chat interface for starting investigations and viewing reports.
"""

from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select

from who_broke_it_backend.agents.chat_agent import chat_llm_enabled
from who_broke_it_backend.database.session import AsyncDbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.services.auth import get_current_user_optional

router = APIRouter()


@dataclass
class ChatMessage:
    """A chat message in the conversation."""

    role: str  # user, assistant, system
    content: str
    timestamp: str


class ChatMessageBody(BaseModel):
    """Optional JSON body: {"message": "..."} — query param also accepted."""

    message: str


@router.post("/chat/investigate")
async def chat_start_investigation(
    db: AsyncDbSession,
    message: str | None = Query(default=None),
    body: ChatMessageBody | None = Body(default=None),  # noqa: B008 - FastAPI DI pattern
    user_identity: str = Depends(get_current_user_optional),
):
    """P6-03 + Phase B: conversational entry point.

    With Adaption inference configured, this runs the root chat agent — an
    LLM with narrow, ownership-scoped tools (create cases, list cases, run
    investigations, read evidence-cited findings). Without an API key it
    degrades to the deterministic keyword router below.
    """
    user_id = user_identity or "anonymous"
    text = message or (body.message if body else None)
    if not text:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail='Provide a message (JSON body {"message": ...} or ?message=)',
        )

    if chat_llm_enabled():
        from who_broke_it_backend.agents.chat_agent import (
            CHAT_TIMEOUT_SECONDS,
            ChatAgentRunner,
            run_chat_bounded,
        )

        runner = ChatAgentRunner(db, user_id)
        reply = await run_chat_bounded(runner, text, timeout=CHAT_TIMEOUT_SECONDS)
        if reply is not None:
            return {"response": reply, "action": "chat", "llm": True}

        # LLM configured but the turn failed: say so plainly instead of
        # silently substituting the keyword router (a canned API-doc reply
        # reads as "the chat is broken" — observed live 2026-12-28).
        return {
            "response": (
                "Sorry — I couldn't complete that reply (the assistant had a "
                "problem, not you). Please try again in a moment."
            ),
            "action": "chat_error",
            "llm": True,
        }

    return await _keyword_router(text, user_id, db)


async def _keyword_router(
    message: str,
    user_identity: str,
    db: AsyncDbSession,
    case: Case | None = None,
) -> dict[str, Any]:
    """Deterministic fallback router (no LLM configured)."""
    message_lower = message.lower()

    # Case-scoped branches (when the message belongs to a case)
    if case is not None:
        if "summary" in message_lower or "what happened" in message_lower:
            return {
                "response": (
                    f"Case #{case.id}: {case.name}. Status: {case.status}. "
                    "Use GET /cases/{id}/report for the full evidence-backed report."
                ),
                "action": "case_summary",
                "case_id": case.id,
                "suggested_actions": ["view_report", "view_findings", "view_timeline"],
            }
        if "finding" in message_lower or "conclusion" in message_lower:
            return {
                "response": (
                    f"Findings for case #{case.id} are available via "
                    "GET /cases/{id}/report (verifier verdicts and evidence "
                    "citations included)."
                ),
                "action": "view_findings",
                "case_id": case.id,
            }
        if "evidence" in message_lower or "upload" in message_lower:
            return {
                "response": (
                    "Upload evidence with POST /cases/{id}/evidence (multipart "
                    "file). It is hashed, stored immutably, and normalised — "
                    "unknown schemas go through the schema-mapper approval flow."
                ),
                "action": "upload_evidence",
                "case_id": case.id,
            }
        if "investigat" in message_lower:
            return {
                "response": (
                    f"Run POST /cases/{case.id}/investigate to execute the "
                    "pipeline (behavioural, forensic, attack path, skeptic, "
                    "verifier). Findings are persisted and appear in the report."
                ),
                "action": "run_investigation",
                "case_id": case.id,
            }

    # Check if user wants to see a report
    if "report" in message_lower and "case" in message_lower:
        # Extract case ID (simple parsing - would be more robust in prod)
        import re

        case_match = re.search(r"case [#:]?(\d+)", message_lower)
        if case_match:
            case_id = case_match.group(1)
            return {
                "response": f"To view the report for case #{case_id}, use the /cases/{case_id}/report endpoint.",
                "action": "view_report",
                "case_id": case_id,
                "next_steps": [
                    f"GET /cases/{case_id}/report",
                    f"GET /cases/{case_id}/report/download",
                ],
            }

    # Check if user wants status of existing case
    if "status" in message_lower and "case" in message_lower:
        import re

        case_match = re.search(r"case [#:]?(\d+)", message_lower)
        if case_match:
            case_id = case_match.group(1)
            # Check if case exists
            case = await db.get(Case, int(case_id))

            if case:
                return {
                    "response": f"Case #{case_id} '{case.name}' is currently {case.status}. Created at {case.created_at.isoformat()}.",
                    "action": "view_status",
                    "case_id": case_id,
                    "case_status": case.status,
                    "next_steps": [
                        f"GET /cases/{case_id}/report",
                        f"GET /cases/{case_id}/findings",
                    ],
                }
            else:
                return {
                    "response": f"Case #{case_id} not found.",
                    "action": "case_not_found",
                }

    # Default: create new investigation
    # Extract potential entity names from message (simple keyword extraction)
    entities = []
    if "user" in message_lower:
        import re

        user_matches = re.findall(r"user[:\s]+(\w+)", message_lower)
        entities.extend([f"user:{u}" for u in user_matches])

    # Create new case
    case = Case(
        name=f"Investigation: {message[:50]}...",
        description=message,
        status="open",
    )
    db.add(case)
    await db.commit()
    await db.refresh(case)

    return {
        "response": f"Investigation started! Case #{case.id} created. You can now upload evidence and run the investigation pipeline.",
        "action": "create_case",
        "case_id": str(case.id),
        "case_name": case.name,
        "entities_detected": entities,
        "next_steps": [
            f"POST /cases/{case.id}/evidence (upload evidence)",
            f"POST /cases/{case.id}/investigate (run pipeline)",
            f"GET /cases/{case.id}/report (view report)",
        ],
    }


@router.get("/chat/cases")
async def chat_list_cases(
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
    limit: int = 10,
):
    """P6-03: List cases accessible to the user.

    Returns cases scoped to user's identity.
    Currently returns all cases (auth deferred to Phase 7).
    """
    result = await db.execute(
        select(Case).order_by(Case.created_at.desc()).limit(limit)
    )
    cases = result.scalars().all()

    return {
        "cases": [
            {
                "id": str(case.id),
                "name": case.name,
                "description": case.description,
                "status": case.status,
                "created_at": case.created_at.isoformat(),
            }
            for case in cases
        ],
        "total": len(cases),
        "limit": limit,
    }


@router.get("/chat/case/{case_id}")
async def get_chat_history(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """Get chat history for a case.

    Args:
        case_id: Case ID
        user_identity: Current user from JWT token
        db: Database session

    Returns:
        Chat messages (placeholder - in production would load from DB)
    """
    # Verify case exists and user owns it
    case = await db.get(Case, case_id)

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    # Placeholder: Return empty chat history
    # In production, load from conversation storage
    return []


@router.post("/chat/case/{case_id}/message")
async def chat_case_message(
    case_id: int,
    db: AsyncDbSession,
    message: str | None = Query(default=None),
    body: ChatMessageBody | None = Body(default=None),  # noqa: B008 - FastAPI DI pattern
    user_identity: str = Depends(get_current_user_optional),
):
    """Phase B: conversational chat scoped to one of the user's cases.

    With Adaption inference configured, this runs the root chat agent with
    case context. Without an API key it degrades to the deterministic
    keyword router below.
    """
    user_id = user_identity or "anonymous"
    text = message or (body.message if body else None)

    if chat_llm_enabled():
        from who_broke_it_backend.agents.chat_agent import (
            CHAT_TIMEOUT_SECONDS,
            ChatAgentRunner,
            run_chat_bounded,
        )

        # Case context reaches the agent through session state (the runner
        # stores it); the message text itself stays verbatim so conversation
        # history isn't polluted with "[Case #N]" prefixes.
        runner = ChatAgentRunner(db, user_id, case_id=case_id)
        reply = await run_chat_bounded(runner, text, timeout=CHAT_TIMEOUT_SECONDS)
        if reply is not None:
            return {
                "response": reply,
                "action": "chat",
                "case_id": case_id,
                "llm": True,
            }

        return {
            "response": (
                "Sorry — I couldn't complete that reply (the assistant had a "
                "problem, not you). Please try again in a moment."
            ),
            "action": "chat_error",
            "case_id": case_id,
            "llm": True,
        }

    # Keyword router fallback
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )
    if case.owner_id != user_id and case.owner_id is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_id} does not own case {case_id}",
        )

    return await _keyword_router(text or message, user_id, db, case=case)
