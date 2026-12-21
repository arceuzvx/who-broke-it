"""Phase 6: Chat entry point for investigations.

P6-03: Chat interface for starting investigations and viewing reports.
"""

from dataclasses import dataclass

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from who_broke_it_backend.database.session import DbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.services.auth import get_current_user_optional

router = APIRouter()


@dataclass
class ChatMessage:
    """A chat message in the conversation."""

    role: str  # user, assistant, system
    content: str
    timestamp: str


@router.post("/chat/investigate")
def chat_start_investigation(
    message: str,
    user_identity: str = "anonymous",  # Placeholder until auth
    db: DbSession = Depends,
):
    """P6-03: Chat entry point for starting investigations.

    Accepts natural language queries and:
    - Creates new investigation cases
    - Returns case ID for follow-up
    - Provides initial guidance

    Example messages:
    - "Investigate suspicious login activity for user bob"
    - "Start investigation for case #123"
    - "Show me the report for case #456"
    """
    message_lower = message.lower()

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
            case = db.execute(
                select(Case).where(Case.id == int(case_id))
            ).scalar_one_or_none()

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
    db.commit()
    db.refresh(case)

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
def chat_list_cases(
    user_identity: str = "anonymous",
    limit: int = 10,
    db: DbSession = Depends,
):
    """P6-03: List cases accessible to the user.

    Returns cases scoped to user's identity.
    Currently returns all cases (auth deferred to Phase 7).
    """
    result = db.execute(select(Case).order_by(Case.created_at.desc()).limit(limit))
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
def get_chat_history(
    case_id: int,
    user_identity: str = Depends(get_current_user_optional),
    db: DbSession = Depends,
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
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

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
def chat_case_message(
    case_id: int,
    message: str,
    user_identity: str = Depends(get_current_user_optional),
    db: DbSession = Depends,
):
    """P6-03: Send a message about a specific case.

    Provides contextual chat about an investigation.
    """
    # Verify case exists
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership
    if case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    message_lower = message.lower()

    # Handle different query types
    if "summary" in message_lower or "what happened" in message_lower:
        return {
            "response": f"Case #{case_id}: {case.name}. Status: {case.status}. Use /cases/{case_id}/report for full details.",
            "case_id": case_id,
            "suggested_actions": ["view_report", "view_findings", "view_timeline"],
        }

    elif "finding" in message_lower or "conclusion" in message_lower:
        return {
            "response": f"To view findings for case #{case_id}, use GET /cases/{case_id}/findings or GET /cases/{case_id}/report",
            "case_id": case_id,
            "suggested_actions": ["view_findings", "view_report"],
        }

    elif "evidence" in message_lower or "upload" in message_lower:
        return {
            "response": f"To upload evidence for case #{case_id}, use POST /cases/{case_id}/evidence with your evidence data.",
            "case_id": case_id,
            "suggested_actions": ["upload_evidence"],
        }

    elif "investigate" in message_lower or "run" in message_lower:
        return {
            "response": f"To run the investigation pipeline for case #{case_id}, use POST /cases/{case_id}/investigate. This will analyze all evidence and generate findings.",
            "case_id": case_id,
            "suggested_actions": ["run_investigation"],
        }

    else:
        return {
            "response": f"I can help you with case #{case_id}. Try asking about: summary, findings, evidence, or running the investigation.",
            "case_id": case_id,
            "suggested_actions": [
                "view_summary",
                "view_findings",
                "upload_evidence",
                "run_investigation",
            ],
        }
