"""Case ownership enforcement.

This module provides request-level ownership checks for cases.

In development mode, a single test user owns all cases.
In production, ownership is strictly enforced and fails closed.
"""

import os

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.case import Case

# Development mode: single test user owns everything
DEV_OWNER_ID = "dev-test-user"


def is_dev_mode() -> bool:
    """Check if running in development mode.

    Development mode is enabled when:
    - DEBUG environment variable is "true" (case-insensitive), OR
    - FORCE_DEV_MODE environment variable is set to "true"

    Returns:
        True if in development mode, False otherwise
    """
    debug = os.environ.get("DEBUG", "false").lower() == "true"
    force_dev = os.environ.get("FORCE_DEV_MODE", "false").lower() == "true"
    return debug or force_dev


class CaseOwnershipError(ValueError):
    """Raised when case ownership check fails."""


class CaseNotFoundError(ValueError):
    """Raised when a case is not found."""


async def get_case_with_ownership_check(
    db: AsyncSession,
    case_id: int,
    owner_id: str | None,
) -> Case:
    """
    Retrieve a case with ownership validation.

    Args:
        db: Database session
        case_id: Case ID to retrieve
        owner_id: Requesting user's owner ID (from auth context)

    Returns:
        The Case object if ownership check passes

    Raises:
        CaseNotFoundError: If case does not exist
        CaseOwnershipError: If ownership check fails
    """
    # Look up the case
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()

    if case is None:
        raise CaseNotFoundError(f"Case {case_id} not found")

    # In dev mode, allow access to all cases but ensure they have an owner
    if is_dev_mode():
        if case.owner_id is None:
            # Assign dev owner on first access
            case.owner_id = DEV_OWNER_ID
        return case

    # Production mode: strict ownership check
    if owner_id is None:
        raise CaseOwnershipError(
            "Authentication required: no owner_id provided in request context"
        )

    if case.owner_id is None:
        # Legacy case without owner - fail closed in production
        raise CaseOwnershipError(
            f"Case {case_id} has no owner record. Access denied for security."
        )

    if case.owner_id != owner_id:
        raise CaseOwnershipError(
            f"Access denied: case {case_id} is owned by {case.owner_id}, not {owner_id}"
        )

    return case


async def assign_case_ownership(
    db: AsyncSession,
    case_id: int,
    owner_id: str,
) -> Case:
    """
    Assign ownership to a case.

    Args:
        db: Database session
        case_id: Case ID
        owner_id: Owner ID to assign

    Returns:
        Updated Case object

    Raises:
        CaseNotFoundError: If case does not exist
    """
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()

    if case is None:
        raise CaseNotFoundError(f"Case {case_id} not found")

    case.owner_id = owner_id
    await db.flush()
    return case


def get_owner_id_from_request(
    dev_owner_id: str = DEV_OWNER_ID,
) -> str:
    """
    Extract owner ID from request context.

    In production, this should be called after authentication middleware
    has validated the user and set the owner_id in the request state.

    Args:
        dev_owner_id: Owner ID to use in development mode

    Returns:
        Owner ID string

    Raises:
        CaseOwnershipError: If not in dev mode and no owner context available
    """
    if is_dev_mode():
        return dev_owner_id

    # In production, owner_id must come from authenticated request context
    # This is a placeholder - actual implementation depends on auth middleware
    raise CaseOwnershipError(
        "Production mode requires authenticated request context with owner_id"
    )
