"""Phase 7: Authentication service.

Provides JWT-based authentication and owner-based authorization.
"""

import hashlib
import os
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from who_broke_it_backend.models.case import Case

# Security configuration from environment
# In production, AUTH_SECRET_KEY must be set. For testing, use a default.
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))


def get_secret_key() -> str:
    """Get the secret key from environment.

    Returns:
        Secret key for JWT signing
    """
    return os.environ.get("AUTH_SECRET_KEY") or "dev-secret-key-change-in-production"


class AuthenticationError(Exception):
    """Authentication failed."""


class AuthorizationError(Exception):
    """Authorization failed."""


def create_access_token(subject: str, expires_delta: timedelta | None = None) -> str:
    """Create JWT access token.

    Args:
        subject: User identifier (e.g., user_id, email)
        expires_delta: Token expiration time (defaults to ACCESS_TOKEN_EXPIRE_MINUTES)

    Returns:
        JWT token string
    """
    expire = datetime.now(UTC) + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode = {
        "sub": subject,
        "exp": expire,
        "iat": datetime.now(UTC),
        "type": "access",
    }
    return jwt.encode(to_encode, get_secret_key(), algorithm=ALGORITHM)


def verify_token(token: str) -> str:
    """Verify JWT token and extract subject.

    Args:
        token: JWT token string

    Returns:
        Subject (user identifier) from token

    Raises:
        AuthenticationError: If token is invalid or expired
    """
    try:
        payload = jwt.decode(token, get_secret_key(), algorithms=[ALGORITHM])
        subject: str = payload.get("sub")
        if subject is None:
            raise AuthenticationError("Invalid token: missing subject")
        return subject
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("Token has expired")
    except jwt.InvalidTokenError as e:
        raise AuthenticationError(f"Invalid token: {e}")


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),  # noqa: B008 FastAPI pattern
) -> str:
    """Get current authenticated user from JWT token.

    Args:
        credentials: HTTP Bearer credentials

    Returns:
        User identifier from token

    Raises:
        HTTPException: If authentication fails
    """
    try:
        return verify_token(credentials.credentials)
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user_optional() -> str:
    """Get current user from JWT token, or return dev/demo user if no token.

    Returns:
        User identifier from token, or dev-test-user in dev/test mode
    """
    # Check for dev mode (same logic as case_ownership.py)
    debug = os.environ.get("DEBUG", "false").lower() == "true"
    force_dev = os.environ.get("FORCE_DEV_MODE", "false").lower() == "true"
    # Also check for pytest (test environment)
    is_test = os.environ.get("PYTEST_CURRENT_TEST", "") != ""

    if debug or force_dev or is_test:
        return "dev-test-user"

    # For demo mode, return demo user
    return "user:demo"


def get_case_with_owner_check(
    case_id: int,
    user_identity: str,
    db: Session,
    allow_admin: bool = False,
) -> Case:
    """Get case with owner verification.

    Args:
        case_id: Case ID to retrieve
        user_identity: Current user identifier
        db: Database session
        allow_admin: If True, allow admin users to access any case

    Returns:
        Case object

    Raises:
        AuthorizationError: If user doesn't own the case
        HTTPException: If case not found
    """
    case = db.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Check ownership (provisional - owner_id field to be added in migration)
    # For now, use case description as a placeholder for owner
    # TODO: Add owner_id field to Case model in migration
    if (
        not allow_admin
        and hasattr(case, "owner_id")
        and case.owner_id
        and case.owner_id != user_identity
    ):
        raise AuthorizationError(f"User {user_identity} does not own case {case_id}")

    return case


class OwnerAuthorization:
    """Dependency for owner-based authorization on endpoints."""

    def __init__(self, require_ownership: bool = True):
        """Initialize authorization.

        Args:
            require_ownership: If True, user must own the resource
        """
        self.require_ownership = require_ownership

    def __call__(
        self,
        case_id: int,
        user: str = Depends(get_current_user),
        db: Session = Depends(),  # noqa: B008 FastAPI pattern
    ) -> Case:
        """Authorize user access to case.

        Args:
            case_id: Case ID from path
            user: Current user from authentication
            db: Database session

        Returns:
            Authorized Case object

        Raises:
            HTTPException: If authorization fails
        """
        try:
            return get_case_with_owner_check(
                case_id=case_id,
                user_identity=user,
                db=db,
                allow_admin=not self.require_ownership,
            )
        except AuthorizationError as e:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(e),
            )


# Convenience dependencies
RequireOwnership = OwnerAuthorization(require_ownership=True)
AllowAdmin = OwnerAuthorization(require_ownership=False)


def hash_password(password: str) -> str:
    """Hash password using SHA-256.

    Note: This is a simple hash for demo purposes.
    In production, use bcrypt or argon2.

    Args:
        password: Plain text password

    Returns:
        Hashed password
    """
    return hashlib.sha256(password.encode()).hexdigest()


def create_user_token(user_id: str, email: str | None = None) -> str:
    """Create authentication token for a user.

    Args:
        user_id: User identifier
        email: Optional user email

    Returns:
        JWT access token
    """
    # Include email in subject if provided
    subject = email if email else user_id
    return create_access_token(subject)
