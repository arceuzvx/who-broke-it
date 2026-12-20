"""Phase 7: Authentication routes.

Provides login, token refresh, and user info endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer
from pydantic import BaseModel

from who_broke_it_backend.services.auth import (
    create_user_token,
    get_current_user,
)

router = APIRouter()

security = HTTPBearer()


class LoginRequest(BaseModel):
    """Login request model."""

    user_id: str
    password: str


class LoginResponse(BaseModel):
    """Login response model."""

    access_token: str
    token_type: str = "bearer"
    user_id: str


class UserInfoResponse(BaseModel):
    """User info response model."""

    user_id: str
    is_authenticated: bool


@router.post("/auth/login", response_model=LoginResponse)
def login(request: LoginRequest):
    """Authenticate user and return access token.

    Note: This is a simplified auth for demo purposes.
    In production, this would validate against a user database.

    Args:
        request: Login credentials

    Returns:
        Access token and user info

    Raises:
        HTTPException: If credentials are invalid
    """
    # Simple validation (in production, check against user database)
    if not request.user_id or not request.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Create token
    token = create_user_token(request.user_id)

    return LoginResponse(
        access_token=token,
        user_id=request.user_id,
    )


@router.get("/auth/me", response_model=UserInfoResponse)
def get_current_user_info(
    user: str = Depends(get_current_user),
):
    """Get current authenticated user info.

    Args:
        user: Current user from JWT token

    Returns:
        User information
    """
    return UserInfoResponse(
        user_id=user,
        is_authenticated=True,
    )


@router.post("/auth/register", response_model=LoginResponse)
def register(request: LoginRequest):
    """Register a new user and return access token.

    Note: This is a simplified registration for demo purposes.
    In production, this would create a user record with hashed password.

    Args:
        request: Registration credentials

    Returns:
        Access token and user info
    """
    # In production:
    # 1. Validate password strength
    # 2. Check if user already exists
    # 3. Hash password with bcrypt/argon2
    # 4. Store user in database
    # 5. Return token

    # For demo: just create token
    token = create_user_token(request.user_id)

    return LoginResponse(
        access_token=token,
        user_id=request.user_id,
    )
