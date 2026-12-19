from typing import Annotated

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from who_broke_it_backend.database import get_db
from who_broke_it_backend.database.connection import check_database_connection

router = APIRouter(prefix="/health", tags=["health"])


class ApplicationHealth(BaseModel):
    """Application health status."""

    status: str = Field(..., description="Health status: healthy, degraded, unhealthy")
    version: str = Field(..., description="Application version")


class DatabaseHealth(BaseModel):
    """Database health status."""

    status: str = Field(..., description="Health status: healthy, degraded, unhealthy")
    connection: str = Field(..., description="Connection status details")


class FullHealthResponse(BaseModel):
    """Full health check response."""

    application: ApplicationHealth
    database: DatabaseHealth


@router.get(
    "",
    response_model=ApplicationHealth,
    status_code=status.HTTP_200_OK,
    summary="Application health check",
    description="Check if the application is running.",
)
def application_health() -> ApplicationHealth:
    """
    Application health check endpoint.

    Returns the application status without checking database connectivity.
    """
    return ApplicationHealth(
        status="healthy",
        version="0.1.0",
    )


@router.get(
    "/db",
    response_model=DatabaseHealth,
    status_code=status.HTTP_200_OK,
    summary="Database health check",
    description="Check database connectivity.",
)
def database_health(
    db: Annotated[Session | None, Depends(get_db)] = None,
) -> DatabaseHealth:
    """
    Database health check endpoint.

    Tests database connectivity by executing a simple query.
    """
    if db is None:
        return DatabaseHealth(
            status="unhealthy",
            connection="Database session not available",
        )

    try:
        # Use the connection check utility
        check_database_connection()
        return DatabaseHealth(
            status="healthy",
            connection="Database connection successful",
        )
    except Exception as e:  # noqa: BLE001 - Health checks should catch all errors
        return DatabaseHealth(
            status="unhealthy",
            connection=f"Database connection failed: {e!s}",
        )


@router.get(
    "/full",
    response_model=FullHealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Full health check",
    description="Check both application and database health.",
)
def full_health(
    db: Annotated[Session | None, Depends(get_db)] = None,
) -> FullHealthResponse:
    """
    Full health check endpoint.

    Returns both application and database health status.
    """
    app_health = application_health()

    if db is None:
        db_health = DatabaseHealth(
            status="unhealthy",
            connection="Database session not available",
        )
    else:
        try:
            check_database_connection()
            db_health = DatabaseHealth(
                status="healthy",
                connection="Database connection successful",
            )
        except Exception as e:  # noqa: BLE001 - Health checks should catch all errors
            db_health = DatabaseHealth(
                status="unhealthy",
                connection=f"Database connection failed: {e!s}",
            )

    return FullHealthResponse(
        application=app_health,
        database=db_health,
    )
