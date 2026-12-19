"""Base agent class and tool interfaces."""

import asyncio
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any, TypeVar

from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.agents.schemas import (
    AgentTask,
    AgentTaskResult,
    TaskStatus,
)

# Type variable for agent-specific request/response types
RequestT = TypeVar("RequestT")
ResponseT = TypeVar("ResponseT")


class AgentTool(ABC):
    """Base class for agent tools."""

    name: str
    description: str
    is_read_only: bool = True

    @abstractmethod
    async def execute(self, case_id: int, **kwargs: Any) -> dict:
        """Execute the tool."""


class BaseAgent[RequestT, ResponseT](ABC):
    """
    Base class for all agents.

    Provides common functionality:
    - Task execution with bounds
    - Case-scoped database access
    - Structured input/output
    - Execution tracking
    """

    agent_type: str
    description: str

    def __init__(
        self,
        db_session: AsyncSession,
        timeout_seconds: int = 300,
        max_iterations: int = 10,
    ):
        """
        Initialize base agent.

        Args:
            db_session: Async database session (case-scoped)
            timeout_seconds: Maximum execution time
            max_iterations: Maximum iteration count for loops
        """
        self.db = db_session
        self.timeout_seconds = timeout_seconds
        self.max_iterations = max_iterations
        self._execution_start: datetime | None = None
        self._iteration_count = 0

    def _check_timeout(self) -> None:
        """Check if execution has timed out."""
        if self._execution_start is None:
            return

        elapsed = (datetime.now(UTC) - self._execution_start).total_seconds()
        if elapsed > self.timeout_seconds:
            raise TimeoutError(
                f"Agent execution exceeded {self.timeout_seconds}s timeout"
            )

    def _check_iterations(self) -> None:
        """Check if iteration limit reached."""
        self._iteration_count += 1
        if self._iteration_count > self.max_iterations:
            raise RuntimeError(
                f"Agent exceeded maximum iterations ({self.max_iterations})"
            )

    def _reset_counters(self) -> None:
        """Reset execution counters."""
        self._execution_start = None
        self._iteration_count = 0

    async def execute_task(self, task: AgentTask) -> AgentTaskResult:
        """
        Execute a task with bounds checking.

        Args:
            task: Task to execute

        Returns:
            Task execution result
        """
        self._reset_counters()
        self._execution_start = datetime.now(UTC)

        start_time = datetime.now(UTC)

        try:
            # Execute with timeout
            result = await asyncio.wait_for(
                self._execute_task_internal(task),
                timeout=self.timeout_seconds,
            )

            execution_time = (datetime.now(UTC) - start_time).total_seconds() * 1000
            result.execution_time_ms = execution_time
            result.iteration_count = self._iteration_count

            return result

        except TimeoutError as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Timeout: {e!s}",
                execution_time_ms=(datetime.now(UTC) - start_time).total_seconds()
                * 1000,
            )
        except RuntimeError as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Iteration limit: {e!s}",
                execution_time_ms=(datetime.now(UTC) - start_time).total_seconds()
                * 1000,
            )
        except (ValueError, KeyError, TypeError) as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Invalid input: {e!s}",
                execution_time_ms=(datetime.now(UTC) - start_time).total_seconds()
                * 1000,
            )
        except Exception as e:  # noqa: BLE001 - Catch-all for unexpected agent errors
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Unexpected error: {e!s}",
                execution_time_ms=(datetime.now(UTC) - start_time).total_seconds()
                * 1000,
            )

    @abstractmethod
    async def _execute_task_internal(self, task: AgentTask) -> AgentTaskResult:
        """
        Internal task execution logic.

        Must be implemented by subclasses.

        Args:
            task: Task to execute

        Returns:
            Task result
        """

    def _validate_case_scope(self, case_id: int, query_case_id: int) -> None:
        """
        Validate that query is scoped to correct case.

        Args:
            case_id: Expected case ID
            query_case_id: Case ID from query

        Raises:
            ValueError: If case IDs don't match
        """
        if case_id != query_case_id:
            raise ValueError(
                f"Case mismatch: expected {case_id}, got {query_case_id}. "
                "Cross-case access is not permitted.",
            )
