"""Replay mode: serve recorded runs instead of live LLM calls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from who_broke_it_backend.config import settings


class ReplayService:
    """Serve recorded investigation runs for demo mode."""

    def __init__(self):
        self.replay_data: dict[str, Any] | None = None
        if settings.demo_replay:
            replay_path = (
                Path(__file__).parent.parent.parent
                / "docs"
                / "demo"
                / "recorded_run.json"
            )
            if replay_path.exists():
                self.replay_data = json.loads(replay_path.read_text())
            else:
                self.replay_data = None

    def is_replay_available(self) -> bool:
        """Check if replay data is loaded."""
        return self.replay_data is not None

    def get_graph(self, case_id: int) -> dict[str, Any] | None:
        """Return recorded graph for the case."""
        if not self.replay_data:
            return None
        # Match by case_id or return the only case in replay
        cases = self.replay_data.get("cases", [])
        if len(cases) == 1:
            return cases[0].get("graph")
        for case in cases:
            if case.get("case_id") == case_id:
                return case.get("graph")
        return None

    def get_report(self, case_id: int) -> dict[str, Any] | None:
        """Return recorded report for the case."""
        if not self.replay_data:
            return None
        cases = self.replay_data.get("cases", [])
        if len(cases) == 1:
            return cases[0].get("report")
        for case in cases:
            if case.get("case_id") == case_id:
                return case.get("report")
        return None

    def get_job_result(self, job_id: int) -> dict[str, Any] | None:
        """Return recorded job result."""
        if not self.replay_data:
            return None
        jobs = self.replay_data.get("jobs", {})
        return jobs.get(str(job_id))

    def get_trace(self) -> list[dict[str, Any]]:
        """Return recorded agent trace."""
        if not self.replay_data:
            return []
        return self.replay_data.get("agent_trace", [])


# Global instance
replay_service = ReplayService()
