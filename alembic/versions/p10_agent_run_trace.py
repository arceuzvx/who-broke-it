"""Agent-run trace columns (per-agent input/output/llm_used/duration).

The investigation pipeline writes one agent_runs row per stage; the report
service reads them back as the "agent trace" shown in demos. Adds the fields
the trace needs that the model did not carry: output_summary, llm_used,
duration_ms.
"""

import sqlalchemy as sa

from alembic import op

revision = "p10_agent_run_trace"
down_revision = "p9_chat_messages"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agent_runs",
        sa.Column(
            "output_summary",
            sa.Text(),
            nullable=True,
            comment="Human-readable summary of what the agent produced",
        ),
    )
    op.add_column(
        "agent_runs",
        sa.Column(
            "llm_used",
            sa.Boolean(),
            nullable=True,
            comment="True when the LLM stage produced the interpretation; "
            "False/null = deterministic heuristic path",
        ),
    )
    op.add_column(
        "agent_runs",
        sa.Column(
            "duration_ms",
            sa.Integer(),
            nullable=True,
            comment="Stage wall-clock duration in milliseconds",
        ),
    )


def downgrade() -> None:
    op.drop_column("agent_runs", "duration_ms")
    op.drop_column("agent_runs", "llm_used")
    op.drop_column("agent_runs", "output_summary")
