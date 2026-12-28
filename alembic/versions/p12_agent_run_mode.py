"""Agent-run mode and parse_failures columns.

Adds mode (llm/heuristic/deterministic) and parse_failures count to agent_runs
for better trace visibility.
"""

import sqlalchemy as sa

from alembic import op

revision = "p12_agent_run_mode"
down_revision = "p11_case_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agent_runs",
        sa.Column(
            "mode",
            sa.String(50),
            nullable=True,
            comment="Execution mode: 'llm', 'heuristic', or 'deterministic'",
        ),
    )
    op.add_column(
        "agent_runs",
        sa.Column(
            "parse_failures",
            sa.Integer(),
            nullable=True,
            comment="Count of JSON parse failures during LLM output parsing",
        ),
    )


def downgrade() -> None:
    op.drop_column("agent_runs", "parse_failures")
    op.drop_column("agent_runs", "mode")
