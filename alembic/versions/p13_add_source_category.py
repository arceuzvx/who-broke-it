"""Add source_category to events table.

Revision ID: p13_add_source_category
Revises: p12_agent_run_mode
Create Date: 2026-12-28

"""

import sqlalchemy as sa

from alembic import op

revision = "p13_add_source_category"
down_revision = "p12_agent_run_mode"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add source_category column to events table."""
    op.add_column(
        "events",
        sa.Column(
            "source_category",
            sa.String(50),
            nullable=False,
            server_default="unknown",
            comment="Source category: email, endpoint, firewall, ids, auth, cloud, application, unknown",
        ),
    )
    op.create_index("ix_events_source_category", "events", ["source_category"])


def downgrade() -> None:
    """Remove source_category column from events table."""
    op.drop_index("ix_events_source_category", table_name="events")
    op.drop_column("events", "source_category")
