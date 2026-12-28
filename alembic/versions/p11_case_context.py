"""Case context table (infrastructure context from chat).

Adds a case_context table to store infrastructure context collected
via the chat agent during investigation scoping. This context includes:
- Critical assets/systems
- Network zones
- MFA/EDR presence
- Normal admin account patterns
- Backup schedule

The context is used by Behavioural and Attack Path agents to ground
their analysis in the organisation's actual environment.
"""

import sqlalchemy as sa
from datetime import datetime

from alembic import op

revision = "p11_case_context"
down_revision = "p10b_knowledge_graph"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "case_context",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.Integer(),
            sa.ForeignKey("cases.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "critical_assets",
            sa.Text(),
            nullable=True,
            comment="Comma-separated or JSON list of critical assets/systems",
        ),
        sa.Column(
            "network_zones",
            sa.Text(),
            nullable=True,
            comment="Network zone descriptions (DMZ, internal, restricted, etc.)",
        ),
        sa.Column(
            "mfa_present",
            sa.Boolean(),
            nullable=True,
            comment="Whether MFA is enforced in the environment",
        ),
        sa.Column(
            "edr_present",
            sa.Boolean(),
            nullable=True,
            comment="Whether EDR is deployed",
        ),
        sa.Column(
            "normal_admin_accounts",
            sa.Text(),
            nullable=True,
            comment="Known legitimate admin account patterns or names",
        ),
        sa.Column(
            "backup_schedule",
            sa.Text(),
            nullable=True,
            comment="Backup schedule and retention policy",
        ),
        sa.Column(
            "additional_context",
            sa.Text(),
            nullable=True,
            comment="Any other infrastructure context the user provided",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("case_id", name="uq_case_context_case_id"),
    )
    op.create_index(
        "ix_case_context_case_id",
        "case_context",
        ["case_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_case_context_case_id", table_name="case_context")
    op.drop_table("case_context")
