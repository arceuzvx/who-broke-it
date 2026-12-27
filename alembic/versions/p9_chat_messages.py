"""Add chat_messages table (durable conversation history).

Durable copy of chat conversations: the ADK session registry keeps turns in
process memory; this table lets a fresh process replay recent turns so
conversations survive restarts. See agents/chat_agent.py for the replay path.
"""

import sqlalchemy as sa

from alembic import op

revision = "p9_chat_messages"
down_revision = "p8_schema_mappings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "chat_messages",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("thread_id", sa.String(length=200), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_chat_messages_thread_created",
        "chat_messages",
        ["thread_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_chat_messages_thread_created", table_name="chat_messages")
    op.drop_table("chat_messages")
