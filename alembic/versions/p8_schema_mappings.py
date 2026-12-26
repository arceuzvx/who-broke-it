"""Add schema_mappings table (P: schema mapper layer).

LLM-proposed, human-approved normalisation mappings for unknown data schemas.
The LLM proposes the mapping artifact; a deterministic executor applies it.
"""

import sqlalchemy as sa

from alembic import op

revision = "p8_schema_mappings"
down_revision = "p3_correlation_engine_complete"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "schema_mappings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "schema_fingerprint", sa.String(length=64), nullable=False, index=True
        ),
        sa.Column("source_type_hint", sa.String(length=100), nullable=True),
        sa.Column("mapping_json", sa.JSON(), nullable=False),
        sa.Column("sample_digest", sa.String(length=64), nullable=False),
        sa.Column("validation_errors", sa.JSON(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("model_name", sa.String(length=100), nullable=True),
        sa.Column(
            "status", sa.String(length=20), nullable=False, server_default="proposed"
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("approved_by", sa.String(length=100), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_schema_mappings_fingerprint_status",
        "schema_mappings",
        ["schema_fingerprint", "status"],
    )


def downgrade() -> None:
    op.drop_index("ix_schema_mappings_fingerprint_status", table_name="schema_mappings")
    op.drop_table("schema_mappings")
