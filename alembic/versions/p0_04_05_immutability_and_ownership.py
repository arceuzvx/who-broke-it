"""P0-04, P0-05: Add DB immutability trigger and case ownership

Revision ID: p0_04_05_immutability_ownership
Revises: phase3_correlation_engine
Create Date: 2026-12-19

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "p0_04_05_immutability_ownership"
down_revision: str | None = "phase3_correlation_engine"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # P0-05: Add owner_id to cases table
    op.add_column(
        "cases",
        sa.Column(
            "owner_id",
            sa.String(255),
            nullable=True,
            comment="Owner identifier (user ID or service account)",
        ),
    )
    op.create_index("ix_cases_owner_id", "cases", ["owner_id"])

    # P0-04: Create immutability trigger function for raw_evidence
    # This prevents UPDATE and DELETE operations on raw_evidence rows
    # Note: PostgreSQL-specific (SQLite tests skip triggers)
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        op.execute("""
            CREATE OR REPLACE FUNCTION prevent_raw_evidence_modification()
            RETURNS TRIGGER AS $$
            BEGIN
                IF TG_OP = 'UPDATE' THEN
                    RAISE EXCEPTION 'raw_evidence is immutable: UPDATE not allowed';
                ELSIF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'raw_evidence is immutable: DELETE not allowed';
                END IF;
                RETURN NULL;
            END;
            $$ LANGUAGE plpgsql;
        """)

        # Create triggers for UPDATE and DELETE prevention
        op.execute("""
            CREATE TRIGGER trg_raw_evidence_no_update
            BEFORE UPDATE ON raw_evidence
            FOR EACH ROW
            EXECUTE FUNCTION prevent_raw_evidence_modification();
        """)

        op.execute("""
            CREATE TRIGGER trg_raw_evidence_no_delete
            BEFORE DELETE ON raw_evidence
            FOR EACH ROW
            EXECUTE FUNCTION prevent_raw_evidence_modification();
        """)


def downgrade() -> None:
    # Remove owner_id from cases
    op.drop_index("ix_cases_owner_id", table_name="cases")
    op.drop_column("cases", "owner_id")

    # Remove triggers (PostgreSQL only)
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_raw_evidence_no_delete ON raw_evidence")
        op.execute("DROP TRIGGER IF EXISTS trg_raw_evidence_no_update ON raw_evidence")
        op.execute("DROP FUNCTION IF EXISTS prevent_raw_evidence_modification()")
