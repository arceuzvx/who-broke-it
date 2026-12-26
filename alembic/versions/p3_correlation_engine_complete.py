"""P3: Correlation engine complete - sequence rules, timestamps, claim types

Revision ID: p3_correlation_engine_complete
Revises: p0_04_05_immutability_ownership
Create Date: 2026-12-20

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "p3_correlation_engine_complete"
down_revision: str | None = "p0_04_05_immutability_ownership"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # P3-04: Create sequence_rules table
    op.create_table(
        "sequence_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(50), nullable=False),
        sa.Column("version", sa.String(20), nullable=False, server_default="1.0.0"),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("pattern", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("time_window_seconds", sa.Float(), nullable=False),
        sa.Column("min_events", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("mitre_attack", sa.dialects.postgresql.JSONB(), nullable=True),
        sa.Column("config_json", sa.dialects.postgresql.JSONB(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"),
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
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id"),
    )
    op.create_index(op.f("ix_sequence_rules_rule_id"), "sequence_rules", ["rule_id"])

    # P3-01: Add timestamp fields to events table
    op.add_column(
        "events",
        sa.Column("original_timestamp", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "events",
        sa.Column(
            "ingest_timestamp",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(op.f("ix_events_ingest_timestamp"), "events", ["ingest_timestamp"])

    # P3-05: Add input_hash to correlation_runs for determinism tracking
    op.add_column(
        "correlation_runs",
        sa.Column(
            "input_hash",
            sa.String(64),
            nullable=True,
            comment="SHA-256 hash of input events for reproducibility",
        ),
    )
    op.create_index(
        op.f("ix_correlation_runs_input_hash"), "correlation_runs", ["input_hash"]
    )

    # P3-06: Add claim_type to findings
    op.add_column(
        "findings",
        sa.Column(
            "claim_type",
            sa.String(50),
            nullable=True,
            comment="Type of claim: observation, correlation, inference, hypothesis",
        ),
    )
    op.add_column(
        "findings",
        sa.Column(
            "alternatives",
            sa.ARRAY(sa.Text()),
            nullable=True,
            comment="Alternative explanations (required for inference/hypothesis)",
        ),
    )

    # Seed default sequence rules (P3-04)
    seed_sequence_rules()


def downgrade() -> None:
    # Remove claim_type fields from findings
    op.drop_column("findings", "alternatives")
    op.drop_column("findings", "claim_type")

    # Remove input_hash from correlation_runs
    op.drop_index(op.f("ix_correlation_runs_input_hash"), table_name="correlation_runs")
    op.drop_column("correlation_runs", "input_hash")

    # Remove timestamp fields from events
    op.drop_index(op.f("ix_events_ingest_timestamp"), table_name="events")
    op.drop_column("events", "ingest_timestamp")
    op.drop_column("events", "original_timestamp")

    # Drop sequence_rules table
    op.drop_index(op.f("ix_sequence_rules_rule_id"), table_name="sequence_rules")
    op.drop_table("sequence_rules")


def seed_sequence_rules() -> None:
    """Seed default sequence detection rules."""
    from sqlalchemy import text

    # Insert default rules using raw SQL for simplicity
    # Note: pattern and mitre_attack are JSON arrays
    rules = [
        {
            "rule_id": "SEQ-001",
            "version": "1.0.0",
            "name": "Credential Compromise",
            "description": "Multiple authentication failures followed by success (compromised credentials)",
            "pattern": '["authentication_failure", "authentication_success"]',
            "time_window_seconds": 300.0,
            "min_events": 2,
            "severity": "high",
            "mitre_attack": '["T1078"]',
        },
        {
            "rule_id": "SEQ-002",
            "version": "1.0.0",
            "name": "Account Takeover",
            "description": "Authentication followed by privilege escalation and resource modification",
            "pattern": '["authentication", "privilege_escalation", "resource_modification"]',
            "time_window_seconds": 600.0,
            "min_events": 3,
            "severity": "critical",
            "mitre_attack": '["T1078", "T1098"]',
        },
        {
            "rule_id": "SEQ-003",
            "version": "1.0.0",
            "name": "Sensitive Access After Login",
            "description": "Authentication from external/unusual source followed by sensitive access",
            "pattern": '["authentication", "sensitive_access"]',
            "time_window_seconds": 900.0,
            "min_events": 2,
            "severity": "high",
            "mitre_attack": '["T1078"]',
        },
        {
            "rule_id": "SEQ-004",
            "version": "1.0.0",
            "name": "Exfiltration Path",
            "description": "IAM change followed by security group modification and outbound connection",
            "pattern": '["iam_change", "security_group_change", "outbound_connection"]',
            "time_window_seconds": 1800.0,
            "min_events": 3,
            "severity": "critical",
            "mitre_attack": '["T1098", "T1048"]',
        },
        {
            "rule_id": "SEQ-005",
            "version": "1.0.0",
            "name": "Supply Chain Compromise",
            "description": "Git workflow trigger followed by infrastructure change",
            "pattern": '["git_workflow_trigger", "infrastructure_change"]',
            "time_window_seconds": 3600.0,
            "min_events": 2,
            "severity": "critical",
            "mitre_attack": '["T1195"]',
        },
    ]

    bind = op.get_bind()
    for rule in rules:
        bind.execute(
            text("""
                INSERT INTO sequence_rules (
                    rule_id, version, name, description, pattern,
                    time_window_seconds, min_events, severity, mitre_attack,
                    is_active, config_json
                ) VALUES (
                    :rule_id, :version, :name, :description, CAST(:pattern AS jsonb),
                    :time_window_seconds, :min_events, :severity, CAST(:mitre_attack AS jsonb),
                    true, '{}'
                )
                ON CONFLICT (rule_id) DO NOTHING
            """),
            rule,
        )
