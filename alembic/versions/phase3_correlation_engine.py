"""Phase 3 correlation engine tables

Revision ID: phase3_correlation_engine
Revises: ef9311aa05ad
Create Date: 2026-11-27

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "phase3_correlation_engine"
down_revision: str | None = "ef9311aa05ad"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Create correlation_runs table
    op.create_table(
        "correlation_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent case",
        ),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="When correlation started",
        ),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When correlation completed",
        ),
        sa.Column(
            "status",
            sa.String(length=50),
            nullable=False,
            comment="Status: running, completed, failed, partial",
        ),
        sa.Column(
            "algorithm_version",
            sa.String(length=50),
            nullable=False,
            comment="Version of correlation algorithm used (for reproducibility)",
        ),
        sa.Column(
            "config_json",
            sa.JSON(),
            nullable=True,
            comment="Configuration used for this correlation run",
        ),
        sa.Column(
            "metrics_json",
            sa.JSON(),
            nullable=True,
            comment="Performance metrics: event_count, correlation_count, duration_ms, etc.",
        ),
        sa.Column(
            "error_message",
            sa.Text(),
            nullable=True,
            comment="Error message if status is 'failed' or 'partial'",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
            name="fk_correlation_runs_case_id",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_correlation_runs_case_id"),
        "correlation_runs",
        ["case_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_correlation_runs_status"), "correlation_runs", ["status"], unique=False
    )

    # Create correlation_results table
    op.create_table(
        "correlation_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "correlation_run_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent correlation run",
        ),
        sa.Column(
            "result_type",
            sa.String(length=50),
            nullable=False,
            comment="Type of result: timeline, entity_graph, correlations, hypotheses, sequences",
        ),
        sa.Column(
            "result_data_json",
            sa.JSON(),
            nullable=True,
            comment="Structured result data (JSON)",
        ),
        sa.Column(
            "confidence_score",
            sa.Float(),
            nullable=True,
            comment="Overall confidence score (0.0-0.9, capped per AGENTS.md)",
        ),
        sa.Column(
            "evidence_count",
            sa.Integer(),
            nullable=True,
            comment="Number of evidence items supporting this result",
        ),
        sa.Column(
            "summary",
            sa.Text(),
            nullable=True,
            comment="Human-readable summary of the result",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["correlation_run_id"],
            ["correlation_runs.id"],
            ondelete="CASCADE",
            name="fk_correlation_results_run_id",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_correlation_results_correlation_run_id"),
        "correlation_results",
        ["correlation_run_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_correlation_results_result_type"),
        "correlation_results",
        ["result_type"],
        unique=False,
    )

    # Create event_correlations table
    op.create_table(
        "event_correlations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent case (for case isolation)",
        ),
        sa.Column(
            "correlation_result_id",
            sa.BigInteger(),
            nullable=True,
            comment="Reference to the parent correlation result",
        ),
        sa.Column(
            "event_id_1",
            sa.BigInteger(),
            nullable=False,
            comment="First event in the correlation",
        ),
        sa.Column(
            "event_id_2",
            sa.BigInteger(),
            nullable=False,
            comment="Second event in the correlation",
        ),
        sa.Column(
            "correlation_type",
            sa.String(length=50),
            nullable=False,
            comment="Type: temporal, entity, causal, sequential",
        ),
        sa.Column(
            "correlation_strength",
            sa.Float(),
            nullable=True,
            comment="Strength of correlation (0.0-1.0)",
        ),
        sa.Column(
            "reasoning_text",
            sa.Text(),
            nullable=True,
            comment="Human-readable explanation of why these events are correlated",
        ),
        sa.Column(
            "rule_id",
            sa.String(length=50),
            nullable=True,
            comment="Rule ID that triggered this correlation (e.g., CORR-001)",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
            name="fk_event_correlations_case_id",
        ),
        sa.ForeignKeyConstraint(
            ["correlation_result_id"],
            ["correlation_results.id"],
            ondelete="CASCADE",
            name="fk_event_correlations_result_id",
        ),
        sa.ForeignKeyConstraint(
            ["event_id_1"],
            ["events.id"],
            ondelete="CASCADE",
            name="fk_event_correlations_event_1",
        ),
        sa.ForeignKeyConstraint(
            ["event_id_2"],
            ["events.id"],
            ondelete="CASCADE",
            name="fk_event_correlations_event_2",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_event_correlations_case_id"),
        "event_correlations",
        ["case_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_event_correlations_correlation_result_id"),
        "event_correlations",
        ["correlation_result_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_event_correlations_correlation_type"),
        "event_correlations",
        ["correlation_type"],
        unique=False,
    )
    op.create_index(
        op.f("ix_event_correlations_event_id_1"),
        "event_correlations",
        ["event_id_1"],
        unique=False,
    )
    op.create_index(
        op.f("ix_event_correlations_event_id_2"),
        "event_correlations",
        ["event_id_2"],
        unique=False,
    )

    # Create correlation_evidence_links table
    op.create_table(
        "correlation_evidence_links",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "correlation_result_id",
            sa.BigInteger(),
            nullable=True,
            comment="Reference to the parent correlation result",
        ),
        sa.Column(
            "event_correlation_id",
            sa.BigInteger(),
            nullable=True,
            comment="Reference to the event correlation (if applicable)",
        ),
        sa.Column(
            "raw_evidence_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the supporting raw evidence",
        ),
        sa.Column(
            "excerpt_text",
            sa.Text(),
            nullable=True,
            comment="Relevant excerpt from the evidence supporting this correlation",
        ),
        sa.Column(
            "relevance_score",
            sa.Float(),
            nullable=True,
            comment="Relevance score (0.0-1.0) for this evidence item",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["correlation_result_id"],
            ["correlation_results.id"],
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_result_id",
        ),
        sa.ForeignKeyConstraint(
            ["event_correlation_id"],
            ["event_correlations.id"],
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_correlation_id",
        ),
        sa.ForeignKeyConstraint(
            ["raw_evidence_id"],
            ["raw_evidence.id"],
            ondelete="CASCADE",
            name="fk_correlation_evidence_links_evidence_id",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_correlation_evidence_links_correlation_result_id"),
        "correlation_evidence_links",
        ["correlation_result_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_correlation_evidence_links_event_correlation_id"),
        "correlation_evidence_links",
        ["event_correlation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_correlation_evidence_links_raw_evidence_id"),
        "correlation_evidence_links",
        ["raw_evidence_id"],
        unique=False,
    )

    # Create entity_relationships table
    op.create_table(
        "entity_relationships",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent case (for case isolation)",
        ),
        sa.Column(
            "entity_id_1",
            sa.BigInteger(),
            nullable=False,
            comment="First entity in the relationship",
        ),
        sa.Column(
            "entity_id_2",
            sa.BigInteger(),
            nullable=False,
            comment="Second entity in the relationship",
        ),
        sa.Column(
            "relationship_type",
            sa.String(length=100),
            nullable=False,
            comment="Type of relationship: interacted_with, accessed, modified, owned_by, etc.",
        ),
        sa.Column(
            "interaction_count",
            sa.Integer(),
            nullable=True,
            comment="Number of interactions between these entities",
        ),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="First time this relationship was observed",
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="Most recent time this relationship was observed",
        ),
        sa.Column(
            "confidence_score",
            sa.Float(),
            nullable=True,
            comment="Confidence score (0.0-1.0) for this relationship",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
            name="fk_entity_relationships_case_id",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id_1"],
            ["entities.id"],
            ondelete="CASCADE",
            name="fk_entity_relationships_entity_1",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id_2"],
            ["entities.id"],
            ondelete="CASCADE",
            name="fk_entity_relationships_entity_2",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_entity_relationships_case_id"),
        "entity_relationships",
        ["case_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_entity_relationships_entity_id_1"),
        "entity_relationships",
        ["entity_id_1"],
        unique=False,
    )
    op.create_index(
        op.f("ix_entity_relationships_entity_id_2"),
        "entity_relationships",
        ["entity_id_2"],
        unique=False,
    )
    op.create_index(
        op.f("ix_entity_relationships_relationship_type"),
        "entity_relationships",
        ["relationship_type"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("entity_relationships")
    op.drop_table("correlation_evidence_links")
    op.drop_table("event_correlations")
    op.drop_table("correlation_results")
    op.drop_table("correlation_runs")
