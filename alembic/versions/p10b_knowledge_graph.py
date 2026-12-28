"""Knowledge graph tables (graph_nodes, graph_edges).

Workstream C: Build entity graph + path-finding + ATT&CK mapping.

Creates:
- graph_nodes: Entity nodes (user, host, ip, file, process, email, domain)
- graph_edges: Directed edges between nodes with event citations and timestamps

Every edge carries event IDs for evidence-backed path-finding.
Gaps in paths are explicit, never hallucinated.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "p10b_knowledge_graph"
down_revision = "p10_agent_run_trace"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Create graph_nodes table
    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent case (for case isolation)",
        ),
        sa.Column(
            "node_type",
            sa.String(50),
            nullable=False,
            comment="Entity type: user, host, ip, file, process, email, domain",
        ),
        sa.Column(
            "name",
            sa.String(500),
            nullable=False,
            comment="Entity identifier (e.g., username, IP, file path)",
        ),
        sa.Column(
            "event_ids",
            postgresql.ARRAY(sa.BigInteger()),
            nullable=True,
            comment="Event IDs where this entity was extracted from",
        ),
        sa.Column(
            "attributes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="Entity-specific attributes",
        ),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Earliest timestamp this entity appeared",
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Latest timestamp this entity appeared",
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
            name="fk_graph_nodes_case_id",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_nodes_case_id", "graph_nodes", ["case_id"])
    op.create_index("ix_graph_nodes_node_type", "graph_nodes", ["node_type"])
    op.create_index("ix_graph_nodes_name", "graph_nodes", ["name"])

    # Create graph_edges table
    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "case_id",
            sa.BigInteger(),
            nullable=False,
            comment="Reference to the parent case (for case isolation)",
        ),
        sa.Column(
            "source_node_id",
            sa.BigInteger(),
            nullable=False,
            comment="Source node ID",
        ),
        sa.Column(
            "target_node_id",
            sa.BigInteger(),
            nullable=False,
            comment="Target node ID",
        ),
        sa.Column(
            "edge_type",
            sa.String(100),
            nullable=False,
            comment="Relationship type: accessed, modified, created, connected_to, etc.",
        ),
        sa.Column(
            "event_ids",
            postgresql.ARRAY(sa.BigInteger()),
            nullable=True,
            comment="Event IDs that support this edge (evidence)",
        ),
        sa.Column(
            "timestamps",
            postgresql.ARRAY(sa.DateTime(timezone=True)),
            nullable=True,
            comment="Timestamps of supporting events (for time ordering)",
        ),
        sa.Column(
            "weight",
            sa.Float(),
            nullable=True,
            comment="Edge weight (default 1.0, higher = stronger relationship)",
        ),
        sa.Column(
            "context",
            sa.Text(),
            nullable=True,
            comment="Context describing the relationship",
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
            name="fk_graph_edges_case_id",
        ),
        sa.ForeignKeyConstraint(
            ["source_node_id"],
            ["graph_nodes.id"],
            ondelete="CASCADE",
            name="fk_graph_edges_source_node_id",
        ),
        sa.ForeignKeyConstraint(
            ["target_node_id"],
            ["graph_nodes.id"],
            ondelete="CASCADE",
            name="fk_graph_edges_target_node_id",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_edges_case_id", "graph_edges", ["case_id"])
    op.create_index("ix_graph_edges_source_node_id", "graph_edges", ["source_node_id"])
    op.create_index("ix_graph_edges_target_node_id", "graph_edges", ["target_node_id"])
    op.create_index("ix_graph_edges_edge_type", "graph_edges", ["edge_type"])


def downgrade() -> None:
    op.drop_index("ix_graph_edges_edge_type", table_name="graph_edges")
    op.drop_index("ix_graph_edges_target_node_id", table_name="graph_edges")
    op.drop_index("ix_graph_edges_source_node_id", table_name="graph_edges")
    op.drop_index("ix_graph_edges_case_id", table_name="graph_edges")
    op.drop_table("graph_edges")

    op.drop_index("ix_graph_nodes_name", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_node_type", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_case_id", table_name="graph_nodes")
    op.drop_table("graph_nodes")
