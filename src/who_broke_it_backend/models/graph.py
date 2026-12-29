"""Knowledge Graph models for entity nodes and edges.

This module provides the graph structure for entity extraction and path-finding.
Every edge carries event IDs and timestamps for time-ordered traversal.
"""

from datetime import datetime
from typing import TYPE_CHECKING

import sqlalchemy as sa
from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.case import Case


class GraphNode(Base):
    """
    Entity node in the knowledge graph.

    Nodes represent extracted entities from events: users, hosts, IPs, files,
    processes, emails, domains. Each node is case-scoped and can be linked to
    multiple events.

    Entity types (canonical vocabulary):
    - user: User account or principal
    - host: Hostname or machine
    - ip: IP address (IPv4 or IPv6)
    - file: File path or hash
    - process: Process name or PID
    - email: Email address
    - domain: Domain name
    """

    __tablename__ = "graph_nodes"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_graph_nodes_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case (for case isolation)",
    )
    node_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
        comment="Entity type: user, host, ip, file, process, email, domain",
    )
    name: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
        index=True,
        comment="Entity identifier (e.g., username, IP, file path)",
    )
    # Links to source events that mention this entity
    # NOTE: the applied migration (p10b_knowledge_graph) created this column
    # as JSON on every backend; the model must match the applied schema
    # (SQLite masked the mismatch because JSON and ARRAY are both loose
    # there — Postgres enforced it with DatatypeMismatch).
    event_ids: Mapped[list[int] | None] = mapped_column(
        sa.JSON,
        nullable=True,
        comment="Event IDs where this entity was extracted from",
    )
    # Additional attributes (e.g., IP geolocation, file hash, process parent)
    attributes: Mapped[dict | None] = mapped_column(
        sa.JSON,
        nullable=True,
        comment="Entity-specific attributes",
    )
    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="Earliest timestamp this entity appeared",
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="Latest timestamp this entity appeared",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="graph_nodes",
        foreign_keys=[case_id],
    )
    outgoing_edges: Mapped[list["GraphEdge"]] = relationship(
        back_populates="source_node",
        foreign_keys="GraphEdge.source_node_id",
        cascade="all, delete-orphan",
        lazy="select",
    )
    incoming_edges: Mapped[list["GraphEdge"]] = relationship(
        back_populates="target_node",
        foreign_keys="GraphEdge.target_node_id",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return (
            f"GraphNode(id={self.id}, case_id={self.case_id}, "
            f"type={self.node_type!r}, name={self.name!r})"
        )


class GraphEdge(Base):
    """
    Directed edge between graph nodes.

    Edges represent relationships or interactions between entities.
    Every edge carries event IDs and timestamps for time-ordered traversal.
    Edge types are deterministic, extracted from event structure.

    Edge types (canonical vocabulary):
    - accessed: Entity accessed another entity
    - modified: Entity modified another entity
    - created: Entity created another entity
    - deleted: Entity deleted another entity
    - connected_to: Network or logical connection
    - authenticated_as: User authenticated as a principal
    - assumed_role: Principal assumed a role
    - executed: Process executed another process
    - communicated_with: Network communication between entities
    - owned_by: Ownership relationship
    - derived_from: Entity derived from another (e.g., file from process)
    """

    __tablename__ = "graph_edges"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("cases.id", ondelete="CASCADE", name="fk_graph_edges_case_id"),
        nullable=False,
        index=True,
        comment="Reference to the parent case (for case isolation)",
    )
    source_node_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "graph_nodes.id",
            ondelete="CASCADE",
            name="fk_graph_edges_source_node_id",
        ),
        nullable=False,
        index=True,
        comment="Source node ID",
    )
    target_node_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "graph_nodes.id",
            ondelete="CASCADE",
            name="fk_graph_edges_target_node_id",
        ),
        nullable=False,
        index=True,
        comment="Target node ID",
    )
    edge_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Relationship type: accessed, modified, created, connected_to, etc.",
    )
    # Critical: every edge cites the events that support it
    # (JSON to match the applied p10b migration — see note on GraphNode)
    event_ids: Mapped[list[int] | None] = mapped_column(
        sa.JSON,
        nullable=True,
        comment="Event IDs that support this edge (evidence)",
    )
    # Timestamps for time-ordered path-finding (ISO 8601 strings)
    timestamps: Mapped[list[str] | None] = mapped_column(
        sa.JSON,
        nullable=True,
        comment="Timestamps of supporting events (ISO 8601 strings, for time ordering)",
    )
    # Weight/confidence for the edge (optional, for path scoring)
    weight: Mapped[float | None] = mapped_column(
        nullable=True,
        comment="Edge weight (default 1.0, higher = stronger relationship)",
    )
    # Additional context about the edge
    context: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Context describing the relationship",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    case: Mapped["Case"] = relationship(
        back_populates="graph_edges",
        foreign_keys=[case_id],
    )
    source_node: Mapped["GraphNode"] = relationship(
        back_populates="outgoing_edges",
        foreign_keys=[source_node_id],
    )
    target_node: Mapped["GraphNode"] = relationship(
        back_populates="incoming_edges",
        foreign_keys=[target_node_id],
    )

    def __repr__(self) -> str:
        return (
            f"GraphEdge(id={self.id}, case_id={self.case_id}, "
            f"source={self.source_node_id}, target={self.target_node_id}, "
            f"type={self.edge_type!r})"
        )
