from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from who_broke_it_backend.database.connection import Base

if TYPE_CHECKING:
    from who_broke_it_backend.models.agent_run import AgentRun
    from who_broke_it_backend.models.case_context import CaseContext
    from who_broke_it_backend.models.correlation_run import CorrelationRun
    from who_broke_it_backend.models.entity import Entity
    from who_broke_it_backend.models.entity_relationship import EntityRelationship
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.event_correlation import EventCorrelation
    from who_broke_it_backend.models.finding import Finding
    from who_broke_it_backend.models.graph import GraphEdge, GraphNode
    from who_broke_it_backend.models.job import Job
    from who_broke_it_backend.models.raw_evidence import RawEvidence


class Case(Base):
    """
    A case represents an incident investigation.

    Cases are the top-level container for all evidence, events, entities,
    findings, and agent runs related to a specific incident.

    Ownership:
    - owner_id identifies the user or service account that owns this case
    - In dev mode, a single test user owns all cases
    - In production, ownership is enforced at the request level
    """

    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
        comment="Owner identifier (user ID or service account)",
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="open",
        index=True,
        comment="open, in_progress, under_review, closed",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Relationships
    raw_evidence: Mapped[list["RawEvidence"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    events: Mapped[list["Event"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    entities: Mapped[list["Entity"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    agent_runs: Mapped[list["AgentRun"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    jobs: Mapped[list["Job"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    correlation_runs: Mapped[list["CorrelationRun"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    event_correlations: Mapped[list["EventCorrelation"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    entity_relationships: Mapped[list["EntityRelationship"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )
    graph_nodes: Mapped[list["GraphNode"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
        foreign_keys="GraphNode.case_id",
    )
    graph_edges: Mapped[list["GraphEdge"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
        foreign_keys="GraphEdge.case_id",
    )
    context: Mapped["CaseContext | None"] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return f"Case(id={self.id}, name={self.name!r}, status={self.status!r})"
