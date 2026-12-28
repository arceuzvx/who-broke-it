"""Graph service for entity extraction and path-finding.

This service provides deterministic entity extraction from events and
time-ordered path-finding using networkx. Gaps in the path are explicitly
marked, never hallucinated.
"""

import re
from collections.abc import Sequence
from typing import Any, ClassVar

import networkx as nx
from sqlalchemy import func, select

from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.graph import GraphEdge, GraphNode
from who_broke_it_backend.services.attack_techniques import AttackTechniqueService


class EntityExtractor:
    """
    Deterministic entity extraction from events.

    Extracts entities from structured_data and summary fields.
    No LLM involvement - pure pattern matching and field extraction.
    """

    # Entity type patterns for extraction
    ENTITY_PATTERNS: ClassVar[dict[str, re.Pattern]] = {
        "ip": re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b|"
            r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
        ),
        "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        "domain": re.compile(
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|mil|biz|info|aws|amazon|google|azure|microsoft|github)\b"
        ),
        # AWS ARN pattern for user/principal extraction
        "user": re.compile(
            r"(?:user[/:]|userId|principal|userName|username|actor|actorAccount)[\s:]*([a-zA-Z0-9_@.-]+)|"
            r"arn:aws:iam::\d+:user/([a-zA-Z0-9_+=,.@-]+)|"
            r"arn:aws:sts::\d+:assumed-role/[a-zA-Z0-9_-]+/([a-zA-Z0-9_+=,.@-]+)"
        ),
        # File path patterns
        "file": re.compile(
            r"(?:/[a-zA-Z0-9._-]+)+|[a-zA-Z]:\\(?:[a-zA-Z0-9._-]+\\)*[a-zA-Z0-9._-]+"
        ),
        # Process patterns
        "process": re.compile(
            r"(?:process|executable|command|cmd)[\s:]*([a-zA-Z0-9._-]+(?:\.[a-zA-Z0-9]+)?)"
        ),
        # Hostname patterns
        "host": re.compile(
            r"(?:host|hostname|instance|node)[\s:]*([a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9])"
        ),
    }

    # Canonical entity types
    VALID_ENTITY_TYPES: ClassVar[set[str]] = {
        "user",
        "host",
        "ip",
        "file",
        "process",
        "email",
        "domain",
    }

    @classmethod
    def extract_from_event(cls, event: Event) -> list[dict[str, Any]]:
        """
        Extract entities from a single event.

        Args:
            event: Event model instance

        Returns:
            List of entity dictionaries with type, name, and attributes
        """
        entities = []
        seen = set()  # Avoid duplicates within the same event

        # Extract from structured_data
        if event.structured_data:
            entities.extend(cls._extract_from_dict(event.structured_data, event.id))

        # Extract from summary
        if event.summary:
            entities.extend(cls._extract_from_text(event.summary, event.id))

        # Deduplicate by (type, name)
        unique = []
        for entity in entities:
            key = (entity["node_type"], entity["name"])
            if key not in seen:
                seen.add(key)
                unique.append(entity)

        return unique

    @classmethod
    def _extract_from_dict(
        cls, data: dict, event_id: int, prefix: str = ""
    ) -> list[dict]:
        """Recursively extract entities from a dictionary."""
        entities = []

        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else key

            if isinstance(value, dict):
                entities.extend(cls._extract_from_dict(value, event_id, full_key))
            elif isinstance(value, str):
                # Check if key suggests entity type
                key_lower = key.lower()
                if any(
                    t in key_lower
                    for t in ["user", "username", "principal", "actor", "identity"]
                ):
                    entities.append(
                        {
                            "node_type": "user",
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source_field": full_key},
                        }
                    )
                elif any(
                    t in key_lower for t in ["ip", "ipaddress", "sourceip", "destip"]
                ):
                    if cls._is_valid_ip(value):
                        entities.append(
                            {
                                "node_type": "ip",
                                "name": value,
                                "event_ids": [event_id],
                                "attributes": {"source_field": full_key},
                            }
                        )
                elif any(
                    t in key_lower for t in ["host", "hostname", "instance", "node"]
                ):
                    entities.append(
                        {
                            "node_type": "host",
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source_field": full_key},
                        }
                    )
                elif any(
                    t in key_lower
                    for t in ["file", "filepath", "path", "object", "key"]
                ):
                    entities.append(
                        {
                            "node_type": "file",
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source_field": full_key},
                        }
                    )
                elif any(
                    t in key_lower for t in ["process", "executable", "command", "cmd"]
                ):
                    entities.append(
                        {
                            "node_type": "process",
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source_field": full_key},
                        }
                    )
                elif any(t in key_lower for t in ["email", "mail"]):
                    if cls._is_valid_email(value):
                        entities.append(
                            {
                                "node_type": "email",
                                "name": value,
                                "event_ids": [event_id],
                                "attributes": {"source_field": full_key},
                            }
                        )
                elif any(t in key_lower for t in ["domain", "dns"]):
                    entities.append(
                        {
                            "node_type": "domain",
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source_field": full_key},
                        }
                    )

                # Also run pattern matching on the value
                entities.extend(cls._extract_from_text(value, event_id))

        return entities

    @classmethod
    def _extract_from_text(cls, text: str, event_id: int) -> list[dict]:
        """Extract entities from text using regex patterns."""
        entities = []

        for entity_type, pattern in cls.ENTITY_PATTERNS.items():
            matches = pattern.findall(text)
            for match in matches:
                # Handle tuple matches from groups
                if isinstance(match, tuple):
                    value = next((m for m in match if m), None)
                    if not value:
                        continue
                else:
                    value = match

                if value and cls._is_valid_entity_value(entity_type, value):
                    entities.append(
                        {
                            "node_type": entity_type,
                            "name": value,
                            "event_ids": [event_id],
                            "attributes": {"source": "text_pattern"},
                        }
                    )

        return entities

    @classmethod
    def _is_valid_ip(cls, value: str) -> bool:
        """Check if value is a valid IP address."""
        return bool(cls.ENTITY_PATTERNS["ip"].match(value))

    @classmethod
    def _is_valid_email(cls, value: str) -> bool:
        """Check if value is a valid email address."""
        return bool(cls.ENTITY_PATTERNS["email"].match(value))

    @classmethod
    def _is_valid_entity_value(cls, entity_type: str, value: str) -> bool:
        """Validate entity value based on type."""
        if not value or len(value) > 500:
            return False

        if entity_type == "ip":
            return cls._is_valid_ip(value)
        elif entity_type == "email":
            return cls._is_valid_email(value)
        elif entity_type == "domain":
            return "." in value and len(value) >= 3
        elif entity_type == "user":
            return len(value) >= 1 and len(value) <= 255
        elif entity_type == "host":
            return bool(re.match(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$", value))
        elif entity_type in ("file", "process"):
            return len(value) >= 1

        return True


class GraphBuilder:
    """
    Build knowledge graph from events.

    Creates nodes and edges deterministically from event structure.
    """

    # Edge type mapping based on event types
    EDGE_TYPE_MAP: ClassVar[dict[str, str]] = {
        "authentication_success": "authenticated_as",
        "authentication_failure": "authenticated_as",
        "privilege_escalation": "assumed_role",
        "iam_change": "modified",
        "security_group_change": "modified",
        "role_assumption": "assumed_role",
        "file_access": "accessed",
        "sensitive_access": "accessed",
        "data_access": "accessed",
        "process_execution": "executed",
        "script_execution": "executed",
        "outbound_connection": "connected_to",
        "c2_communication": "connected_to",
        "large_data_transfer": "communicated_with",
        "data_transfer": "communicated_with",
        "log_deletion": "deleted",
        "log_modification": "modified",
        "infrastructure_change": "modified",
        "git_workflow_trigger": "derived_from",
    }

    def __init__(self, db_session):
        self.db = db_session

    async def build_graph(
        self, case_id: int, events: Sequence[Event]
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        """
        Build graph from events for a case.

        Args:
            case_id: Case ID
            events: List of events to process

        Returns:
            Tuple of (nodes, edges) created
        """
        nodes = []
        edges = []
        node_map = {}  # (type, name) -> node_id

        # First pass: extract all entities
        for event in events:
            entities = EntityExtractor.extract_from_event(event)
            for entity_data in entities:
                key = (entity_data["node_type"], entity_data["name"])
                if key not in node_map:
                    # Create new node
                    node = GraphNode(
                        case_id=case_id,
                        node_type=entity_data["node_type"],
                        name=entity_data["name"],
                        event_ids=entity_data.get("event_ids", []),
                        attributes=entity_data.get("attributes"),
                        first_seen=event.timestamp,
                        last_seen=event.timestamp,
                    )
                    nodes.append(node)
                    node_map[key] = node
                else:
                    # Update existing node
                    node = node_map[key]
                    if node.event_ids:
                        node.event_ids.extend(entity_data.get("event_ids", []))
                    else:
                        node.event_ids = entity_data.get("event_ids", [])
                    if event.timestamp:
                        if node.first_seen is None or event.timestamp < node.first_seen:
                            node.first_seen = event.timestamp
                        if node.last_seen is None or event.timestamp > node.last_seen:
                            node.last_seen = event.timestamp

        # Second pass: create edges based on event structure
        for event in events:
            entities = EntityExtractor.extract_from_event(event)
            if len(entities) < 2:
                continue  # Need at least 2 entities for an edge

            # Determine edge type from event type
            edge_type = self.EDGE_TYPE_MAP.get(event.event_type, "accessed")

            # Create edges between entities in the same event
            # Convention: first entity is source, second is target
            for i in range(len(entities) - 1):
                source_key = (entities[i]["node_type"], entities[i]["name"])
                target_key = (entities[i + 1]["node_type"], entities[i + 1]["name"])

                if source_key in node_map and target_key in node_map:
                    edge = GraphEdge(
                        case_id=case_id,
                        source_node_id=node_map[source_key].id,
                        target_node_id=node_map[target_key].id,
                        edge_type=edge_type,
                        event_ids=[event.id],
                        timestamps=[event.timestamp] if event.timestamp else None,
                        weight=1.0,
                        context=f"Via {event.event_type}",
                    )
                    edges.append(edge)

        return nodes, edges

    async def persist_graph(
        self, case_id: int, events: Sequence[Event]
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        """
        Build and persist graph to database.

        Args:
            case_id: Case ID
            events: Events to process

        Returns:
            Tuple of (persisted nodes, persisted edges)
        """
        nodes, edges = await self.build_graph(case_id, events)

        # Persist nodes
        for node in nodes:
            self.db.add(node)
        await self.db.flush()  # Get node IDs

        # Persist edges
        for edge in edges:
            self.db.add(edge)
        await self.db.flush()

        return nodes, edges


class PathFinder:
    """
    Time-ordered path-finding in the knowledge graph.

    Uses networkx for graph traversal. Gaps are explicitly marked.
    """

    def __init__(self, db_session):
        self.db = db_session

    async def find_path(
        self,
        case_id: int,
        start_node_id: int | None = None,
        end_node_id: int | None = None,
        start_event_id: int | None = None,
        end_event_id: int | None = None,
        max_hops: int = 10,
    ) -> dict[str, Any]:
        """
        Find time-ordered path between nodes or events.

        Args:
            case_id: Case ID to scope the query
            start_node_id: Starting node ID (optional if event_id provided)
            end_node_id: Ending node ID (optional if event_id provided)
            start_event_id: Starting event ID (finds nodes from this event)
            end_event_id: Ending event ID (finds nodes from this event)
            max_hops: Maximum path length

        Returns:
            Dictionary with path, gaps, and metadata
        """
        from who_broke_it_backend.models.event_entity import EventEntity

        # Resolve event IDs to node IDs if needed
        if start_event_id and not start_node_id:
            query = select(EventEntity.entity_id).where(
                EventEntity.event_id == start_event_id
            )
            result = await self.db.execute(query)
            entity_ids = result.scalars().all()
            if entity_ids:
                # Map entity IDs to graph node IDs
                query = select(GraphNode.id).where(
                    GraphNode.case_id == case_id,
                    GraphNode.id.in_(entity_ids),
                )
                result = await self.db.execute(query)
                node_ids = result.scalars().all()
                start_node_id = node_ids[0] if node_ids else None

        if end_event_id and not end_node_id:
            query = select(EventEntity.entity_id).where(
                EventEntity.event_id == end_event_id
            )
            result = await self.db.execute(query)
            entity_ids = result.scalars().all()
            if entity_ids:
                query = select(GraphNode.id).where(
                    GraphNode.case_id == case_id,
                    GraphNode.id.in_(entity_ids),
                )
                result = await self.db.execute(query)
                node_ids = result.scalars().all()
                end_node_id = node_ids[0] if node_ids else None

        if not start_node_id or not end_node_id:
            return {
                "path": [],
                "gaps": [],
                "error": "Could not resolve start or end nodes",
            }

        # Load graph for this case
        query = (
            select(GraphNode, GraphEdge)
            .outerjoin(
                GraphEdge,
                (GraphNode.id == GraphEdge.source_node_id)
                & (GraphEdge.case_id == case_id),
            )
            .where(GraphNode.case_id == case_id)
        )

        result = await self.db.execute(query)
        rows = result.all()

        if not rows:
            return {"path": [], "gaps": [], "error": "No graph data for case"}

        # Build networkx graph
        G = nx.DiGraph()

        node_data = {}
        edge_data = {}

        for node_row, edge_row in rows:
            if node_row.id not in node_data:
                node_data[node_row.id] = {
                    "id": node_row.id,
                    "type": node_row.node_type,
                    "name": node_row.name,
                    "event_ids": node_row.event_ids or [],
                    "first_seen": node_row.first_seen,
                    "last_seen": node_row.last_seen,
                }
                G.add_node(node_row.id, **node_data[node_row.id])

            if edge_row:
                edge_key = (edge_row.source_node_id, edge_row.target_node_id)
                if edge_key not in edge_data:
                    edge_data[edge_key] = {
                        "edge_type": edge_row.edge_type,
                        "event_ids": edge_row.event_ids or [],
                        "timestamps": edge_row.timestamps or [],
                        "weight": edge_row.weight or 1.0,
                        "context": edge_row.context,
                    }
                    G.add_edge(
                        edge_row.source_node_id,
                        edge_row.target_node_id,
                        **edge_data[edge_key],
                    )

        # Find shortest path
        try:
            path_node_ids = nx.shortest_path(
                G, source=start_node_id, target=end_node_id, weight="weight"
            )
        except nx.NetworkXNoPath:
            # No path exists - this is a gap
            return {
                "path": [],
                "gaps": [
                    {
                        "type": "no_path",
                        "start_node": node_data.get(start_node_id, {}),
                        "end_node": node_data.get(end_node_id, {}),
                    }
                ],
                "error": "No path exists between start and end nodes",
            }

        # Build path with time ordering and gap detection
        path = []
        gaps = []
        prev_timestamp = None

        for i, node_id in enumerate(path_node_ids):
            node = node_data[node_id]

            # Check for time gaps
            node_timestamp = node.get("first_seen")
            if prev_timestamp and node_timestamp and node_timestamp < prev_timestamp:
                # Time travel detected - mark as gap
                gaps.append(
                    {
                        "type": "temporal_anomaly",
                        "between_nodes": [
                            path_node_ids[i - 1] if i > 0 else None,
                            node_id,
                        ],
                        "description": "Node timestamp is before previous node",
                    }
                )

            # Check for missing edges (structural gaps)
            if i > 0:
                prev_node_id = path_node_ids[i - 1]
                if not G.has_edge(prev_node_id, node_id):
                    gaps.append(
                        {
                            "type": "missing_edge",
                            "between_nodes": [prev_node_id, node_id],
                            "description": "No supporting edge between these nodes",
                        }
                    )
                else:
                    edge = G.get_edge_data(prev_node_id, node_id)
                    if not edge.get("event_ids"):
                        gaps.append(
                            {
                                "type": "unsupported_edge",
                                "between_nodes": [prev_node_id, node_id],
                                "description": "Edge has no supporting events",
                            }
                        )

            path.append(
                {
                    "node_id": node_id,
                    "node_type": node["type"],
                    "name": node["name"],
                    "event_ids": node["event_ids"],
                    "timestamp": node["first_seen"].isoformat()
                    if node["first_seen"]
                    else None,
                }
            )

            if node_timestamp:
                prev_timestamp = node_timestamp

        return {
            "path": path,
            "gaps": gaps,
            "path_length": len(path),
            "gap_count": len(gaps),
        }

    async def find_attack_path(
        self,
        case_id: int,
        chain_event_ids: list[int],
    ) -> dict[str, Any]:
        """
        Find attack path from a chain of events.

        This is the primary method for attack path reconstruction.
        It builds a time-ordered path from the given event chain.

        Args:
            case_id: Case ID
            chain_event_ids: Ordered list of event IDs forming the chain

        Returns:
            Path dictionary with events, nodes, edges, and gaps
        """
        from who_broke_it_backend.models.event_entity import EventEntity

        # Fetch events in order
        query = (
            select(Event)
            .where(Event.case_id == case_id, Event.id.in_(chain_event_ids))
            .order_by(Event.timestamp)
        )
        result = await self.db.execute(query)
        events = result.scalars().all()

        if not events:
            return {"error": "No events found for chain", "path": [], "gaps": []}

        # Build path from events
        path_events = []
        path_nodes = []
        path_edges = []
        gaps = []
        seen_nodes = set()

        for i, event in enumerate(events):
            # Get entities for this event
            entity_query = select(EventEntity).where(EventEntity.event_id == event.id)
            entity_result = await self.db.execute(entity_query)
            event_entities = entity_result.scalars().all()

            # Get graph nodes for these entities
            entity_ids = [ee.entity_id for ee in event_entities]
            if entity_ids:
                node_query = select(GraphNode).where(
                    GraphNode.case_id == case_id,
                    GraphNode.id.in_(entity_ids),
                )
                node_result = await self.db.execute(node_query)
                nodes = node_result.scalars().all()

                for node in nodes:
                    if node.id not in seen_nodes:
                        seen_nodes.add(node.id)
                        path_nodes.append(
                            {
                                "node_id": node.id,
                                "node_type": node.node_type,
                                "name": node.name,
                                "event_ids": node.event_ids or [],
                            }
                        )

            # Add event to path
            path_events.append(
                {
                    "event_id": event.id,
                    "event_type": event.event_type,
                    "timestamp": event.timestamp.isoformat()
                    if event.timestamp
                    else None,
                    "summary": event.summary,
                    "entity_count": len(event_entities),
                }
            )

            # Check for gaps between consecutive events
            if i > 0:
                prev_event = events[i - 1]
                # Check if there's a correlation between these events
                from who_broke_it_backend.models.event_correlation import (
                    EventCorrelation,
                )

                corr_query = select(EventCorrelation).where(
                    EventCorrelation.case_id == case_id,
                    (
                        (EventCorrelation.event_id_1 == prev_event.id)
                        & (EventCorrelation.event_id_2 == event.id)
                    )
                    | (
                        (EventCorrelation.event_id_1 == event.id)
                        & (EventCorrelation.event_id_2 == prev_event.id)
                    ),
                )
                corr_result = await self.db.execute(corr_query)
                correlation = corr_result.scalar()

                if not correlation:
                    gaps.append(
                        {
                            "type": "missing_correlation",
                            "between_events": [prev_event.id, event.id],
                            "description": "No correlation found between consecutive events",
                        }
                    )

        # Map to ATT&CK techniques
        technique_service = AttackTechniqueService()
        techniques = technique_service.map_events_to_techniques(
            [{"event_type": e.event_type, "event_id": e.id} for e in events]
        )

        return {
            "path_events": path_events,
            "path_nodes": path_nodes,
            "path_edges": path_edges,
            "gaps": gaps,
            "techniques": [
                {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "tactic": t.tactic,
                    "event_id": t.event_id,
                }
                for t in techniques
            ],
            "chain_length": len(path_events),
            "gap_count": len(gaps),
        }


class GraphService:
    """
    Main graph service facade.

    Provides entity extraction, graph building, and path-finding.
    """

    def __init__(self, db_session):
        self.db = db_session
        self.builder = GraphBuilder(db_session)
        self.path_finder = PathFinder(db_session)

    async def extract_entities(
        self, case_id: int, events: Sequence[Event]
    ) -> list[dict]:
        """
        Extract entities from events without persisting.

        Args:
            case_id: Case ID
            events: Events to process

        Returns:
            List of entity dictionaries
        """
        entities = []
        seen = set()

        for event in events:
            for entity in EntityExtractor.extract_from_event(event):
                key = (entity["node_type"], entity["name"])
                if key not in seen:
                    seen.add(key)
                    entities.append(entity)

        return entities

    async def build_and_persist(
        self, case_id: int, events: Sequence[Event]
    ) -> dict[str, Any]:
        """
        Build graph from events and persist to database.

        Args:
            case_id: Case ID
            events: Events to process

        Returns:
            Graph statistics
        """
        nodes, edges = await self.builder.persist_graph(case_id, events)

        return {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "entity_types": list({n.node_type for n in nodes}),
        }

    async def find_attack_path(
        self, case_id: int, chain_event_ids: list[int]
    ) -> dict[str, Any]:
        """
        Find attack path from event chain.

        Args:
            case_id: Case ID
            chain_event_ids: Ordered event IDs

        Returns:
            Path with events, nodes, edges, gaps, and techniques
        """
        return await self.path_finder.find_attack_path(case_id, chain_event_ids)

    async def get_graph_summary(self, case_id: int) -> dict[str, Any]:
        """
        Get summary statistics for a case's graph.

        Args:
            case_id: Case ID

        Returns:
            Graph statistics
        """
        # Count nodes by type
        query = (
            select(GraphNode.node_type, func.count(GraphNode.id))
            .where(GraphNode.case_id == case_id)
            .group_by(GraphNode.node_type)
        )
        result = await self.db.execute(query)
        node_counts = dict(result.all())

        # Count edges by type
        query = (
            select(GraphEdge.edge_type, func.count(GraphEdge.id))
            .where(GraphEdge.case_id == case_id)
            .group_by(GraphEdge.edge_type)
        )
        result = await self.db.execute(query)
        edge_counts = dict(result.all())

        return {
            "case_id": case_id,
            "total_nodes": sum(node_counts.values()),
            "total_edges": sum(edge_counts.values()),
            "nodes_by_type": node_counts,
            "edges_by_type": edge_counts,
        }
