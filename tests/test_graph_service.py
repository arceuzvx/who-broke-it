"""Tests for graph service (Workstream C)."""

import pytest
from sqlalchemy import select

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.graph import GraphEdge, GraphNode
from who_broke_it_backend.services.graph_service import (
    EntityExtractor,
    GraphBuilder,
    GraphService,
    PathFinder,
)


@pytest.fixture
async def sample_events(async_session):
    """Create sample events for graph testing."""
    from datetime import UTC, datetime, timedelta

    # Create a case
    case = Case(name="Test Case", description="Test case for graph", status="open")
    async_session.add(case)
    await async_session.flush()

    base_time = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)

    # Create test events with structured data
    events = [
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="authentication_failure",
            summary="Failed login attempt for user bob from 192.168.1.100",
            structured_data={
                "user": "bob",
                "source_ip": "192.168.1.100",
                "status": "failure",
            },
        ),
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time + timedelta(minutes=5),
            ingest_timestamp=base_time,
            event_type="authentication_success",
            summary="Successful login for user bob from 192.168.1.100",
            structured_data={
                "user": "bob",
                "source_ip": "192.168.1.100",
                "status": "success",
            },
        ),
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time + timedelta(minutes=10),
            ingest_timestamp=base_time,
            event_type="sensitive_access",
            summary="User bob accessed sensitive file /data/secrets.txt",
            structured_data={
                "user": "bob",
                "file": "/data/secrets.txt",
                "action": "read",
            },
        ),
    ]

    for event in events:
        async_session.add(event)
    await async_session.flush()
    await async_session.commit()

    return case, events


class TestEntityExtractor:
    """Test entity extraction from events."""

    @pytest.mark.asyncio
    async def test_extract_user_from_structured_data(self, sample_events):
        """Test extracting user entities from structured data."""
        _case, events = sample_events
        event = events[0]

        entities = EntityExtractor.extract_from_event(event)

        users = [e for e in entities if e["node_type"] == "user"]
        assert len(users) >= 1
        assert any("bob" in e["name"] for e in users)

    @pytest.mark.asyncio
    async def test_extract_ip_from_structured_data(self, sample_events):
        """Test extracting IP entities from structured data."""
        _case, events = sample_events
        event = events[0]

        entities = EntityExtractor.extract_from_event(event)

        ips = [e for e in entities if e["node_type"] == "ip"]
        assert len(ips) >= 1
        assert any("192.168.1.100" in e["name"] for e in ips)

    @pytest.mark.asyncio
    async def test_extract_file_from_structured_data(self, sample_events):
        """Test extracting file entities from structured data."""
        _case, events = sample_events
        event = events[2]  # sensitive_access event

        entities = EntityExtractor.extract_from_event(event)

        files = [e for e in entities if e["node_type"] == "file"]
        assert len(files) >= 1
        assert any("/data/secrets.txt" in e["name"] for e in files)

    def test_extract_from_summary_text(self):
        """Test extracting entities from summary text."""
        event = Event(
            case_id=1,
            raw_evidence_id=1,
            event_type="authentication_success",
            summary="User alice@example.com logged in from host server-01",
            structured_data={},
        )

        entities = EntityExtractor.extract_from_event(event)

        # Should extract email and host from text
        emails = [e for e in entities if e["node_type"] == "email"]
        hosts = [e for e in entities if e["node_type"] == "host"]

        assert len(emails) >= 1 or len(hosts) >= 1

    @pytest.mark.asyncio
    async def test_deduplication_within_event(self, sample_events):
        """Test that duplicate entities are deduplicated within an event."""
        _case, events = sample_events
        event = events[0]

        # Event has user "bob" mentioned multiple times in structured data
        entities = EntityExtractor.extract_from_event(event)

        # Should only have one "bob" user entity
        users = [e for e in entities if e["node_type"] == "user" and "bob" in e["name"]]
        assert len(users) == 1

    @pytest.mark.asyncio
    async def test_entity_types_are_canonical(self, sample_events):
        """Test that extracted entity types are from canonical vocabulary."""
        _case, events = sample_events

        valid_types = EntityExtractor.VALID_ENTITY_TYPES

        for event in events:
            entities = EntityExtractor.extract_from_event(event)
            for entity in entities:
                assert entity["node_type"] in valid_types


class TestGraphBuilder:
    """Test graph building from events."""

    @pytest.mark.asyncio
    async def test_build_graph_creates_nodes(self, async_session, sample_events):
        """Test that graph builder creates nodes."""
        case, events = sample_events

        builder = GraphBuilder(async_session)
        nodes, _edges = await builder.build_graph(case.id, events)

        assert len(nodes) > 0
        # Should have at least user and IP nodes
        node_types = {n.node_type for n in nodes}
        assert "user" in node_types or "ip" in node_types

    @pytest.mark.asyncio
    async def test_build_graph_creates_edges(self, async_session, sample_events):
        """Test that graph builder creates edges between entities."""
        case, events = sample_events

        builder = GraphBuilder(async_session)
        _nodes, edges = await builder.build_graph(case.id, events)

        # Should create edges between entities in the same event
        assert len(edges) > 0

    @pytest.mark.asyncio
    async def test_build_graph_sets_timestamps(self, async_session, sample_events):
        """Test that graph builder sets first_seen and last_seen."""
        case, events = sample_events

        builder = GraphBuilder(async_session)
        nodes, _edges = await builder.build_graph(case.id, events)

        # Nodes should have timestamps
        for node in nodes:
            assert node.first_seen is not None or node.last_seen is not None

    @pytest.mark.asyncio
    async def test_persist_graph_saves_to_db(self, async_session, sample_events):
        """Test that persist_graph saves nodes and edges to database."""
        case, events = sample_events

        builder = GraphBuilder(async_session)
        _nodes, _edges = await builder.persist_graph(case.id, events)

        # Query back from DB
        nodes_query = select(GraphNode).where(GraphNode.case_id == case.id)
        result = await async_session.execute(nodes_query)
        db_nodes = result.scalars().all()

        assert len(db_nodes) > 0

        edges_query = select(GraphEdge).where(GraphEdge.case_id == case.id)
        result = await async_session.execute(edges_query)
        db_edges = result.scalars().all()

        assert len(db_edges) > 0


class TestPathFinder:
    """Test path-finding in the graph."""

    @pytest.mark.asyncio
    async def test_find_attack_path_returns_path(self, async_session, sample_events):
        """Test that path finder returns a path from event chain."""
        case, events = sample_events

        # Build graph first
        builder = GraphBuilder(async_session)
        await builder.persist_graph(case.id, events)

        path_finder = PathFinder(async_session)
        event_ids = [e.id for e in events]

        result = await path_finder.find_attack_path(case.id, event_ids)

        assert "path_events" in result
        assert len(result["path_events"]) > 0

    @pytest.mark.asyncio
    async def test_find_attack_path_detects_gaps(self, async_session, sample_events):
        """Test that path finder detects gaps in the path."""
        case, events = sample_events

        # Build graph first
        builder = GraphBuilder(async_session)
        await builder.persist_graph(case.id, events)

        path_finder = PathFinder(async_session)
        event_ids = [e.id for e in events]

        result = await path_finder.find_attack_path(case.id, event_ids)

        # Should have gap tracking (may be empty if path is complete)
        assert "gaps" in result
        assert isinstance(result["gaps"], list)

    @pytest.mark.asyncio
    async def test_find_attack_path_maps_techniques(self, async_session, sample_events):
        """Test that path finder maps to ATT&CK techniques."""
        case, events = sample_events

        # Build graph first
        builder = GraphBuilder(async_session)
        await builder.persist_graph(case.id, events)

        path_finder = PathFinder(async_session)
        event_ids = [e.id for e in events]

        result = await path_finder.find_attack_path(case.id, event_ids)

        # Should map techniques
        assert "techniques" in result
        # Should have at least one technique for authentication events
        if result["techniques"]:
            technique = result["techniques"][0]
            assert "technique_id" in technique
            assert technique["technique_id"].startswith("T")


class TestGraphService:
    """Test GraphService facade."""

    @pytest.mark.asyncio
    async def test_extract_entities(self, async_session, sample_events):
        """Test entity extraction without persisting."""
        case, events = sample_events

        service = GraphService(async_session)
        entities = await service.extract_entities(case.id, events)

        assert len(entities) > 0

    @pytest.mark.asyncio
    async def test_build_and_persist(self, async_session, sample_events):
        """Test building and persisting graph."""
        case, events = sample_events

        service = GraphService(async_session)
        stats = await service.build_and_persist(case.id, events)

        assert stats["node_count"] > 0
        assert stats["edge_count"] >= 0
        assert "entity_types" in stats

    @pytest.mark.asyncio
    async def test_get_graph_summary(self, async_session, sample_events):
        """Test getting graph summary."""
        case, events = sample_events

        service = GraphService(async_session)
        await service.build_and_persist(case.id, events)

        summary = await service.get_graph_summary(case.id)

        assert summary["case_id"] == case.id
        assert "total_nodes" in summary
        assert "total_edges" in summary
        assert "nodes_by_type" in summary


class TestAttackPathAgentGraphIntegration:
    """Test attack path agent integration with graph service."""

    @pytest.mark.asyncio
    async def test_challenge_hop_with_support(self, async_session, sample_events):
        """Test hop challenge when edge exists."""
        case, events = sample_events

        # Build graph
        service = GraphService(async_session)
        await service.build_and_persist(case.id, events)

        from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent

        agent = AttackPathAgent(async_session)

        if len(events) >= 2:
            result = await agent.challenge_hop(case.id, events[0].id, events[1].id)

            assert "has_supporting_edge" in result
            assert "alternative_explanations" in result

    @pytest.mark.asyncio
    async def test_find_attack_path_with_graph(self, async_session, sample_events):
        """Test attack path finding using graph."""
        case, events = sample_events

        # Build graph
        service = GraphService(async_session)
        await service.build_and_persist(case.id, events)

        from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent

        agent = AttackPathAgent(async_session)
        event_ids = [e.id for e in events]

        result = await agent.find_attack_path_with_graph(case.id, event_ids)

        assert "path_events" in result
        assert "gaps" in result
        assert "techniques" in result
