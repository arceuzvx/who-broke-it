"""
Graph API routes.

Provides endpoints for knowledge graph operations including entity extraction,
path-finding, and ATT&CK mapping.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from who_broke_it_backend.database.session import AsyncDbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.services.auth import get_current_user_optional
from who_broke_it_backend.services.graph_service import GraphService

router = APIRouter(prefix="/cases/{case_id}", tags=["Graph"])


class GraphSummaryResponse(BaseModel):
    """Response for graph summary."""

    case_id: int
    total_nodes: int
    total_edges: int
    nodes_by_type: dict[str, int]
    edges_by_type: dict[str, int]


class GraphNodeResponse(BaseModel):
    """Response for a graph node."""

    id: int
    node_type: str
    name: str
    event_ids: list[int] | None
    first_seen: str | None
    last_seen: str | None


class GraphEdgeResponse(BaseModel):
    """Response for a graph edge."""

    id: int
    source_node_id: int
    target_node_id: int
    edge_type: str
    event_ids: list[int] | None
    timestamps: list[str] | None
    context: str | None


class PathRequest(BaseModel):
    """Request for path-finding."""

    chain_event_ids: list[int] = Field(
        ...,
        description="Ordered list of event IDs forming the attack chain",
    )


class GapResponse(BaseModel):
    """Response for a detected gap in the path."""

    type: str
    between_events: list[int] | None
    between_nodes: list[int] | None
    description: str


class AttackPathResponse(BaseModel):
    """Response for attack path analysis."""

    case_id: int
    path_events: list[dict]
    path_nodes: list[dict]
    gaps: list[GapResponse]
    techniques: list[dict]
    chain_length: int
    gap_count: int
    # Optional LLM narration: plain-language headline per chain step, keyed
    # by event id ("{event_id}": "headline"). Additive and backward
    # compatible; None when the LLM pass is unavailable or fails (the
    # deterministic summaries always stand).
    narration: dict[str, str] | None = None
    # Knowledge-graph view: nodes = entities (key/node_type/name), edges =
    # actor→target with contributing event_ids, plus optional LLM hover
    # labels (entity_descriptions keyed by entity key, actions keyed by
    # event id). Deterministic labels stand when the LLM pass is
    # unavailable.
    graph: dict = Field(default_factory=dict)


class GraphBuildResponse(BaseModel):
    """Response for graph building."""

    case_id: int
    node_count: int
    edge_count: int
    entity_types: list[str]


class HopChallengeResponse(BaseModel):
    """Response for hop challenge (Skeptic integration)."""

    has_supporting_edge: bool
    supporting_event_ids: list[int]
    gap_type: str | None
    alternative_explanations: list[str]
    edge_count: int | None
    has_correlation: bool | None
    correlation_type: str | None


@router.get(
    "/graph",
    response_model=dict,
    summary="Get case graph",
    description="Retrieve the knowledge graph for a case including nodes, edges, and summary statistics.",
)
async def get_case_graph(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Get the knowledge graph for a case.

    Returns nodes, edges, and summary statistics.
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    graph_service = GraphService(db)
    summary = await graph_service.get_graph_summary(case_id)

    # Fetch nodes and edges
    from sqlalchemy import select

    from who_broke_it_backend.models.graph import GraphEdge, GraphNode

    nodes_query = select(GraphNode).where(GraphNode.case_id == case_id)
    nodes_result = await db.execute(nodes_query)
    nodes = nodes_result.scalars().all()

    edges_query = select(GraphEdge).where(GraphEdge.case_id == case_id)
    edges_result = await db.execute(edges_query)
    edges = edges_result.scalars().all()

    return {
        "case_id": case_id,
        "summary": summary,
        "nodes": [
            {
                "id": node.id,
                "node_type": node.node_type,
                "name": node.name,
                "event_ids": node.event_ids,
                "first_seen": node.first_seen.isoformat() if node.first_seen else None,
                "last_seen": node.last_seen.isoformat() if node.last_seen else None,
            }
            for node in nodes
        ],
        "edges": [
            {
                "id": edge.id,
                "source_node_id": edge.source_node_id,
                "target_node_id": edge.target_node_id,
                "edge_type": edge.edge_type,
                "event_ids": edge.event_ids,
                "timestamps": edge.timestamps if edge.timestamps else None,
                "context": edge.context,
            }
            for edge in edges
        ],
    }


@router.post(
    "/graph/build",
    response_model=GraphBuildResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Build graph from events",
    description="Build the knowledge graph from a case's events. This extracts entities and creates edges.",
)
async def build_case_graph(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Build the knowledge graph for a case.

    Extracts entities from events and creates the graph structure.
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Fetch events
    from sqlalchemy import select

    from who_broke_it_backend.models.event import Event

    events_query = select(Event).where(Event.case_id == case_id)
    events_result = await db.execute(events_query)
    events = events_result.scalars().all()

    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"No events found for case {case_id}",
        )

    # Build graph
    graph_service = GraphService(db)
    stats = await graph_service.build_and_persist(case_id, events)

    return GraphBuildResponse(
        case_id=case_id,
        node_count=stats["node_count"],
        edge_count=stats["edge_count"],
        entity_types=stats["entity_types"],
    )


@router.get(
    "/attack-path",
    response_model=AttackPathResponse,
    summary="Get the case's attack path",
    description=(
        "Reconstruct the attack path from the latest correlation run's "
        "sequence matches (severity-aware, capped). Read-only; the same "
        "chain selection the investigation pipeline uses, so the endpoint "
        "and reports agree by construction."
    ),
)
async def get_attack_path(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Reconstruct the attack path without requiring a client-supplied chain.
    """
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )
    if case.owner_id and user_identity and case.owner_id != user_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {user_identity} does not own case {case_id}",
        )

    graph_service = GraphService(db)
    chain = await graph_service.select_chain(case_id)
    if not chain:
        return AttackPathResponse(
            case_id=case_id,
            path_events=[],
            path_nodes=[],
            gaps=[],
            techniques=[],
            chain_length=0,
            gap_count=0,
            graph={"nodes": [], "edges": [], "entity_descriptions": {}, "actions": {}},
        )

    path_result = await graph_service.find_attack_path(case_id, chain)
    if "error" in path_result:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=path_result["error"],
        )

    gaps = [
        GapResponse(
            type=gap["type"],
            between_events=gap.get("between_events"),
            between_nodes=gap.get("between_nodes"),
            description=gap["description"],
        )
        for gap in path_result.get("gaps", [])
    ]

    # Optional LLM narration of the chain (one bounded call, validated
    # against the chain's event ids, cached). None -> the deterministic
    # summaries stand; the endpoint never fails because of narration.
    narration = await graph_service.narrate_chain(path_result["path_events"])

    # Knowledge-graph view: actor→action→target triplets derived
    # deterministically, hover labels written by one bounded LLM call.
    # None -> deterministic labels stand; the endpoint never fails.
    from who_broke_it_backend.services.graph_service import derive_graph_triplets

    # Recorded severity per event (from the sequence rules) colours the
    # graph's edges: attack steps vs routine activity.
    severity_by_event = await graph_service.event_severities(case_id)
    for path_event in path_result["path_events"]:
        path_event["severity_by_event"] = {
            str(event_id): severity for event_id, severity in severity_by_event.items()
        }

    graph_nodes, graph_edges = derive_graph_triplets(path_result["path_events"])
    descriptions = await graph_service.describe_graph(path_result["path_events"])

    return AttackPathResponse(
        case_id=case_id,
        path_events=path_result["path_events"],
        path_nodes=path_result["path_nodes"],
        gaps=gaps,
        techniques=path_result.get("techniques", []),
        chain_length=path_result["chain_length"],
        gap_count=path_result["gap_count"],
        narration=narration,
        graph={
            "nodes": graph_nodes,
            "edges": graph_edges,
            "entity_descriptions": (descriptions or {}).get("entity_descriptions", {}),
            "actions": (descriptions or {}).get("actions", {}),
        },
    )


@router.post(
    "/graph/path",
    response_model=AttackPathResponse,
    summary="Find attack path",
    description="Find the attack path from a chain of events using graph-based path-finding.",
)
async def find_attack_path(
    case_id: int,
    request: PathRequest,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Find attack path from event chain.

    Uses graph-based path-finding with explicit gap detection.
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    graph_service = GraphService(db)
    path_result = await graph_service.find_attack_path(case_id, request.chain_event_ids)

    if "error" in path_result:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=path_result["error"],
        )

    # Convert gaps to response format
    gaps = []
    for gap in path_result.get("gaps", []):
        gaps.append(
            GapResponse(
                type=gap["type"],
                between_events=gap.get("between_events"),
                between_nodes=gap.get("between_nodes"),
                description=gap["description"],
            )
        )

    return AttackPathResponse(
        case_id=case_id,
        path_events=path_result["path_events"],
        path_nodes=path_result["path_nodes"],
        gaps=gaps,
        techniques=path_result.get("techniques", []),
        chain_length=path_result["chain_length"],
        gap_count=path_result["gap_count"],
    )


@router.get(
    "/graph/summary",
    response_model=GraphSummaryResponse,
    summary="Get graph summary",
    description="Get summary statistics for a case's graph.",
)
async def get_graph_summary(
    case_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Get graph summary statistics.
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    graph_service = GraphService(db)
    summary = await graph_service.get_graph_summary(case_id)

    return GraphSummaryResponse(**summary)


@router.get(
    "/graph/hop-challenge/{from_event_id}/{to_event_id}",
    response_model=HopChallengeResponse,
    summary="Challenge hop",
    description="Challenge a hop between two events (for Skeptic integration).",
)
async def challenge_hop(
    case_id: int,
    from_event_id: int,
    to_event_id: int,
    db: AsyncDbSession,
    user_identity: str = Depends(get_current_user_optional),
):
    """
    Challenge a hop in the attack path.

    Used by the Skeptic to verify evidence for inference leaps.
    """
    # Verify case exists
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent

    agent = AttackPathAgent(db)
    result = await agent.challenge_hop(case_id, from_event_id, to_event_id)

    return HopChallengeResponse(**result)
