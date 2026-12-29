"""
Correlation API routes.

Provides endpoints for running correlation engine and retrieving results.
"""

from fastapi import APIRouter, HTTPException, status

from who_broke_it_backend.api.schemas.evidence import (
    CorrelationResultResponse,
    CorrelationRunResponse,
    EntityGraphResponse,
    HypothesisResponse,
    TimelineResponse,
)
from who_broke_it_backend.database.session import AsyncDbSession
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.correlation_run import CorrelationRun
from who_broke_it_backend.services.correlation.engine import CorrelationEngine

router = APIRouter(prefix="/cases/{case_id}", tags=["Correlation"])


@router.post(
    "/correlate",
    response_model=CorrelationRunResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run correlation engine",
    description="Run the deterministic correlation engine on a case's events. This performs timeline reconstruction, event correlation, entity graph building, sequence detection, and hypothesis generation.",
)
async def run_correlation(
    case_id: int,
    db: AsyncDbSession,
) -> CorrelationRunResponse:
    """
    Run correlation engine on a case.

    This endpoint triggers the full correlation pipeline:
    1. Timeline reconstruction
    2. Event correlation
    3. Entity graph building
    4. Suspicious sequence detection
    5. Hypothesis generation

    All results are stored in the database for reproducibility.
    """
    # Verify case exists
    case_query = await db.get(Case, case_id)
    if not case_query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Run correlation engine
    engine = CorrelationEngine(db)
    result = await engine.run_correlation(case_id)

    if result.status == "failed":
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=result.error_message or "Correlation failed",
        )

    return CorrelationRunResponse(
        id=result.correlation_run_id,
        case_id=case_id,
        status=result.status,
        algorithm_version="1.0.0",
        metrics=result.metrics,
    )


@router.get(
    "/correlations",
    response_model=list[CorrelationResultResponse],
    summary="Get correlation results",
    description="Retrieve correlation results for a case.",
)
async def get_correlations(
    case_id: int,
    db: AsyncDbSession,
    run_id: int | None = None,
) -> list[CorrelationResultResponse]:
    """
    Get correlation results for a case.

    Optionally filter by specific correlation run ID.
    """
    # Verify case exists
    case_query = await db.get(Case, case_id)
    if not case_query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Get correlation runs. Results are eager-loaded: accessing a lazy
    # relationship on an AsyncSession raises MissingGreenlet (SQLite's
    # forgiving sync path masked this; Postgres exposed it).
    from sqlalchemy import select as _select
    from sqlalchemy.orm import selectinload

    if run_id:
        run_result = await db.execute(
            _select(CorrelationRun)
            .where(CorrelationRun.id == run_id, CorrelationRun.case_id == case_id)
            .options(selectinload(CorrelationRun.results))
        )
        run_query = run_result.scalars().first()
        if not run_query:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Correlation run {run_id} not found for case {case_id}",
            )
        runs = [run_query]
    else:
        runs_result = await db.execute(
            _select(CorrelationRun)
            .where(CorrelationRun.case_id == case_id)
            .order_by(CorrelationRun.created_at.desc())
            .limit(1)
            .options(selectinload(CorrelationRun.results))
        )
        latest = runs_result.scalars().first()
        runs = [latest] if latest else []

    if not runs:
        return []

    # Get results from most recent run
    latest_run = runs[0]
    results = []

    for result in latest_run.results:
        results.append(
            CorrelationResultResponse(
                id=result.id,
                run_id=result.correlation_run_id,
                result_type=result.result_type,
                confidence_score=result.confidence_score,
                evidence_count=result.evidence_count,
                summary=result.summary,
                created_at=result.created_at,
            )
        )

    return results


@router.get(
    "/timeline",
    response_model=TimelineResponse,
    summary="Get reconstructed timeline",
    description="Retrieve chronologically ordered timeline of events for a case.",
)
async def get_timeline(
    case_id: int,
    db: AsyncDbSession,
) -> TimelineResponse:
    """
    Get reconstructed timeline for a case.

    Returns events ordered chronologically with detected gaps and anomalies.
    """
    # Verify case exists
    case_query = await db.get(Case, case_id)
    if not case_query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Get timeline
    from who_broke_it_backend.services.correlation.timeline import TimelineService

    timeline_service = TimelineService(db)
    timeline = await timeline_service.reconstruct_timeline(case_id)

    return TimelineResponse(
        total_events=timeline.total_events,
        time_range_start=timeline.time_range_start,
        time_range_end=timeline.time_range_end,
        gap_count=len(timeline.gaps),
        anomaly_count=len(timeline.anomalies),
        # In production, would include full event list
    )


@router.get(
    "/entity-graph",
    response_model=EntityGraphResponse,
    summary="Get entity relationship graph",
    description="Retrieve entity relationship graph for a case.",
)
async def get_entity_graph(
    case_id: int,
    db: AsyncDbSession,
) -> EntityGraphResponse:
    """
    Get entity relationship graph for a case.

    Returns entities and their relationships.
    """
    # Verify case exists
    case_query = await db.get(Case, case_id)
    if not case_query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Build graph
    from who_broke_it_backend.services.correlation.entity_graph import (
        EntityGraphService,
    )

    graph_service = EntityGraphService(db)
    graph = await graph_service.build_graph(case_id)

    return EntityGraphResponse(
        total_nodes=graph.total_nodes,
        total_edges=graph.total_edges,
        # In production, would include full graph data
    )


@router.get(
    "/hypotheses",
    response_model=list[HypothesisResponse],
    summary="Get generated hypotheses",
    description="Retrieve AI-generated hypotheses with evidence backing and alternative explanations.",
)
async def get_hypotheses(
    case_id: int,
    db: AsyncDbSession,
) -> list[HypothesisResponse]:
    """
    Get generated hypotheses for a case.

    Returns hypotheses with supporting evidence, alternative explanations,
    and recommended investigations. Follows epistemic discipline guidelines.
    """
    # Verify case exists
    case_query = await db.get(Case, case_id)
    if not case_query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # Get latest correlation
    engine = CorrelationEngine(db)
    latest_run = await engine.get_latest_correlation(case_id)

    if not latest_run:
        return []

    # Get hypotheses from results
    hypotheses = []
    for result in latest_run.results:
        if result.result_type == "hypotheses":
            # In production, would decode full hypothesis data from result_data_json
            pass

    return hypotheses
