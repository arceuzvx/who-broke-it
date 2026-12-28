"""
Correlation engine - main orchestration facade.

Orchestrates the full correlation pipeline:
1. Timeline reconstruction
2. Event correlation
3. Entity graph building
4. Sequence detection
5. Hypothesis generation
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.models.correlation_result import CorrelationResult
from who_broke_it_backend.models.correlation_run import CorrelationRun
from who_broke_it_backend.models.event_correlation import EventCorrelation
from who_broke_it_backend.services.correlation.entity_graph import EntityGraphService
from who_broke_it_backend.services.correlation.event_linker import EventLinkerService
from who_broke_it_backend.services.correlation.hypothesis import (
    Hypothesis,
    HypothesisService,
)
from who_broke_it_backend.services.correlation.sequence_detector import (
    DetectedSequence,
    SequenceDetectorService,
)
from who_broke_it_backend.services.correlation.timeline import (
    TimelineResult,
    TimelineService,
)

# Algorithm version for reproducibility
ALGORITHM_VERSION = "1.0.0"


@dataclass
class CorrelationEngineResult:
    """Complete correlation engine output."""

    correlation_run_id: int
    timeline: TimelineResult = field(default_factory=TimelineResult)
    correlations: list[EventCorrelation] = field(default_factory=list)
    entity_graph: dict = field(default_factory=dict)
    detected_sequences: list[DetectedSequence] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    status: str = "completed"
    error_message: str | None = None
    metrics: dict = field(default_factory=dict)


class CorrelationEngine:
    """
    Main correlation engine facade.

    Orchestrates the full correlation pipeline and stores results.
    """

    def __init__(self, session: AsyncSession):
        """
        Initialize correlation engine.

        Args:
            session: Async database session
        """
        self.session = session
        self.timeline_service = TimelineService(session)
        self.event_linker_service = EventLinkerService(session)
        self.entity_graph_service = EntityGraphService(session)
        self.sequence_detector_service = SequenceDetectorService(session)
        self.hypothesis_service = HypothesisService()

    async def run_correlation(self, case_id: int) -> CorrelationEngineResult:
        """
        Run full correlation pipeline for a case.

        Args:
            case_id: Case ID to correlate

        Returns:
            CorrelationEngineResult with all outputs
        """
        started_at = datetime.now(UTC)

        # Create correlation run record
        correlation_run = CorrelationRun(
            case_id=case_id,
            started_at=started_at,
            status="running",
            algorithm_version=ALGORITHM_VERSION,
            config_json={
                "temporal_window_seconds": 300,
                "entity_match_required": True,
            },
        )
        self.session.add(correlation_run)
        await self.session.commit()
        await self.session.refresh(correlation_run)

        try:
            # Step 1: Reconstruct timeline
            timeline = await self.timeline_service.reconstruct_timeline(case_id)

            # Step 2: Correlate events
            event_correlations = await self.event_linker_service.correlate_events(
                case_id
            )

            # Save correlations
            saved_correlations = []
            for corr in event_correlations:
                saved_corr = await self.event_linker_service.save_correlation(
                    case_id, corr
                )
                saved_correlations.append(saved_corr)

            # Step 3: Build entity graph
            entity_graph = await self.entity_graph_service.build_graph(case_id)

            # Step 4: Detect suspicious sequences
            detected_sequences = await self.sequence_detector_service.detect_sequences(
                case_id
            )

            # Step 5: Generate hypotheses
            hypotheses = self.hypothesis_service.generate_hypotheses_from_sequences(
                detected_sequences
            )

            completed_at = datetime.now(UTC)
            duration_ms = (completed_at - started_at).total_seconds() * 1000

            # Update correlation run status
            correlation_run.completed_at = completed_at
            correlation_run.status = "completed"
            correlation_run.metrics_json = {
                "event_count": timeline.total_events,
                "correlation_count": len(saved_correlations),
                "entity_count": entity_graph.total_nodes,
                "relationship_count": entity_graph.total_edges,
                "sequence_count": len(detected_sequences),
                "hypothesis_count": len(hypotheses),
                "duration_ms": duration_ms,
            }
            await self.session.commit()

            # Save results
            await self._save_results(
                correlation_run.id,
                timeline,
                saved_correlations,
                entity_graph,
                detected_sequences,
                hypotheses,
            )

            return CorrelationEngineResult(
                correlation_run_id=correlation_run.id,
                timeline=timeline,
                correlations=saved_correlations,
                entity_graph={
                    "nodes": entity_graph.total_nodes,
                    "edges": entity_graph.total_edges,
                },
                detected_sequences=detected_sequences,
                hypotheses=hypotheses,
                status="completed",
                metrics=correlation_run.metrics_json,
            )

        except Exception as e:  # noqa: BLE001 - Top-level exception for correlation pipeline
            # Mark run as failed
            correlation_run.completed_at = datetime.now(UTC)
            correlation_run.status = "failed"
            correlation_run.error_message = str(e)
            await self.session.commit()

            return CorrelationEngineResult(
                correlation_run_id=correlation_run.id,
                status="failed",
                error_message=str(e),
            )

    async def _save_results(
        self,
        run_id: int,
        timeline: TimelineResult,
        correlations: list[EventCorrelation],
        entity_graph: dict,
        sequences: list[DetectedSequence],
        hypotheses: list[Hypothesis],
    ) -> None:
        """Save correlation results to database."""

        # Save timeline result
        timeline_result = CorrelationResult(
            correlation_run_id=run_id,
            result_type="timeline",
            result_data_json={
                "total_events": timeline.total_events,
                "gap_count": len(timeline.gaps),
                "anomaly_count": len(timeline.anomalies),
                "time_range_start": timeline.time_range_start.isoformat()
                if timeline.time_range_start
                else None,
                "time_range_end": timeline.time_range_end.isoformat()
                if timeline.time_range_end
                else None,
            },
            confidence_score=0.95,  # High confidence for deterministic timeline
            evidence_count=timeline.total_events,
            summary=f"Timeline with {timeline.total_events} events, {len(timeline.gaps)} gaps, {len(timeline.anomalies)} anomalies",
        )
        self.session.add(timeline_result)

        # Save entity graph result
        graph_result = CorrelationResult(
            correlation_run_id=run_id,
            result_type="entity_graph",
            result_data_json={
                "node_count": entity_graph.total_nodes,
                "edge_count": entity_graph.total_edges,
            },
            confidence_score=0.9,
            evidence_count=entity_graph.total_nodes,
            summary=f"Entity graph with {entity_graph.total_nodes} entities and {entity_graph.total_edges} relationships",
        )
        self.session.add(graph_result)

        # Save sequences result
        if sequences:
            sequences_result = CorrelationResult(
                correlation_run_id=run_id,
                result_type="sequences",
                result_data_json={
                    "sequence_count": len(sequences),
                    "critical_count": len(
                        [s for s in sequences if s.severity.value == "critical"]
                    ),
                    "high_count": len(
                        [s for s in sequences if s.severity.value == "high"]
                    ),
                },
                confidence_score=max(s.confidence for s in sequences)
                if sequences
                else 0.0,
                evidence_count=sum(len(s.event_ids) for s in sequences),
                summary=f"Detected {len(sequences)} suspicious sequences",
            )
            self.session.add(sequences_result)
            await self.session.flush()

            # Persist each detected sequence as sequence-type event
            # correlations (rule_id = SEQ-xxx) so the agent pipeline can read
            # the evidenced chains back.
            case_id_result = await self.session.execute(
                select(CorrelationRun.case_id).where(CorrelationRun.id == run_id)
            )
            case_id = case_id_result.scalar_one()
            for sequence in sequences:
                reasoning = (
                    f"{sequence.rule_id}: {sequence.description} "
                    f"(severity={sequence.severity.value}, "
                    f"duration={sequence.duration_seconds:.0f}s)"
                )
                for first_id, second_id in zip(
                    sequence.event_ids, sequence.event_ids[1:]
                ):
                    self.session.add(
                        EventCorrelation(
                            case_id=case_id,
                            correlation_result_id=sequences_result.id,
                            event_id_1=first_id,
                            event_id_2=second_id,
                            correlation_type="sequence",
                            correlation_strength=sequence.confidence,
                            reasoning_text=reasoning,
                            rule_id=sequence.rule_id,
                        )
                    )

        # Save hypotheses result
        if hypotheses:
            hypotheses_result = CorrelationResult(
                correlation_run_id=run_id,
                result_type="hypotheses",
                result_data_json={
                    "hypothesis_count": len(hypotheses),
                    "avg_confidence": sum(h.confidence_score for h in hypotheses)
                    / len(hypotheses),
                },
                confidence_score=max(h.confidence_score for h in hypotheses)
                if hypotheses
                else 0.0,
                evidence_count=sum(len(h.supporting_evidence_ids) for h in hypotheses),
                summary=f"Generated {len(hypotheses)} hypotheses",
            )
            self.session.add(hypotheses_result)

        await self.session.commit()

    async def get_correlation_history(self, case_id: int) -> list[CorrelationRun]:
        """
        Get correlation run history for a case.

        Args:
            case_id: Case ID

        Returns:
            List of CorrelationRun objects
        """
        query = (
            select(CorrelationRun)
            .where(CorrelationRun.case_id == case_id)
            .order_by(CorrelationRun.created_at.desc())
        )

        result = await self.session.execute(query)
        return list(result.scalars().all())

    async def get_latest_correlation(self, case_id: int) -> CorrelationRun | None:
        """
        Get most recent correlation run for a case.

        Args:
            case_id: Case ID

        Returns:
            Most recent CorrelationRun or None
        """
        runs = await self.get_correlation_history(case_id)
        return runs[0] if runs else None
