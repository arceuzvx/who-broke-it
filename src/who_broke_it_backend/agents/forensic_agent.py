"""Forensic Agent — Technical artifact examination and evidence verification."""

from sqlalchemy import select

from who_broke_it_backend.agents.base import BaseAgent
from who_broke_it_backend.agents.schemas import (
    AgentTask,
    AgentTaskResult,
    ForensicAnalysisRequest,
    ForensicAnalysisResponse,
    TaskStatus,
)
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


class ForensicAgent(BaseAgent[ForensicAnalysisRequest, ForensicAnalysisResponse]):
    """
    Forensic Agent — Examines technical artifacts and validates evidence.

    Responsibilities:
    - Examine timestamps and event sequences
    - Validate evidence integrity
    - Reconstruct action sequences
    - Extract technical indicators

    Tools:
    - get_evidence_chain()
    - verify_evidence_integrity()
    - extract_technical_indicators()
    """

    agent_type = "forensic"
    description = "Examines technical artifacts, validates evidence integrity"

    async def _execute_task_internal(self, task: AgentTask) -> AgentTaskResult:
        """Execute forensic analysis task."""
        try:
            # Parse request from task parameters
            request = ForensicAnalysisRequest(**task.parameters)
            self._check_timeout()

            # Execute analysis based on type
            if request.analysis_type == "integrity_verification":
                response = await self._verify_integrity(request)
            elif request.analysis_type == "chain_reconstruction":
                response = await self._reconstruct_chain(request)
            elif request.analysis_type == "indicator_extraction":
                response = await self._extract_indicators(request)
            else:
                response = await self._verify_integrity(request)

            # Convert response to task result
            findings = []
            if response.integrity_verified:
                findings.append("Evidence integrity verified")
            else:
                findings.append("Evidence integrity issues detected")

            findings.extend(
                [f"Indicator: {i['type']}" for i in response.technical_indicators[:5]]
            )

            # Structured finding: integrity verification is a direct observation
            structured = []
            if response.evidence_ids:
                structured.append(
                    {
                        "claim_type": "observation",
                        "statement": (
                            "Evidence integrity verified"
                            if response.integrity_verified
                            else "Evidence integrity issues detected"
                        ),
                        "evidence_ids": list(response.evidence_ids),
                        "alternatives": [],
                        "confidence": response.confidence_score,
                    }
                )

            # Deterministic sequence-correlation findings (facts layer): each
            # persisted SEQ-xxx match becomes a cited correlation finding —
            # "authentication_failure followed by a success from a new IP
            # within N seconds", not a volume count.
            structured.extend(await self._sequence_findings(request.case_id))

            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.COMPLETED,
                findings=findings,
                structured_findings=structured,
                evidence_ids=response.evidence_ids,
                event_ids=[request.event_id] if request.event_id else [],
                confidence_score=response.confidence_score,
                rationale=response.technical_indicators[0]["value"]
                if response.technical_indicators
                else "Analysis complete",
            )

        except (ValueError, KeyError, TypeError) as e:
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Invalid input: {e!s}",
            )
        except Exception as e:  # noqa: BLE001 - Catch-all for unexpected agent errors
            return AgentTaskResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                status=TaskStatus.FAILED,
                error_message=f"Unexpected error: {e!s}",
            )

    async def _sequence_findings(self, case_id: int) -> list[dict]:
        """Deterministic findings from the persisted sequence correlations.

        Each SEQ-xxx match in the latest correlation run becomes a hedged
        correlation finding citing the chain's evidence. Pure code — the
        facts layer never interprets, it reports what the rules matched.
        """
        from who_broke_it_backend.models.correlation_result import CorrelationResult
        from who_broke_it_backend.models.correlation_run import CorrelationRun
        from who_broke_it_backend.models.event_correlation import EventCorrelation

        run_result = await self.db.execute(
            select(CorrelationRun.id)
            .where(CorrelationRun.case_id == case_id)
            .order_by(CorrelationRun.id.desc())
            .limit(1)
        )
        run_id = run_result.scalars().first()
        if run_id is None:
            return []

        result_ids = (
            (
                await self.db.execute(
                    select(CorrelationResult.id).where(
                        CorrelationResult.correlation_run_id == run_id,
                        CorrelationResult.result_type == "sequences",
                    )
                )
            )
            .scalars()
            .all()
        )
        if not result_ids:
            return []

        corr_result = await self.db.execute(
            select(EventCorrelation)
            .where(
                EventCorrelation.correlation_result_id.in_(result_ids),
                EventCorrelation.correlation_type == "sequence",
            )
            .order_by(EventCorrelation.id)
        )
        correlations = corr_result.scalars().all()
        if not correlations:
            return []

        # Group the consecutive-pair rows back into individual detections.
        # Each detection shares one reasoning string (rule description +
        # duration); different detections of the same rule differ in
        # duration, so (rule_id, reasoning) identifies a single match.
        detections: dict[tuple[str, str], dict] = {}
        for corr in correlations:
            rule = corr.rule_id or "SEQ-unknown"
            reasoning = corr.reasoning_text or ""
            detection = detections.setdefault(
                (rule, reasoning),
                {"chain": [], "strength": corr.correlation_strength or 0.0},
            )
            chain = detection["chain"]
            if corr.event_id_1 not in chain:
                chain.append(corr.event_id_1)
            if corr.event_id_2 not in chain:
                chain.append(corr.event_id_2)

        # Event details for substantive statements.
        all_event_ids = sorted(
            {eid for det in detections.values() for eid in det["chain"]}
        )
        events_result = await self.db.execute(
            select(Event).where(Event.case_id == case_id, Event.id.in_(all_event_ids))
        )
        events_by_id = {e.id: e for e in events_result.scalars().all()}

        # One finding per rule: the strongest detection, with the match count.
        best_per_rule: dict[str, tuple[float, list[int], str]] = {}
        match_counts: dict[str, int] = {}
        for (rule, reasoning), detection in detections.items():
            match_counts[rule] = match_counts.get(rule, 0) + 1
            current = best_per_rule.get(rule)
            if current is None or detection["strength"] > current[0]:
                best_per_rule[rule] = (
                    detection["strength"],
                    detection["chain"],
                    reasoning,
                )

        findings = []
        for rule in sorted(best_per_rule):
            strength, chain, reasoning = best_per_rule[rule]
            steps = []
            for eid in chain:
                event = events_by_id.get(eid)
                if event is None:
                    steps.append(f"event {eid} (outside case scope)")
                    continue
                steps.append(
                    f"{event.event_type} (event {event.id}, "
                    f"{event.timestamp:%H:%M:%S}Z)"
                )
            first, last = events_by_id.get(chain[0]), events_by_id.get(chain[-1])
            gap = (
                f"{(last.timestamp - first.timestamp).total_seconds():.0f}s"
                if first and last and first.timestamp and last.timestamp
                else "unknown"
            )
            evidence_ids = sorted(
                {
                    events_by_id[eid].raw_evidence_id
                    for eid in chain
                    if eid in events_by_id
                }
            )
            count_note = (
                f" Matched {match_counts[rule]} time(s); strongest shown."
                if match_counts[rule] > 1
                else ""
            )
            findings.append(
                {
                    "claim_type": "correlation",
                    "statement": (
                        f"{rule} sequence match: "
                        + " -> ".join(steps)
                        + f" (span {gap}, strength {strength:.2f})."
                        + f" {reasoning.strip()}{count_note}"
                    ),
                    "evidence_ids": evidence_ids,
                    "alternatives": [
                        (
                            "The sequence may reflect legitimate activity "
                            "that coincidentally matches the rule pattern"
                        )
                    ],
                    "confidence": 0.85,
                }
            )
        return findings

    async def _verify_integrity(
        self,
        request: ForensicAnalysisRequest,
    ) -> ForensicAnalysisResponse:
        """Verify evidence integrity."""
        self._check_iterations()

        if not request.evidence_id:
            return ForensicAnalysisResponse(
                integrity_verified=False,
                confidence_score=0.0,
            )

        # Get evidence
        evidence = await self.db.get(RawEvidence, request.evidence_id)
        if not evidence:
            return ForensicAnalysisResponse(
                integrity_verified=False,
                confidence_score=0.0,
            )

        # Verify case scope
        self._validate_case_scope(request.case_id, evidence.case_id)

        # Real integrity check: recompute the SHA-256 over the stored content
        # and compare it with the hash recorded at ingest.
        import hashlib

        recomputed = hashlib.sha256((evidence.content_text or "").encode()).hexdigest()
        integrity_verified = bool(
            evidence.sha256_hash and recomputed == evidence.sha256_hash
        )

        # Build evidence chain
        evidence_chain = [
            {
                "evidence_id": evidence.id,
                "source_type": evidence.source_type,
                "ingested_at": evidence.ingested_at.isoformat()
                if evidence.ingested_at
                else None,
                "sha256_hash": evidence.sha256_hash[:16] + "..."
                if evidence.sha256_hash
                else None,
                "integrity_verified": integrity_verified,
            },
        ]

        return ForensicAnalysisResponse(
            evidence_chain=evidence_chain,
            integrity_verified=integrity_verified,
            evidence_ids=[evidence.id],
            # Schema caps confidence at 0.9 for every agent (the verifier
            # treats >0.9 as a red flag); integrity verification is strong
            # but not absolute.
            confidence_score=0.9 if integrity_verified else 0.5,
        )

    async def _reconstruct_chain(
        self,
        request: ForensicAnalysisRequest,
    ) -> ForensicAnalysisResponse:
        """Reconstruct evidence chain for an event."""
        self._check_iterations()

        if not request.event_id:
            return ForensicAnalysisResponse(
                confidence_score=0.0,
            )

        # Get event
        event = await self.db.get(Event, request.event_id)
        if not event:
            return ForensicAnalysisResponse(
                confidence_score=0.0,
            )

        # Verify case scope
        self._validate_case_scope(request.case_id, event.case_id)

        # Get raw evidence
        raw_evidence = await self.db.get(RawEvidence, event.raw_evidence_id)

        evidence_chain = [
            {
                "event_id": event.id,
                "event_type": event.event_type,
                "timestamp": event.timestamp.isoformat() if event.timestamp else None,
                "raw_evidence_id": event.raw_evidence_id,
            },
        ]

        if raw_evidence:
            evidence_chain.append(
                {
                    "evidence_id": raw_evidence.id,
                    "source_type": raw_evidence.source_type,
                    "sha256_hash": raw_evidence.sha256_hash[:16] + "..."
                    if raw_evidence.sha256_hash
                    else None,
                },
            )

        # Build timeline sequence
        timeline_sequence = [
            {
                "event_id": event.id,
                "timestamp": event.timestamp.isoformat() if event.timestamp else None,
                "event_type": event.event_type,
                "summary": event.summary,
            },
        ]

        return ForensicAnalysisResponse(
            event_id=event.id,
            evidence_chain=evidence_chain,
            integrity_verified=raw_evidence.integrity_verified
            if raw_evidence
            else False,
            timeline_sequence=timeline_sequence,
            evidence_ids=[event.raw_evidence_id],
            confidence_score=0.9,
        )

    async def _extract_indicators(
        self,
        request: ForensicAnalysisRequest,
    ) -> ForensicAnalysisResponse:
        """Extract technical indicators from event."""
        self._check_iterations()

        indicators = []

        if request.event_id:
            event = await self.db.get(Event, request.event_id)
            if event:
                self._validate_case_scope(request.case_id, event.case_id)

                # Extract indicators from structured data
                if event.structured_data:
                    # IP addresses
                    for key, value in event.structured_data.items():
                        if isinstance(value, str):
                            # Simple IP detection
                            if self._is_ip_address(value):
                                indicators.append(
                                    {
                                        "type": "ip_address",
                                        "value": value,
                                        "source": key,
                                    },
                                )
                            # User agents
                            if "user" in key.lower() or "agent" in key.lower():
                                indicators.append(
                                    {
                                        "type": "user_agent",
                                        "value": value,
                                        "source": key,
                                    },
                                )

                # Add event type as indicator
                indicators.append(
                    {
                        "type": "event_type",
                        "value": event.event_type,
                        "source": "event",
                    },
                )

                # Add summary as indicator
                if event.summary:
                    indicators.append(
                        {"type": "summary", "value": event.summary, "source": "event"},
                    )

                evidence_ids = [event.raw_evidence_id]

        return ForensicAnalysisResponse(
            event_id=request.event_id,
            technical_indicators=indicators,
            evidence_ids=evidence_ids if request.event_id else [],
            confidence_score=min(0.9, 0.5 + len(indicators) * 0.1),
        )

    def _is_ip_address(self, value: str) -> bool:
        """Check if string is an IP address (simplified)."""
        parts = value.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False

    # Tool methods for agent tool interface

    async def get_evidence_chain(
        self,
        case_id: int,
        event_id: int,
    ) -> list[dict]:
        """
        Get evidence chain for an event.

        Tool: get_evidence_chain
        """
        self._validate_case_scope(case_id, case_id)

        request = ForensicAnalysisRequest(
            case_id=case_id,
            event_id=event_id,
            analysis_type="chain_reconstruction",
        )
        response = await self._reconstruct_chain(request)
        return response.evidence_chain

    async def verify_evidence_integrity(
        self,
        case_id: int,
        evidence_id: int,
    ) -> bool:
        """
        Verify evidence integrity.

        Tool: verify_evidence_integrity
        """
        self._validate_case_scope(case_id, case_id)

        request = ForensicAnalysisRequest(
            case_id=case_id,
            evidence_id=evidence_id,
            analysis_type="integrity_verification",
        )
        response = await self._verify_integrity(request)
        return response.integrity_verified

    async def extract_technical_indicators(
        self,
        case_id: int,
        event_id: int,
    ) -> list[dict]:
        """
        Extract technical indicators from event.

        Tool: extract_technical_indicators
        """
        self._validate_case_scope(case_id, case_id)

        request = ForensicAnalysisRequest(
            case_id=case_id,
            event_id=event_id,
            analysis_type="indicator_extraction",
        )
        response = await self._extract_indicators(request)
        return response.technical_indicators
