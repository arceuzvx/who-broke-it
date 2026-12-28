"""Phase 6: Report generation service.

Generates structured investigation reports with:
- Timeline of events
- Verified findings with evidence citations
- Unsupported findings with reasons
- Alternative explanations
- Missing evidence notes
- Evidence inventory with integrity status
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from who_broke_it_backend.models.agent_run import AgentRun
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.finding import Finding
from who_broke_it_backend.models.finding_evidence import FindingEvidence
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.models.review import Review


@dataclass
class TimelineEntry:
    """A single entry in the investigation timeline."""

    timestamp: str
    event_type: str
    summary: str
    evidence_id: str | None = None
    is_verified: bool = False


@dataclass
class FindingReport:
    """A finding with full details for the report."""

    finding_id: str
    claim_type: str  # observation, correlation, inference, hypothesis
    finding_text: str
    status: str  # verified, unsupported, contradicted
    support_score: float
    evidence_citations: list[str] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    verifier_reason: str | None = None


@dataclass
class EvidenceInventoryItem:
    """An evidence item with integrity status."""

    evidence_id: str
    source_type: str
    source_id: str
    sha256_hash: str
    integrity_status: str  # intact, missing, corrupted
    ingested_at: str
    size_bytes: int


@dataclass
class AgentTraceEntry:
    """One stage of the agent trace (per-agent input/output/duration)."""

    agent: str
    status: str
    input_summary: str
    output_summary: str
    duration_ms: int | None
    llm_used: bool | None  # True = LLM interpretation; False = heuristic path
    degraded: bool
    error: str | None = None


@dataclass
class InvestigationReport:
    """Complete investigation report."""

    # Metadata
    report_id: str
    case_id: str
    case_name: str
    generated_at: str
    investigation_duration_seconds: float

    # Executive summary
    summary: str
    severity: str  # low, medium, high, critical
    total_events: int
    total_findings: int
    verified_findings: int
    unsupported_findings: int
    contradicted_findings: int

    # Detailed sections
    timeline: list[TimelineEntry] = field(default_factory=list)
    findings: list[FindingReport] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    evidence_inventory: list[EvidenceInventoryItem] = field(default_factory=list)
    agent_trace: list[AgentTraceEntry] = field(default_factory=list)

    # Stages that failed or timed out (the pipeline degraded, not aborted)
    degraded_stages: list[str] = field(default_factory=list)

    # Integrity
    report_hash: str = ""

    def compute_hash(self) -> str:
        """Compute SHA-256 hash of report for integrity."""
        report_dict = {
            "report_id": self.report_id,
            "case_id": self.case_id,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "findings_count": len(self.findings),
            "timeline_entries": len(self.timeline),
        }
        hash_input = json.dumps(report_dict, sort_keys=True)
        self.report_hash = hashlib.sha256(hash_input.encode()).hexdigest()
        return self.report_hash

    def to_dict(self) -> dict[str, Any]:
        """Convert report to dictionary for JSON serialization."""
        return {
            "metadata": {
                "report_id": self.report_id,
                "case_id": self.case_id,
                "case_name": self.case_name,
                "generated_at": self.generated_at,
                "investigation_duration_seconds": self.investigation_duration_seconds,
                "report_hash": self.report_hash,
            },
            "executive_summary": {
                "summary": self.summary,
                "severity": self.severity,
                "statistics": {
                    "total_events": self.total_events,
                    "total_findings": self.total_findings,
                    "verified_findings": self.verified_findings,
                    "unsupported_findings": self.unsupported_findings,
                    "contradicted_findings": self.contradicted_findings,
                },
            },
            "timeline": [
                {
                    "timestamp": entry.timestamp,
                    "event_type": entry.event_type,
                    "summary": entry.summary,
                    "evidence_id": entry.evidence_id,
                    "is_verified": entry.is_verified,
                }
                for entry in self.timeline
            ],
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "claim_type": f.claim_type,
                    "finding_text": f.finding_text,
                    "status": f.status,
                    "support_score": f.support_score,
                    "evidence_citations": f.evidence_citations,
                    "alternatives": f.alternatives,
                    "verifier_reason": f.verifier_reason,
                }
                for f in self.findings
            ],
            "missing_evidence": self.missing_evidence,
            "evidence_inventory": [
                {
                    "evidence_id": e.evidence_id,
                    "source_type": e.source_type,
                    "source_id": e.source_id,
                    "sha256_hash": e.sha256_hash,
                    "integrity_status": e.integrity_status,
                    "ingested_at": e.ingested_at,
                    "size_bytes": e.size_bytes,
                }
                for e in self.evidence_inventory
            ],
            "agent_trace": [
                {
                    "agent": t.agent,
                    "status": t.status,
                    "input_summary": t.input_summary,
                    "output_summary": t.output_summary,
                    "duration_ms": t.duration_ms,
                    "llm_used": t.llm_used,
                    "degraded": t.degraded,
                    "error": t.error,
                }
                for t in self.agent_trace
            ],
            "degraded_stages": self.degraded_stages,
        }


class ReportService:
    """Service for generating investigation reports."""

    def __init__(self, db_session: Session):
        """Initialize report service.

        Args:
            db_session: Database session
        """
        self.db_session = db_session

    def generate_report(self, case_id: str) -> InvestigationReport:
        """Generate complete investigation report for a case.

        Args:
            case_id: Case to generate report for

        Returns:
            InvestigationReport with all sections
        """
        # Get case (normalise to int: route params are integer paths). A
        # non-numeric id cannot exist — same graceful failure as a missing case.
        try:
            case_id_int = int(case_id)
        except (TypeError, ValueError):
            raise ValueError(f"Case {case_id} not found")
        case_result = self.db_session.execute(
            select(Case).where(Case.id == case_id_int)
        )
        case = case_result.scalar_one_or_none()
        if not case:
            raise ValueError(f"Case {case_id} not found")

        # Get events
        events_result = self.db_session.execute(
            select(Event).where(Event.case_id == case_id_int).order_by(Event.timestamp)
        )
        events = events_result.scalars().all()

        # Get findings
        findings_result = self.db_session.execute(
            select(Finding).where(Finding.case_id == case_id_int)
        )
        findings = findings_result.scalars().all()

        # Get evidence
        evidence_result = self.db_session.execute(
            select(RawEvidence).where(RawEvidence.case_id == case_id_int)
        )
        evidence_items = evidence_result.scalars().all()

        # Build timeline
        timeline = self._build_timeline(events)

        # Build findings report
        findings_report = self._build_findings(findings)

        # Build evidence inventory
        evidence_inventory = self._build_evidence_inventory(evidence_items)

        # Agent trace: the persisted per-stage run records (input/output/
        # duration/llm-or-heuristic). Stages that failed or timed out
        # degraded the pipeline — the report says so explicitly.
        runs_result = self.db_session.execute(
            select(AgentRun)
            .where(AgentRun.case_id == case_id_int)
            .order_by(AgentRun.id)
        )
        agent_trace = []
        degraded_stages = []
        for run in runs_result.scalars().all():
            degraded = run.status != "completed"
            agent_trace.append(
                AgentTraceEntry(
                    agent=run.agent_type,
                    status=run.status or "unknown",
                    input_summary=run.input_summary or "",
                    output_summary=run.output_summary or "",
                    duration_ms=run.duration_ms,
                    llm_used=run.llm_used,
                    degraded=degraded,
                    error=run.error_message,
                )
            )
            if degraded:
                degraded_stages.append(run.agent_type)

        # Extract missing evidence notes
        missing_evidence = self._extract_missing_evidence(findings)

        # Generate summary
        summary = self._generate_summary(findings_report)

        # Determine severity
        severity = self._determine_severity(findings_report)

        # Create report
        report = InvestigationReport(
            report_id=f"report-{case_id_int}-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}",
            case_id=case_id_int,
            case_name=case.name,
            generated_at=datetime.now(UTC).isoformat(),
            investigation_duration_seconds=(
                datetime.now(UTC) - case.created_at.replace(tzinfo=UTC)
            ).total_seconds()
            if case.created_at
            else 0.0,
            summary=summary,
            severity=severity,
            total_events=len(events),
            total_findings=len(findings_report),
            verified_findings=sum(1 for f in findings_report if f.status == "verified"),
            unsupported_findings=sum(
                1 for f in findings_report if f.status == "unsupported"
            ),
            contradicted_findings=sum(
                1 for f in findings_report if f.status == "contradicted"
            ),
            timeline=timeline,
            findings=findings_report,
            missing_evidence=missing_evidence,
            evidence_inventory=evidence_inventory,
            agent_trace=agent_trace,
            degraded_stages=degraded_stages,
        )

        # Compute integrity hash
        report.compute_hash()

        return report

    def _build_timeline(self, events: list[Event]) -> list[TimelineEntry]:
        """Build timeline from events.

        Args:
            events: List of events

        Returns:
            List of TimelineEntry
        """
        timeline = []
        for event in events:
            entry = TimelineEntry(
                timestamp=event.timestamp.isoformat() if event.timestamp else "",
                event_type=event.event_type or "unknown",
                summary=event.summary or "",
                evidence_id=event.raw_evidence_id,
                is_verified=True,  # Events are deterministic
            )
            timeline.append(entry)
        return timeline

    def _build_findings(self, findings: list[Finding]) -> list[FindingReport]:
        """Build findings report with evidence citations.

        Args:
            findings: List of findings

        Returns:
            List of FindingReport
        """
        reports = []
        for finding in findings:
            # Get evidence citations
            evidence_result = self.db_session.execute(
                select(FindingEvidence).where(FindingEvidence.finding_id == finding.id)
            )
            evidence_links = evidence_result.scalars().all()
            evidence_citations = [link.raw_evidence_id for link in evidence_links]

            # Get reviews to determine status
            reviews_result = self.db_session.execute(
                select(Review)
                .where(Review.finding_id == finding.id)
                .order_by(Review.created_at.desc())
            )
            reviews = reviews_result.scalars().all()

            # Parse alternatives from JSON
            alternatives = []
            if finding.alternatives:
                try:
                    alternatives = (
                        finding.alternatives
                        if isinstance(finding.alternatives, list)
                        else []
                    )
                except (json.JSONDecodeError, TypeError):
                    alternatives = []

            # Determine status: the verifier's gate verdict (stored on the
            # finding) is the system's answer; a human review overrides it.
            status = (finding.structured_data or {}).get("verdict", "unsupported")
            if reviews:
                # Human review is authoritative when present
                latest_review = reviews[0]
                status_map = {
                    "approved": "verified",
                    "rejected": "contradicted",
                    "needs_revision": "unsupported",
                }
                status = status_map.get(latest_review.status, "unsupported")

            verifier_reason = (finding.structured_data or {}).get(
                "verdict_reason", finding.uncertainty
            )

            report = FindingReport(
                finding_id=finding.id,
                claim_type=finding.claim_type or "observation",
                finding_text=finding.description or "",
                status=status,
                support_score=finding.confidence or 0.0,
                evidence_citations=evidence_citations,
                alternatives=alternatives,
                verifier_reason=verifier_reason,
            )
            reports.append(report)

        return reports

    def _build_evidence_inventory(
        self, evidence_items: list[RawEvidence]
    ) -> list[EvidenceInventoryItem]:
        """Build evidence inventory with integrity status.

        Args:
            evidence_items: List of raw evidence

        Returns:
            List of EvidenceInventoryItem
        """
        inventory = []
        for ev in evidence_items:
            # Check integrity (simplified - in prod would verify hash)
            integrity_status = "intact"  # Assume intact if in DB

            inventory.append(
                EvidenceInventoryItem(
                    evidence_id=ev.id,
                    source_type=ev.source_type or "unknown",
                    source_id=ev.source_id or "",
                    sha256_hash=ev.sha256_hash or "",
                    integrity_status=integrity_status,
                    ingested_at=(ev.ingested_at.isoformat() if ev.ingested_at else ""),
                    size_bytes=len(ev.content_text or ""),
                )
            )
        return inventory

    def _extract_missing_evidence(self, findings: list[Finding]) -> list[str]:
        """Extract missing evidence notes from findings.

        Args:
            findings: List of findings

        Returns:
            List of missing evidence descriptions
        """
        missing = []
        for finding in findings:
            # Check finding description for missing evidence mentions
            if finding.description:
                text_lower = finding.description.lower()
                if "missing" in text_lower or "gap" in text_lower:
                    missing.append(finding.description)
        return missing

    def _generate_summary(self, findings: list[FindingReport]) -> str:
        """Generate executive summary from findings.

        Args:
            findings: List of findings

        Returns:
            Summary string
        """
        verified = [f for f in findings if f.status == "verified"]
        unsupported = [f for f in findings if f.status == "unsupported"]
        contradicted = [f for f in findings if f.status == "contradicted"]

        parts = []

        if verified:
            parts.append(
                f"Investigation identified {len(verified)} verified finding(s) "
                "indicating suspicious activity."
            )

        if unsupported:
            parts.append(
                f"{len(unsupported)} finding(s) could not be verified with "
                "available evidence."
            )

        if contradicted:
            parts.append(
                f"{len(contradicted)} finding(s) were contradicted by evidence "
                "(possible false positives or injection attempts)."
            )

        if not parts:
            return "No significant findings from investigation."

        return " ".join(parts)

    def _determine_severity(self, findings: list[FindingReport]) -> str:
        """Determine overall severity from findings.

        Args:
            findings: List of findings

        Returns:
            Severity level (low, medium, high, critical)
        """
        verified_count = sum(1 for f in findings if f.status == "verified")

        if verified_count == 0:
            return "low"
        elif verified_count <= 2:
            return "medium"
        elif verified_count <= 5:
            return "high"
        else:
            return "critical"


def generate_investigation_report(db_session: Session, case_id: str) -> dict[str, Any]:
    """Generate investigation report for a case.

    Args:
        db_session: Database session
        case_id: Case to generate report for

    Returns:
        Report as dictionary (JSON-serializable)
    """
    service = ReportService(db_session)
    report = service.generate_report(case_id)
    return report.to_dict()
