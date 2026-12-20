"""Tests for Phase 6 report generation service.

Tests cover:
- Report structure (P6-01)
- Timeline generation (P6-01)
- Findings with evidence citations (P6-01)
- Evidence inventory with integrity (P6-01)
- Missing evidence extraction (P6-01)
"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.finding import Finding
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.report_service import (
    InvestigationReport,
    ReportService,
    generate_investigation_report,
)


@pytest.fixture
def sample_case(db_session):
    """Create a sample case for testing."""
    case = Case(
        name="Test Case",
        description="Test case for report generation",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)
    return case


@pytest.fixture
def sample_case_with_data(db_session):
    """Create a case with events, findings, and evidence."""
    case = Case(
        name="Test Investigation",
        description="Case with full data",
    )
    db_session.add(case)
    db_session.flush()

    # Add evidence
    evidence1 = RawEvidence(
        case_id=case.id,
        source_type="cloudtrail",
        source_id="evt-001",
        content_text="Authentication failure for user:bob",
        sha256_hash="abc123",
    )
    db_session.add(evidence1)

    evidence2 = RawEvidence(
        case_id=case.id,
        source_type="cloudtrail",
        source_id="evt-002",
        content_text="Authentication success from unusual IP",
        sha256_hash="def456",
    )
    db_session.add(evidence2)
    db_session.flush()

    # Add events
    event1 = Event(
        case_id=case.id,
        raw_evidence_id=evidence1.id,
        event_type="authentication_failure",
        timestamp=datetime.now(UTC) - timedelta(hours=1),
        summary="Failed login attempt",
    )
    db_session.add(event1)

    event2 = Event(
        case_id=case.id,
        raw_evidence_id=evidence2.id,
        event_type="authentication_success",
        timestamp=datetime.now(UTC),
        summary="Successful login from unusual location",
    )
    db_session.add(event2)
    db_session.flush()

    # Add findings
    finding1 = Finding(
        case_id=case.id,
        finding_type="behavioural_anomaly",
        description="Credential compromise detected",
        claim_type="inference",
        confidence=0.95,
        uncertainty="Evidence supports claim",
    )
    db_session.add(finding1)
    db_session.flush()

    # Add review to approve finding
    from who_broke_it_backend.models.review import Review

    review1 = Review(
        finding_id=finding1.id,
        reviewer_identity="test_analyst",
        status="approved",
        comments="Verified by analyst",
    )
    db_session.add(review1)
    db_session.flush()

    db_session.commit()
    db_session.refresh(case)

    return case


class TestReportStructure:
    """Test report structure (P6-01)."""

    def test_investigation_report_has_required_fields(self):
        """Test report has all required fields per P6-01."""
        report = InvestigationReport(
            report_id="test-123",
            case_id="case-456",
            case_name="Test Case",
            generated_at=datetime.now(UTC).isoformat(),
            investigation_duration_seconds=100.0,
            summary="Test summary",
            severity="medium",
            total_events=5,
            total_findings=3,
            verified_findings=2,
            unsupported_findings=1,
            contradicted_findings=0,
        )

        # Check metadata
        assert report.report_id == "test-123"
        assert report.case_id == "case-456"
        assert report.generated_at is not None

        # Check summary
        assert report.summary == "Test summary"
        assert report.severity == "medium"

        # Check statistics
        assert report.total_events == 5
        assert report.total_findings == 3

    def test_report_to_dict_structure(self):
        """Test report converts to dict correctly."""
        report = InvestigationReport(
            report_id="test-123",
            case_id="case-456",
            case_name="Test",
            generated_at="2024-01-01T00:00:00Z",
            investigation_duration_seconds=100.0,
            summary="Summary",
            severity="high",
            total_events=10,
            total_findings=5,
            verified_findings=3,
            unsupported_findings=2,
            contradicted_findings=0,
        )

        report_dict = report.to_dict()

        # Check top-level keys
        assert "metadata" in report_dict
        assert "executive_summary" in report_dict
        assert "timeline" in report_dict
        assert "findings" in report_dict
        assert "evidence_inventory" in report_dict

        # Check metadata
        assert report_dict["metadata"]["report_id"] == "test-123"
        assert report_dict["metadata"]["case_id"] == "case-456"

        # Check executive summary
        assert report_dict["executive_summary"]["severity"] == "high"
        assert report_dict["executive_summary"]["statistics"]["total_findings"] == 5

    def test_report_hash_computation(self):
        """Test report integrity hash is computed."""
        report = InvestigationReport(
            report_id="test-123",
            case_id="case-456",
            case_name="Test",
            generated_at="2024-01-01T00:00:00Z",
            investigation_duration_seconds=100.0,
            summary="Summary",
            severity="medium",
            total_events=5,
            total_findings=3,
            verified_findings=2,
            unsupported_findings=1,
            contradicted_findings=0,
        )

        # Hash should be empty initially
        assert report.report_hash == ""

        # Compute hash
        hash1 = report.compute_hash()

        # Hash should be set and non-empty
        assert hash1 != ""
        assert len(hash1) == 64  # SHA-256 hex length
        assert report.report_hash == hash1

        # Same report should produce same hash
        hash2 = report.compute_hash()
        assert hash1 == hash2

    def test_report_json_serializable(self):
        """Test report can be serialized to JSON."""
        report = InvestigationReport(
            report_id="test-123",
            case_id="case-456",
            case_name="Test",
            generated_at="2024-01-01T00:00:00Z",
            investigation_duration_seconds=100.0,
            summary="Summary",
            severity="medium",
            total_events=5,
            total_findings=3,
            verified_findings=2,
            unsupported_findings=1,
            contradicted_findings=0,
        )
        report.compute_hash()

        report_dict = report.to_dict()

        # Should serialize without error
        json_str = json.dumps(report_dict)
        assert len(json_str) > 0

        # Should deserialize back
        loaded = json.loads(json_str)
        assert loaded["metadata"]["report_id"] == "test-123"


class TestTimelineGeneration:
    """Test timeline generation (P6-01)."""

    def test_timeline_generated_from_events(self, db_session, sample_case_with_data):
        """Test timeline is built from events."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        # Should have timeline entries
        assert len(report.timeline) == 2

        # Check timeline entry structure
        entry = report.timeline[0]
        assert entry.timestamp != ""
        assert entry.event_type != ""
        assert entry.summary != ""

    def test_timeline_ordered_by_timestamp(self, db_session, sample_case_with_data):
        """Test timeline is ordered chronologically."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        # Events should be in order
        timestamps = [entry.timestamp for entry in report.timeline]
        assert timestamps == sorted(timestamps)


class TestFindingsReport:
    """Test findings report generation (P6-01)."""

    def test_findings_include_evidence_citations(
        self, db_session, sample_case_with_data
    ):
        """Test findings have evidence citations."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        # Should have findings
        assert len(report.findings) == 1

        finding = report.findings[0]
        assert finding.finding_id is not None
        assert finding.claim_type == "inference"
        assert finding.status == "verified"  # Has approved review
        assert finding.support_score == 0.95

    def test_findings_include_verifier_reason(self, db_session, sample_case_with_data):
        """Test findings include verifier reason."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        finding = report.findings[0]
        assert finding.verifier_reason == "Evidence supports claim"


class TestEvidenceInventory:
    """Test evidence inventory (P6-01)."""

    def test_evidence_inventory_includes_all_evidence(
        self, db_session, sample_case_with_data
    ):
        """Test inventory includes all evidence."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        # Should have 2 evidence items
        assert len(report.evidence_inventory) == 2

    def test_evidence_integrity_status(self, db_session, sample_case_with_data):
        """Test evidence has integrity status."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        for item in report.evidence_inventory:
            assert item.integrity_status in ["intact", "missing", "corrupted"]
            assert item.sha256_hash != ""
            assert item.source_type != ""


class TestMissingEvidence:
    """Test missing evidence extraction (P6-01)."""

    def test_missing_evidence_extracted_from_findings(self, db_session, sample_case):
        """Test missing evidence is extracted from findings."""
        # Add finding with missing evidence mention
        finding = Finding(
            case_id=sample_case.id,
            finding_type="observation",
            description="Missing evidence: CloudTrail logs gap detected",
            claim_type="observation",
        )
        db_session.add(finding)
        db_session.commit()

        service = ReportService(db_session)
        report = service.generate_report(sample_case.id)

        # Should extract missing evidence
        assert len(report.missing_evidence) > 0
        assert "missing" in report.missing_evidence[0].lower()


class TestExecutiveSummary:
    """Test executive summary generation (P6-01)."""

    def test_summary_includes_verified_count(self, db_session, sample_case_with_data):
        """Test summary mentions verified findings."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        assert "verified" in report.summary.lower()
        assert "1" in report.summary  # Should mention count

    def test_severity_determined_by_findings(self, db_session, sample_case_with_data):
        """Test severity is based on findings."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case_with_data.id)

        # Should have severity based on verified findings
        assert report.severity in ["low", "medium", "high", "critical"]

        # With 1 verified finding, should be medium
        assert report.severity == "medium"


class TestReportServiceIntegration:
    """Integration tests for report service."""

    def test_generate_report_function(self, db_session, sample_case_with_data):
        """Test generate_investigation_report function."""
        report_dict = generate_investigation_report(
            db_session, sample_case_with_data.id
        )

        # Check structure
        assert "metadata" in report_dict
        assert "executive_summary" in report_dict
        assert "findings" in report_dict

        # Check metadata
        assert report_dict["metadata"]["case_id"] == sample_case_with_data.id

    def test_generate_report_for_empty_case(self, db_session, sample_case):
        """Test report generation for case with no data."""
        service = ReportService(db_session)
        report = service.generate_report(sample_case.id)

        # Should still generate report
        assert report.total_events == 0
        assert report.total_findings == 0
        assert report.severity == "low"  # No findings = low severity

    def test_generate_report_for_nonexistent_case(self, db_session):
        """Test report generation fails gracefully for missing case."""
        service = ReportService(db_session)

        with pytest.raises(ValueError, match="Case .* not found"):
            service.generate_report("nonexistent-case-id")
