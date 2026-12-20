"""Tests for Phase 6 Report and Review API (P6-01, P6-02)."""

from fastapi.testclient import TestClient

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.finding import Finding
from who_broke_it_backend.models.review import Review


class TestReportAPI:
    """Test P6-01: Report JSON endpoint."""

    def test_get_report_for_case(self, client: TestClient, db_session):
        """Test getting report for existing case."""
        # Create case
        case = Case(name="Test Case", description="Test")
        db_session.add(case)
        db_session.commit()

        response = client.get(f"/cases/{case.id}/report")

        assert response.status_code == 200
        data = response.json()

        # Check report structure
        assert "metadata" in data
        assert "executive_summary" in data
        assert "timeline" in data
        assert "findings" in data
        assert "evidence_inventory" in data

        # Check metadata
        assert data["metadata"]["case_id"] == str(case.id)
        assert "report_id" in data["metadata"]
        assert "report_hash" in data["metadata"]

    def test_get_report_for_nonexistent_case(self, client: TestClient):
        """Test report returns 404 for missing case."""
        response = client.get("/cases/999999/report")
        assert response.status_code == 404

    def test_report_includes_severity(self, client: TestClient, db_session):
        """Test report includes severity level."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        response = client.get(f"/cases/{case.id}/report")
        data = response.json()

        assert data["executive_summary"]["severity"] in [
            "low",
            "medium",
            "high",
            "critical",
        ]


class TestReviewAPI:
    """Test P6-02: Human review workflow."""

    def test_create_review(self, client: TestClient, db_session):
        """Test creating a review for a finding."""
        # Create case and finding
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="test",
            description="Test finding",
        )
        db_session.add(finding)
        db_session.commit()

        # Create review
        response = client.post(
            f"/findings/{finding.id}/review",
            params={
                "reviewer_identity": "analyst@example.com",
                "review_status": "approved",
                "comments": "Looks good",
            },
        )

        assert response.status_code == 200
        data = response.json()
        assert data["finding_id"] == finding.id
        assert data["status"] == "approved"
        assert data["reviewer_identity"] == "analyst@example.com"

    def test_create_review_invalid_status(self, client: TestClient, db_session):
        """Test review creation rejects invalid status."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="test",
            description="Test",
        )
        db_session.add(finding)
        db_session.commit()

        response = client.post(
            f"/findings/{finding.id}/review",
            params={
                "reviewer_identity": "analyst",
                "review_status": "invalid_status",
            },
        )

        assert response.status_code == 400  # Bad Request for invalid status

    def test_get_finding_reviews(self, client: TestClient, db_session):
        """Test getting reviews for a finding."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="test",
            description="Test",
        )
        db_session.add(finding)
        db_session.commit()

        # Create review
        review = Review(
            finding_id=finding.id,
            reviewer_identity="analyst",
            status="approved",
        )
        db_session.add(review)
        db_session.commit()

        response = client.get(f"/findings/{finding.id}/reviews")

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 1
        assert data[0]["status"] == "approved"

    def test_get_review_status(self, client: TestClient, db_session):
        """Test getting review status for a finding."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="test",
            description="Test",
        )
        db_session.add(finding)
        db_session.commit()

        # No reviews yet
        response = client.get(f"/findings/{finding.id}/review/status")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "pending"
        assert data["review_count"] == 0

        # Add review
        review = Review(
            finding_id=finding.id,
            reviewer_identity="senior_analyst",
            status="approved",
            comments="Verified",
        )
        db_session.add(review)
        db_session.commit()

        # Check status again
        response = client.get(f"/findings/{finding.id}/review/status")
        data = response.json()
        assert data["status"] == "approved"
        assert data["review_count"] == 1
        assert data["reviewer_identity"] == "senior_analyst"


class TestReportWithReviews:
    """Test report reflects review status."""

    def test_report_shows_verified_findings(self, client: TestClient, db_session):
        """Test report shows approved findings as verified."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="behavioural_anomaly",
            description="Suspicious activity detected",
            claim_type="inference",
            confidence=0.9,
        )
        db_session.add(finding)
        db_session.commit()

        # Approve finding
        review = Review(
            finding_id=finding.id,
            reviewer_identity="analyst",
            status="approved",
        )
        db_session.add(review)
        db_session.commit()

        # Get report
        response = client.get(f"/cases/{case.id}/report")
        data = response.json()

        # Should show 1 verified finding
        assert data["executive_summary"]["statistics"]["verified_findings"] == 1
        assert data["findings"][0]["status"] == "verified"

    def test_report_shows_contradicted_findings(self, client: TestClient, db_session):
        """Test report shows rejected findings as contradicted."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        finding = Finding(
            case_id=case.id,
            finding_type="test",
            description="Test finding",
        )
        db_session.add(finding)
        db_session.commit()

        # Reject finding
        review = Review(
            finding_id=finding.id,
            reviewer_identity="analyst",
            status="rejected",
            comments="Evidence doesn't support this",
        )
        db_session.add(review)
        db_session.commit()

        # Get report
        response = client.get(f"/cases/{case.id}/report")
        data = response.json()

        assert data["findings"][0]["status"] == "contradicted"
