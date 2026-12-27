"""Phase 6: Report and Review API routes.

P6-01: Report JSON endpoint
P6-02: Human review workflow
"""

from fastapi import APIRouter, HTTPException, status

from who_broke_it_backend.database.session import DbSession
from who_broke_it_backend.models.review import Review
from who_broke_it_backend.services.report_service import (
    ReportService,
    generate_investigation_report,
)

router = APIRouter()


@router.get("/cases/{case_id}/report")
def get_investigation_report(
    case_id: int,
    db: DbSession,
):
    """P6-01: Get investigation report in JSON format.

    Returns comprehensive report including:
    - Timeline of events
    - Verified/unsupported/contradicted findings
    - Evidence citations
    - Alternative explanations
    - Missing evidence notes
    - Evidence inventory with integrity status
    """
    try:
        report = generate_investigation_report(db, case_id)
        return report
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )


@router.get("/cases/{case_id}/findings")
def get_case_findings(case_id: int, db: DbSession):
    """Findings for a case: verifier verdicts, claim types, evidence citations.

    Reads the persisted Finding rows (written by the investigation pipeline).
    """
    try:
        service = ReportService(db)
        report = service.generate_report(case_id)
        return {
            "case_id": case_id,
            "findings": report.findings,
            "total": len(report.findings),
        }
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/cases/{case_id}/report/download")
def download_investigation_report(
    case_id: int,
    db: DbSession,
):
    """P6-01: Download investigation report as JSON file."""
    try:
        report = generate_investigation_report(db, case_id)
        return {
            "filename": f"investigation_report_{case_id}.json",
            "content_type": "application/json",
            "report": report,
        }
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )


@router.post("/findings/{finding_id}/review")
def create_review(
    finding_id: int,
    db: DbSession,
    reviewer_identity: str,
    review_status: str,
    comments: str | None = None,
):
    """P6-02: Submit human review for a finding.

    Allows human analysts to:
    - Approve (verified)
    - Reject (contradicted)
    - Mark needs revision (unsupported)

    Args:
        finding_id: Finding to review
        reviewer_identity: Reviewer identifier (username, email, etc.)
        review_status: Review status (approved, rejected, needs_revision)
        comments: Optional reviewer comments
    """
    # Validate status
    valid_statuses = ["approved", "rejected", "needs_revision"]
    if review_status not in valid_statuses:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status. Must be one of: {valid_statuses}",
        )

    # Create review
    review = Review(
        finding_id=finding_id,
        reviewer_identity=reviewer_identity,
        status=review_status,
        comments=comments,
    )
    db.add(review)
    db.commit()
    db.refresh(review)

    return {
        "id": review.id,
        "finding_id": review.finding_id,
        "reviewer_identity": review.reviewer_identity,
        "status": review.status,
        "comments": review.comments,
        "created_at": review.created_at.isoformat(),
    }


@router.get("/findings/{finding_id}/reviews")
def get_finding_reviews(
    finding_id: int,
    db: DbSession,
):
    """P6-02: Get all reviews for a finding."""
    from sqlalchemy import select

    result = db.execute(select(Review).where(Review.finding_id == finding_id))
    reviews = result.scalars().all()

    return [
        {
            "id": r.id,
            "finding_id": r.finding_id,
            "reviewer_identity": r.reviewer_identity,
            "status": r.status,
            "comments": r.comments,
            "created_at": r.created_at.isoformat(),
            "updated_at": r.updated_at.isoformat(),
        }
        for r in reviews
    ]


@router.get("/findings/{finding_id}/review/status")
def get_finding_review_status(
    finding_id: int,
    db: DbSession,
):
    """P6-02: Get current review status for a finding.

    Returns the most recent review status, or 'pending' if no reviews.
    """
    from sqlalchemy import select

    result = db.execute(
        select(Review)
        .where(Review.finding_id == finding_id)
        .order_by(Review.created_at.desc())
        .limit(1)
    )
    latest_review = result.scalar_one_or_none()

    if not latest_review:
        return {
            "finding_id": finding_id,
            "status": "pending",
            "review_count": 0,
        }

    # Count total reviews
    count_result = db.execute(select(Review).where(Review.finding_id == finding_id))
    review_count = len(count_result.scalars().all())

    return {
        "finding_id": finding_id,
        "status": latest_review.status,
        "reviewer_identity": latest_review.reviewer_identity,
        "comments": latest_review.comments,
        "review_count": review_count,
        "last_reviewed_at": latest_review.created_at.isoformat(),
    }
