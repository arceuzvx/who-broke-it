"""Evidence ingestion service for immutable raw evidence storage."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.hashing import compute_sha256_from_string


class IngestionError(Exception):
    """Error during evidence ingestion."""

    def __init__(self, message: str, source_id: str | None = None):
        self.source_id = source_id
        super().__init__(message)


class DuplicateEvidenceError(IngestionError):
    """Evidence with same hash already exists."""

    def __init__(self, existing_id: int, source_id: str | None = None):
        self.existing_id = existing_id
        super().__init__(
            f"Duplicate evidence detected (existing ID: {existing_id})",
            source_id=source_id,
        )


class CaseNotFoundError(IngestionError):
    """Specified case does not exist."""

    def __init__(self, case_id: int):
        super().__init__(f"Case not found: {case_id}")


class EvidenceIngestionService:
    """
    Service for ingesting evidence into immutable storage.

    Handles:
    - Hash computation and verification
    - Duplicate detection
    - Case validation
    - Immutable storage
    """

    def __init__(self, db_session: Session):
        """
        Initialize the ingestion service.

        Args:
            db_session: SQLAlchemy database session
        """
        self.db = db_session

    def ingest(
        self,
        request: EvidenceIngestRequest,
        allow_duplicates: bool = False,
    ) -> tuple[RawEvidence, bool]:
        """
        Ingest evidence into immutable storage.

        Args:
            request: Validated ingestion request
            allow_duplicates: If False, raises DuplicateEvidenceError for duplicates

        Returns:
            Tuple of (RawEvidence record, is_duplicate flag)

        Raises:
            CaseNotFoundError: If the case doesn't exist
            DuplicateEvidenceError: If duplicate detected and allow_duplicates=False
            IngestionError: If ingestion fails
        """
        # Validate case exists
        case = self.db.execute(
            select(Case).where(Case.id == request.case_id)
        ).scalar_one_or_none()

        if case is None:
            raise CaseNotFoundError(request.case_id)

        # Compute hash
        if request.content is None:
            raise IngestionError(
                "Content is required for ingestion",
                source_id=request.source_id,
            )

        sha256_hash = compute_sha256_from_string(request.content)
        content_size = len(request.content.encode("utf-8"))

        # Check for duplicates
        existing = self.db.execute(
            select(RawEvidence).where(
                RawEvidence.case_id == request.case_id,
                RawEvidence.sha256_hash == sha256_hash,
            )
        ).scalar_one_or_none()

        if existing is not None:
            if not allow_duplicates:
                raise DuplicateEvidenceError(
                    existing_id=existing.id,
                    source_id=request.source_id,
                )
            # Return existing record
            return existing, True

        # Create new immutable evidence record
        evidence = RawEvidence(
            case_id=request.case_id,
            source_type=request.source_type,
            source_id=request.source_id,
            sha256_hash=sha256_hash,
            content_text=request.content,
            content_size_bytes=content_size,
            metadata_json=request.metadata,
            is_immutable=True,
        )

        self.db.add(evidence)
        self.db.flush()  # Get the ID without committing

        return evidence, False

    def verify_integrity(self, evidence_id: int) -> bool:
        """
        Verify the integrity of stored evidence.

        Recomputes the hash and compares it to the stored hash.

        Args:
            evidence_id: ID of the evidence to verify

        Returns:
            True if hash matches, False otherwise

        Raises:
            IngestionError: If evidence not found
        """
        evidence = self.db.get(RawEvidence, evidence_id)

        if evidence is None:
            raise IngestionError(f"Evidence not found: {evidence_id}")

        if evidence.content_text is None:
            # Can't verify content that isn't stored
            return evidence.storage_path is not None

        # Recompute hash
        computed_hash = compute_sha256_from_string(evidence.content_text)

        # Compare with stored hash
        return computed_hash == evidence.sha256_hash

    def get_evidence(self, evidence_id: int) -> RawEvidence | None:
        """
        Retrieve evidence by ID.

        Args:
            evidence_id: ID of the evidence

        Returns:
            RawEvidence record or None
        """
        return self.db.get(RawEvidence, evidence_id)

    def get_evidence_by_case(self, case_id: int) -> list[RawEvidence]:
        """
        Retrieve all evidence for a case.

        Args:
            case_id: Case ID

        Returns:
            List of RawEvidence records
        """
        return list(
            self.db.execute(
                select(RawEvidence)
                .where(RawEvidence.case_id == case_id)
                .order_by(RawEvidence.ingested_at)
            ).scalars()
        )
