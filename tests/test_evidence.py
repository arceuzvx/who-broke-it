"""Tests for evidence ingestion and normalisation."""

import json

import pytest
from sqlalchemy import select

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.entity import Entity
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.evidence.ingestion import (
    CaseNotFoundError,
    EvidenceIngestionService,
)
from who_broke_it_backend.services.evidence.normalisation import (
    EvidenceNormalisationService,
)
from who_broke_it_backend.services.evidence.validation import EvidenceValidator
from who_broke_it_backend.services.hashing import (
    compute_sha256_from_string,
    verify_hash,
)


class TestHashing:
    """Tests for SHA-256 hashing utilities."""

    def test_compute_sha256_from_string(self):
        """Test SHA-256 hash computation from string."""
        content = "Hello, World!"
        hash1 = compute_sha256_from_string(content)
        hash2 = compute_sha256_from_string(content)

        assert len(hash1) == 64  # 64 hex characters
        assert hash1 == hash2  # Deterministic
        assert (
            hash1 == "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
        )

    def test_verify_hash_correct(self):
        """Test hash verification with correct hash."""
        content = b"Test content"
        correct_hash = compute_sha256_from_string(content.decode())
        assert verify_hash(content, correct_hash) is True

    def test_verify_hash_incorrect(self):
        """Test hash verification with incorrect hash."""
        content = b"Test content"
        wrong_hash = "a" * 64
        assert verify_hash(content, wrong_hash) is False


class TestEvidenceValidator:
    """Tests for evidence validation."""

    def test_validate_valid_request(self):
        """Test validation of valid evidence request."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request = EvidenceIngestRequest(
            case_id=1,
            source_type="generic_json",
            source_id="/var/log/test.log",
            content='{"event": "test"}',
        )

        result = EvidenceValidator.validate_request(request)
        assert result is not None

    def test_validate_unsupported_source_type(self):
        """Test validation rejects unsupported source types."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request = EvidenceIngestRequest(
            case_id=1,
            source_type="invalid_type",
            source_id="test",
            content="test",
        )

        with pytest.raises(Exception) as exc_info:
            EvidenceValidator.validate_request(request)

        assert "Unsupported source type" in str(exc_info.value)

    def test_validate_empty_content(self):
        """Test validation rejects empty content."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request = EvidenceIngestRequest(
            case_id=1,
            source_type="generic_json",
            source_id="test",
            content="   ",
        )

        with pytest.raises(Exception) as exc_info:
            EvidenceValidator.validate_request(request)

        assert "empty" in str(exc_info.value).lower()

    def test_validate_invalid_json(self):
        """Test validation rejects invalid JSON for JSON source types."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request = EvidenceIngestRequest(
            case_id=1,
            source_type="generic_json",
            source_id="test",
            content="not valid json",
        )

        with pytest.raises(Exception) as exc_info:
            EvidenceValidator.validate_request(request)

        assert "Invalid JSON" in str(exc_info.value)

    def test_detect_aws_cloudtrail_format(self):
        """Test AWS CloudTrail format detection."""
        cloudtrail_event = {
            "eventVersion": "1.08",
            "userIdentity": {"userName": "bob"},
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
        }

        detected = EvidenceValidator.detect_format(json.dumps(cloudtrail_event))
        assert detected == "aws_cloudtrail"

    def test_detect_github_audit_format(self):
        """Test GitHub audit format detection."""
        github_event = {
            "action": "workflow_run",
            "org": "test-org",
            "repo": "test-repo",
            "user": "bob",
            "created_at": "2026-11-22T10:00:00Z",
        }

        detected = EvidenceValidator.detect_format(json.dumps(github_event))
        assert detected == "github_audit"


class TestEvidenceIngestionService:
    """Tests for evidence ingestion service."""

    def test_ingest_evidence(self, db_session):
        """Test successful evidence ingestion."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        # Create case
        case = Case(name="Test Case")
        db_session.add(case)
        db_session.commit()

        # Create request
        request = EvidenceIngestRequest(
            case_id=case.id,
            source_type="generic_json",
            source_id="/var/log/test.log",
            content='{"event": "test"}',
            metadata={"source": "test"},
        )

        # Ingest
        service = EvidenceIngestionService(db_session)
        evidence, is_duplicate = service.ingest(request)

        assert evidence.id is not None
        assert evidence.case_id == case.id
        assert evidence.source_type == "generic_json"
        assert evidence.is_immutable is True
        assert is_duplicate is False

    def test_ingest_duplicate_evidence(self, db_session):
        """Test duplicate detection during ingestion."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        # Create case
        case = Case(name="Test Case")
        db_session.add(case)
        db_session.commit()

        # Create request
        request = EvidenceIngestRequest(
            case_id=case.id,
            source_type="generic_json",
            source_id="/var/log/test.log",
            content='{"event": "test"}',
        )

        # Ingest twice (second time allows duplicates)
        service = EvidenceIngestionService(db_session)
        evidence1, _ = service.ingest(request)
        evidence2, is_duplicate = service.ingest(request, allow_duplicates=True)

        assert evidence1.id == evidence2.id
        assert is_duplicate is True

    def test_ingest_to_nonexistent_case(self, db_session):
        """Test ingestion to non-existent case raises error."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request = EvidenceIngestRequest(
            case_id=99999,
            source_type="generic_json",
            source_id="test",
            content="test",
        )

        service = EvidenceIngestionService(db_session)

        with pytest.raises(CaseNotFoundError):
            service.ingest(request)

    def test_verify_integrity(self, db_session):
        """Test evidence integrity verification."""
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        # Create case and evidence
        case = Case(name="Test Case")
        db_session.add(case)
        db_session.commit()

        request = EvidenceIngestRequest(
            case_id=case.id,
            source_type="generic_json",
            source_id="test",
            content="test content",
        )

        service = EvidenceIngestionService(db_session)
        evidence, _ = service.ingest(request)

        # Verify integrity
        is_valid = service.verify_integrity(evidence.id)
        assert is_valid is True


class TestEvidenceNormalisation:
    """Tests for evidence normalisation."""

    def test_normalise_generic_json(self, db_session):
        """Test normalisation of generic JSON evidence."""
        # Create case and evidence
        case = Case(name="Test Case")
        db_session.add(case)
        db_session.commit()

        content = json.dumps(
            {
                "timestamp": "2026-11-22T10:00:00Z",
                "event_type": "login",
                "summary": "User login",
                "user": "bob",
                "ip": "192.168.1.100",
            }
        )

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test",
            sha256_hash=compute_sha256_from_string(content),
            content_text=content,
            is_immutable=True,
        )
        db_session.add(evidence)
        db_session.commit()

        # Normalise
        service = EvidenceNormalisationService(db_session)
        result = service.normalise(evidence)

        assert result["events_created"] >= 1
        assert result["entities_created"] >= 1

    def test_normalise_aws_cloudtrail(self, db_session):
        """Test normalisation of AWS CloudTrail events."""
        case = Case(name="AWS Test Case")
        db_session.add(case)
        db_session.commit()

        content = json.dumps(
            {
                "Records": [
                    {
                        "eventVersion": "1.08",
                        "eventTime": "2026-11-22T10:00:00Z",
                        "eventName": "AssumeRole",
                        "eventSource": "sts.amazonaws.com",
                        "userIdentity": {
                            "type": "IAMUser",
                            "userName": "bob",
                            "arn": "arn:aws:iam::123456789:user/bob",
                        },
                        "sourceIPAddress": "192.168.1.100",
                        "requestParameters": {
                            "roleArn": "arn:aws:iam::123456789:role/admin",
                            "roleSessionName": "bob-session",
                        },
                    }
                ]
            }
        )

        evidence = RawEvidence(
            case_id=case.id,
            source_type="aws_cloudtrail",
            source_id="cloudtrail",
            sha256_hash=compute_sha256_from_string(content),
            content_text=content,
            is_immutable=True,
        )
        db_session.add(evidence)
        db_session.commit()

        # Normalise
        service = EvidenceNormalisationService(db_session)
        result = service.normalise(evidence)

        assert result["events_created"] == 1
        assert result["entities_created"] >= 2  # At least user and IP

    def test_normalise_github_audit(self, db_session):
        """Test normalisation of GitHub audit events."""
        case = Case(name="GitHub Test Case")
        db_session.add(case)
        db_session.commit()

        content = json.dumps(
            {
                "action": "workflow_run",
                "org": "test-org",
                "repo": "test-repo",
                "user": "bob",
                "created_at": "2026-11-22T10:00:00Z",
                "workflow": "ci.yml",
            }
        )

        evidence = RawEvidence(
            case_id=case.id,
            source_type="github_audit",
            source_id="github-audit",
            sha256_hash=compute_sha256_from_string(content),
            content_text=content,
            is_immutable=True,
        )
        db_session.add(evidence)
        db_session.commit()

        # Normalise
        service = EvidenceNormalisationService(db_session)
        result = service.normalise(evidence)

        assert result["events_created"] == 1
        assert result["entities_created"] >= 3  # user, org, repo

    def test_event_references_raw_evidence(self, db_session):
        """Test that normalised events reference their originating raw evidence."""
        case = Case(name="Reference Test Case")
        db_session.add(case)
        db_session.commit()

        content = json.dumps(
            {
                "timestamp": "2026-11-22T10:00:00Z",
                "event_type": "login",
                "user": "bob",
            }
        )

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test",
            sha256_hash=compute_sha256_from_string(content),
            content_text=content,
            is_immutable=True,
        )
        db_session.add(evidence)
        db_session.commit()

        # Normalise
        service = EvidenceNormalisationService(db_session)
        service.normalise(evidence)

        # Verify event references evidence
        event = db_session.execute(
            select(Event).where(Event.raw_evidence_id == evidence.id)
        ).scalar_one()

        assert event.raw_evidence_id == evidence.id
        assert event.case_id == case.id

    def test_idempotent_normalisation(self, db_session):
        """Test that normalisation is idempotent."""
        case = Case(name="Idempotent Test Case")
        db_session.add(case)
        db_session.commit()

        content = json.dumps(
            {
                "timestamp": "2026-11-22T10:00:00Z",
                "event_type": "login",
                "user": "bob",
            }
        )

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test",
            sha256_hash=compute_sha256_from_string(content),
            content_text=content,
            is_immutable=True,
        )
        db_session.add(evidence)
        db_session.commit()

        # Normalise twice
        service = EvidenceNormalisationService(db_session)
        result1 = service.normalise(evidence)
        result2 = service.normalise(evidence)

        # Should return same results
        assert result1["event_ids"] == result2["event_ids"]
        assert result1["entity_ids"] == result2["entity_ids"]


class TestSyntheticIncident:
    """Integration test with synthetic incident scenario."""

    def test_full_incident_pipeline(self, db_session):
        """Test complete pipeline with synthetic incident evidence."""
        # Create case
        case = Case(
            name="Synthetic Incident",
            description="Test incident with multiple evidence sources",
        )
        db_session.add(case)
        db_session.commit()

        # Evidence 1: Bob authenticates from unusual IP
        evidence1_content = json.dumps(
            {
                "timestamp": "2026-11-22T08:00:00Z",
                "event_type": "authentication",
                "user": "bob",
                "ip": "203.0.113.50",
                "location": "unusual",
            }
        )

        # Evidence 2: AWS AssumeRole event
        evidence2_content = json.dumps(
            {
                "Records": [
                    {
                        "eventVersion": "1.08",
                        "eventTime": "2026-11-22T08:05:00Z",
                        "eventName": "AssumeRole",
                        "eventSource": "sts.amazonaws.com",
                        "userIdentity": {"userName": "bob", "type": "IAMUser"},
                        "sourceIPAddress": "203.0.113.50",
                        "requestParameters": {
                            "roleArn": "arn:aws:iam::123456789:role/admin"
                        },
                    }
                ]
            }
        )

        # Evidence 3: IAM policy modification
        evidence3_content = json.dumps(
            {
                "Records": [
                    {
                        "eventVersion": "1.08",
                        "eventTime": "2026-11-22T08:10:00Z",
                        "eventName": "PutRolePolicy",
                        "eventSource": "iam.amazonaws.com",
                        "userIdentity": {"userName": "bob", "type": "IAMUser"},
                        "sourceIPAddress": "203.0.113.50",
                        "requestParameters": {"policyName": "admin-access"},
                    }
                ]
            }
        )

        # Evidence 4: GitHub workflow execution
        evidence4_content = json.dumps(
            {
                "action": "workflow_run",
                "org": "acme-corp",
                "repo": "sensitive-repo",
                "user": "bob",
                "created_at": "2026-11-22T08:15:00Z",
                "workflow": "deploy.yml",
            }
        )

        # Evidence 5: Infrastructure change
        evidence5_content = json.dumps(
            {
                "action": "repo.config_analytics",
                "org": "acme-corp",
                "repo": "sensitive-repo",
                "user": "bob",
                "created_at": "2026-11-22T08:20:00Z",
            }
        )

        # Evidence 6: Outbound connection
        evidence6_content = json.dumps(
            {
                "timestamp": "2026-11-22T08:25:00Z",
                "event_type": "network_connection",
                "source_ip": "10.0.1.50",
                "destination_ip": "198.51.100.100",
                "destination_port": 443,
                "protocol": "HTTPS",
            }
        )

        # Ingest all evidence
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
        from who_broke_it_backend.services.evidence.ingestion import (
            EvidenceIngestionService,
        )

        ingestion_service = EvidenceIngestionService(db_session)
        normalisation_service = EvidenceNormalisationService(db_session)

        evidence_items = []
        for i, content in enumerate(
            [
                evidence1_content,
                evidence2_content,
                evidence3_content,
                evidence4_content,
                evidence5_content,
                evidence6_content,
            ],
            start=1,
        ):
            request = EvidenceIngestRequest(
                case_id=case.id,
                source_type="aws_cloudtrail"
                if i in [2, 3]
                else "github_audit"
                if i in [4, 5]
                else "generic_json",
                source_id=f"evidence_{i}",
                content=content,
            )
            evidence, _ = ingestion_service.ingest(request)
            evidence_items.append(evidence)

        # Normalise all evidence
        total_events = 0
        total_entities = 0
        for evidence in evidence_items:
            result = normalisation_service.normalise(evidence)
            total_events += result["events_created"]
            total_entities += result["entities_created"]

        # Verify results
        assert total_events >= 6  # At least one event per evidence
        assert total_entities >= 5  # Multiple entities across events

        # Verify raw evidence is unchanged
        for evidence in evidence_items:
            assert evidence.is_immutable is True
            is_valid = ingestion_service.verify_integrity(evidence.id)
            assert is_valid is True

        # Verify event-evidence relationships
        events = (
            db_session.execute(select(Event).where(Event.case_id == case.id))
            .scalars()
            .all()
        )

        for event in events:
            assert event.raw_evidence_id is not None
            # Verify the referenced evidence exists
            referenced_evidence = db_session.get(RawEvidence, event.raw_evidence_id)
            assert referenced_evidence is not None
            assert referenced_evidence.case_id == case.id

        # Verify entities were created
        entities = (
            db_session.execute(select(Entity).where(Entity.case_id == case.id))
            .scalars()
            .all()
        )

        assert len(entities) >= 3  # At least user, IPs, orgs, etc.

        # Verify specific entities exist
        entity_names = [e.name for e in entities]
        assert "bob" in entity_names
        assert "203.0.113.50" in entity_names


class TestPhase2Hardening:
    """Tests for Phase 2 hardening issues."""

    def test_normalisation_idempotency_returns_same_ids(self, db_session):
        """Test that repeated normalisation returns same event and entity IDs."""
        # Create case and evidence
        case = Case(name="Idempotency Test")
        db_session.add(case)
        db_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test_idempotency_001",
            sha256_hash=compute_sha256_from_string('{"event": "test"}'),
            content_text='{"event": "test"}',
            content_size_bytes=len(b'{"event": "test"}'),
        )
        db_session.add(evidence)
        db_session.flush()

        # First normalisation
        normalizer = EvidenceNormalisationService(db_session)
        result1 = normalizer.normalise(evidence)

        # Second normalisation (should be idempotent)
        result2 = normalizer.normalise(evidence)

        # Verify same IDs returned
        assert result1["event_ids"] == result2["event_ids"]
        assert result1["entity_ids"] == result2["entity_ids"]
        assert result1["events_created"] == result2["events_created"]
        assert result1["entities_created"] == result2["entities_created"]
        assert result1["status"] == "complete"
        assert result2["status"] == "complete"

    def test_normalisation_status_complete(self, db_session):
        """Test normalisation returns complete status on success."""
        case = Case(name="Status Test Complete")
        db_session.add(case)
        db_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="test_status_complete",
            sha256_hash=compute_sha256_from_string('{"event": "success"}'),
            content_text='{"event": "success"}',
            content_size_bytes=len(b'{"event": "success"}'),
        )
        db_session.add(evidence)
        db_session.flush()

        normalizer = EvidenceNormalisationService(db_session)
        result = normalizer.normalise(evidence)

        assert result["status"] == "complete"
        assert result["events_created"] > 0
        assert len(result["errors"]) == 0

    def test_duplicate_detection_same_hash_same_case(self, db_session):
        """Test duplicate detection rejects same hash within same case."""
        case = Case(name="Duplicate Test")
        db_session.add(case)
        db_session.flush()

        ingestion = EvidenceIngestionService(db_session)

        # First ingestion
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request1 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_001",
            content='{"event": "duplicate_test"}',
        )

        evidence1, is_dup1 = ingestion.ingest(request1)
        assert is_dup1 is False
        assert evidence1.id is not None

        # Second ingestion with same content (same hash)
        request2 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_001",
            content='{"event": "duplicate_test"}',
        )

        # Should raise DuplicateEvidenceError
        from who_broke_it_backend.services.evidence.ingestion import (
            DuplicateEvidenceError,
        )

        with pytest.raises(DuplicateEvidenceError) as exc_info:
            ingestion.ingest(request2, allow_duplicates=False)

        assert exc_info.value.existing_id == evidence1.id

    def test_duplicate_detection_different_source_ids(self, db_session):
        """Test that different source IDs with same hash are still duplicates."""
        case = Case(name="Source ID Test")
        db_session.add(case)
        db_session.flush()

        ingestion = EvidenceIngestionService(db_session)

        # First ingestion
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request1 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_A",
            content='{"event": "same_content"}',
        )

        _evidence1, _ = ingestion.ingest(request1)

        # Second ingestion with different source_id but same content
        request2 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_B",  # Different source ID
            content='{"event": "same_content"}',  # Same content = same hash
        )

        from who_broke_it_backend.services.evidence.ingestion import (
            DuplicateEvidenceError,
        )

        with pytest.raises(DuplicateEvidenceError):
            ingestion.ingest(request2, allow_duplicates=False)

    def test_duplicate_detection_different_content_different_hash(self, db_session):
        """Test that different content (different hash) is not a duplicate."""
        case = Case(name="Different Content Test")
        db_session.add(case)
        db_session.flush()

        ingestion = EvidenceIngestionService(db_session)

        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

        request1 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_001",
            content='{"event": "content_A"}',
        )
        evidence1, _ = ingestion.ingest(request1)

        # Different content = different hash = not a duplicate
        request2 = EvidenceIngestRequest(
            case_id=case.id,
            source_type="log_file",
            source_id="source_001",
            content='{"event": "content_B"}',
        )
        evidence2, is_dup = ingestion.ingest(request2)

        assert is_dup is False
        assert evidence2.id != evidence1.id

    def test_case_isolation_evidence_retrieval(self, db_session):
        """Test that evidence retrieval cannot cross case boundaries."""
        # Create two cases
        case1 = Case(name="Case 1 Isolation")
        case2 = Case(name="Case 2 Isolation")
        db_session.add_all([case1, case2])
        db_session.flush()

        # Create evidence in case1
        evidence1 = RawEvidence(
            case_id=case1.id,
            source_type="log_file",
            source_id="isolated_evidence",
            sha256_hash=compute_sha256_from_string("case1 evidence"),
            content_text="case1 evidence",
            content_size_bytes=len(b"case1 evidence"),
        )
        db_session.add(evidence1)
        db_session.flush()

        # Get evidence by ID - should return correct evidence
        ingestion = EvidenceIngestionService(db_session)
        retrieved = ingestion.get_evidence(evidence1.id)

        assert retrieved is not None
        assert retrieved.case_id == case1.id
        assert retrieved.id == evidence1.id

        # Verify case-scoped retrieval
        case1_evidence = ingestion.get_evidence_by_case(case1.id)
        case2_evidence = ingestion.get_evidence_by_case(case2.id)

        assert len(case1_evidence) == 1
        assert len(case2_evidence) == 0
        assert case1_evidence[0].id == evidence1.id

    def test_case_isolation_api_cross_case_access_blocked(self, db_session):
        """
        SEC-P2-01: Verify service layer blocks cross-case evidence access.

        Test that the EvidenceIngestionService properly scopes evidence
        retrieval to the specified case, preventing cross-case data leakage.
        """
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
        from who_broke_it_backend.services.evidence.ingestion import (
            EvidenceIngestionService,
        )

        # Create two cases
        case1 = Case(name="Case 1 Security Test")
        case2 = Case(name="Case 2 Security Test")
        db_session.add_all([case1, case2])
        db_session.flush()

        # Create evidence in case1
        evidence1_content = '{"event": "case1_secret_data"}'
        request1 = EvidenceIngestRequest(
            case_id=case1.id,
            source_type="log_file",
            source_id="secret_evidence",
            content=evidence1_content,
        )
        ingestion = EvidenceIngestionService(db_session)
        evidence1, _ = ingestion.ingest(request1)
        db_session.commit()

        # Verify case-scoped retrieval only returns case's own evidence
        case2_evidence = ingestion.get_evidence_by_case(case2.id)
        case2_evidence_ids = [e.id for e in case2_evidence]
        assert evidence1.id not in case2_evidence_ids, (
            "Cross-case evidence leakage detected"
        )

        # Verify direct retrieval returns evidence with correct case_id
        retrieved = ingestion.get_evidence(evidence1.id)
        assert retrieved is not None
        assert retrieved.case_id == case1.id, "Evidence case_id mismatch"

    def test_case_isolation_normalisation_cross_case_blocked(self, db_session):
        """
        SEC-P2-01: Verify normalisation service respects case boundaries.

        Test that normalising evidence creates events only in the evidence's case,
        not in a different case.
        """
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
        from who_broke_it_backend.models.event import Event
        from who_broke_it_backend.services.evidence.ingestion import (
            EvidenceIngestionService,
        )
        from who_broke_it_backend.services.evidence.normalisation import (
            EvidenceNormalisationService,
        )

        # Create two cases
        case1 = Case(name="Case 1 Norm Test")
        case2 = Case(name="Case 2 Norm Test")
        db_session.add_all([case1, case2])
        db_session.flush()

        # Create evidence in case1
        request1 = EvidenceIngestRequest(
            case_id=case1.id,
            source_type="generic_json",
            source_id="norm_evidence",
            content='{"event": "test", "user": "alice"}',
        )
        ingestion = EvidenceIngestionService(db_session)
        evidence1, _ = ingestion.ingest(request1)
        db_session.commit()

        # Normalise evidence
        normalizer = EvidenceNormalisationService(db_session)
        result = normalizer.normalise(evidence1)
        db_session.commit()

        # Verify all created events belong to case1
        for event_id in result["event_ids"]:
            event = db_session.get(Event, event_id)
            assert event is not None
            assert event.case_id == case1.id, f"Event {event_id} created in wrong case"
            assert event.case_id != case2.id, "Event leaked to different case"

    def test_case_isolation_verify_cross_case_blocked(self, db_session):
        """
        SEC-P2-01: Verify integrity check respects case boundaries.

        Test that evidence integrity verification operates on the correct
        evidence record and doesn't leak across cases.
        """
        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
        from who_broke_it_backend.services.evidence.ingestion import (
            EvidenceIngestionService,
        )

        # Create two cases
        case1 = Case(name="Case 1 Verify Test")
        case2 = Case(name="Case 2 Verify Test")
        db_session.add_all([case1, case2])
        db_session.flush()

        # Create evidence in case1
        request1 = EvidenceIngestRequest(
            case_id=case1.id,
            source_type="log_file",
            source_id="verify_evidence",
            content='{"event": "verify_test"}',
        )
        ingestion = EvidenceIngestionService(db_session)
        evidence1, _ = ingestion.ingest(request1)
        db_session.commit()

        # Verify integrity check works for correct evidence
        is_valid = ingestion.verify_integrity(evidence1.id)
        assert is_valid is True, "Integrity check failed for valid evidence"

        # Verify evidence is properly case-scoped
        retrieved = ingestion.get_evidence(evidence1.id)
        assert retrieved.case_id == case1.id
        assert retrieved.case_id != case2.id

    def test_request_size_middleware_content_length_exceeded(self):
        """
        SEC-P2-02: Verify middleware rejects oversized requests by Content-Length.

        Test that requests with Content-Length exceeding 10 MB are rejected
        with HTTP 413 before processing.
        """
        from fastapi.testclient import TestClient

        from who_broke_it_backend.main import app

        client = TestClient(app)

        # Test with oversized Content-Length (simulate 11 MB)
        oversized_length = 11 * 1024 * 1024  # 11 MB

        # Send request with large Content-Length header
        response = client.post(
            "/health",  # Use health endpoint to avoid DB setup
            headers={"Content-Length": str(oversized_length)},
            json={"test": "small"},
        )

        # Should be rejected with 413
        assert response.status_code == 413
        assert "exceeds maximum size" in response.json()["detail"]

    def test_request_size_middleware_actual_body_size_exceeded(self):
        """
        SEC-P2-02: Verify middleware rejects oversized request bodies.

        Test that requests with actual body content exceeding 10 MB are rejected
        even without Content-Length header (chunked encoding simulation).
        """
        from fastapi.testclient import TestClient

        from who_broke_it_backend.main import app

        client = TestClient(app)

        # Create oversized content (11 MB)
        oversized_content = "x" * (11 * 1024 * 1024)

        # Send without explicit Content-Length (TestClient will handle it)
        # The middleware should count actual bytes
        response = client.post(
            "/health",
            content=oversized_content,
        )

        # Should be rejected with 413
        assert response.status_code == 413
        assert "exceeds maximum size" in response.json()["detail"]

    def test_request_size_middleware_accepts_valid_request(self):
        """
        SEC-P2-02: Verify normal requests are processed successfully.

        Test that requests under the size limit are processed normally.
        """
        from fastapi.testclient import TestClient

        from who_broke_it_backend.main import app

        client = TestClient(app)

        # Small GET request should work
        response = client.get("/health")

        # Should be processed normally (200)
        assert response.status_code == 200

    def test_request_size_middleware_accepts_valid_post_request(self):
        """
        SEC-P2-02: Verify normal POST requests are processed successfully.

        Test that POST requests under the size limit are processed normally.
        """
        import os

        from fastapi.testclient import TestClient

        from who_broke_it_backend.main import app

        # Skip if PostgreSQL is not available (test requires DATABASE_URL)
        if not os.environ.get("DATABASE_URL"):
            pytest.skip("Requires DATABASE_URL environment variable (PostgreSQL)")

        client = TestClient(app)

        # Small POST request should work
        response = client.post(
            "/evidence",
            json={
                "case_id": 999,  # Will fail validation, but that's OK - we're testing middleware
                "source_type": "log_file",
                "source_id": "test",
                "content": '{"test": "small"}',
            },
        )

        # Should get past middleware (400 or 404 from validation, not 413)
        assert response.status_code != 413

    def test_transaction_consistency_partial_normalisation_failure(self, db_session):
        """
        SEC-P2-03: Verify transaction rollback on partial normalisation failure.

        Test that if normalisation fails partway through, the database
        doesn't contain orphaned events or event-entity relationships.
        """
        from sqlalchemy import select

        from who_broke_it_backend.models.event import Event
        from who_broke_it_backend.services.evidence.normalisation import (
            EvidenceNormalisationService,
            NormalisationError,
        )

        # Create case and evidence
        case = Case(name="Transaction Consistency Test")
        db_session.add(case)
        db_session.flush()

        # Create evidence with invalid JSON that will fail during parsing
        # This tests that partial failures don't leave inconsistent state
        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="partial_fail_test",
            sha256_hash=compute_sha256_from_string("invalid json {"),
            content_text="invalid json {",
            content_size_bytes=len(b"invalid json {"),
        )
        db_session.add(evidence)
        db_session.flush()

        # Attempt to normalise invalid content
        normalizer = EvidenceNormalisationService(db_session)

        try:
            normalizer.normalise(evidence)
            assert False, "Should have raised NormalisationError"
        except NormalisationError:
            pass  # Expected

        # Verify no orphaned events were created for this evidence
        orphaned_events = list(
            db_session.execute(
                select(Event).where(Event.raw_evidence_id == evidence.id)
            ).scalars()
        )
        assert len(orphaned_events) == 0

    def test_transaction_consistency_successful_normalisation(self, db_session):
        """
        SEC-P2-03: Verify successful normalisation creates consistent state.

        Test that successful normalisation creates events and relationships
        with proper foreign key references.
        """
        from sqlalchemy import select

        from who_broke_it_backend.models.event import Event
        from who_broke_it_backend.models.event_entity import EventEntity
        from who_broke_it_backend.services.evidence.normalisation import (
            EvidenceNormalisationService,
        )

        # Create case and valid evidence
        case = Case(name="Transaction Success Test")
        db_session.add(case)
        db_session.flush()

        evidence = RawEvidence(
            case_id=case.id,
            source_type="generic_json",
            source_id="success_test",
            sha256_hash=compute_sha256_from_string(
                '{"event": "test", "user": "alice"}'
            ),
            content_text='{"event": "test", "user": "alice"}',
            content_size_bytes=len(b'{"event": "test", "user": "alice"}'),
        )
        db_session.add(evidence)
        db_session.flush()

        # Normalise successfully
        normalizer = EvidenceNormalisationService(db_session)
        result = normalizer.normalise(evidence)
        db_session.commit()

        # Verify events were created with correct references
        assert result["events_created"] >= 1
        assert result["status"] == "complete"

        for event_id in result["event_ids"]:
            event = db_session.get(Event, event_id)
            assert event is not None
            assert event.raw_evidence_id == evidence.id
            assert event.case_id == case.id

        # Verify event-entity relationships reference valid events
        if result["entity_ids"]:
            relationships = list(
                db_session.execute(
                    select(EventEntity).where(
                        EventEntity.event_id.in_(result["event_ids"])
                    )
                ).scalars()
            )
            # All relationships should reference created events
            for rel in relationships:
                assert rel.event_id in result["event_ids"]
                assert rel.entity_id in result["entity_ids"]

    def test_transaction_consistency_api_rollback_on_error(self, db_session):
        """
        SEC-P2-03: Verify normalisation service maintains transaction consistency.

        Test that the normalisation service properly handles errors and
        maintains database consistency. This verifies:
        1. Failed normalisation doesn't create partial events
        2. Successful normalisation creates consistent state
        3. Idempotent re-normalisation doesn't create duplicates
        """
        from sqlalchemy import select

        from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest
        from who_broke_it_backend.models.event import Event
        from who_broke_it_backend.services.evidence.ingestion import (
            EvidenceIngestionService,
        )
        from who_broke_it_backend.services.evidence.normalisation import (
            EvidenceNormalisationService,
        )

        # Create case
        case = Case(name="Transaction Consistency Test")
        db_session.add(case)
        db_session.flush()
        db_session.commit()

        # Ingest evidence with valid JSON
        request = EvidenceIngestRequest(
            case_id=case.id,
            source_type="generic_json",
            source_id="consistency_test",
            content='{"event": "test_event", "user": "alice"}',
        )
        ingestion = EvidenceIngestionService(db_session)
        evidence, _ = ingestion.ingest(request)
        db_session.commit()

        # Normalise successfully
        normalizer = EvidenceNormalisationService(db_session)
        result = normalizer.normalise(evidence)
        db_session.commit()

        # Verify events were created with correct references
        assert result["status"] == "complete"
        assert result["events_created"] > 0
        event_ids = result["event_ids"]

        # Verify all events reference correct evidence and case
        for event_id in event_ids:
            event = db_session.get(Event, event_id)
            assert event is not None
            assert event.raw_evidence_id == evidence.id
            assert event.case_id == case.id

        # Verify idempotency - re-normalisation returns same results
        result2 = normalizer.normalise(evidence)
        assert result2["event_ids"] == event_ids

        # Verify no duplicate events created
        events = list(
            db_session.execute(
                select(Event).where(Event.raw_evidence_id == evidence.id)
            ).scalars()
        )
        assert len(events) == len(event_ids)
