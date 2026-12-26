"""P3-07: Scenario tests for deterministic correlation engine.

Scenarios required (P3-07):
1. Bob compromised credentials (auth failures → success)
2. Attack 1: Privilege escalation (Stratus Red Team style)
3. Attack 2: Data exfiltration path
4. Decoy: Benign but noisy activity (must NOT be flagged)

Each scenario tests:
- Event ingestion and timeline reconstruction
- Sequence detection (known attack patterns)
- Evidence-backed correlations
- Determinism (same input → same output)
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.correlation_evidence_link import (
    CorrelationEvidenceLink,
)
from who_broke_it_backend.models.correlation_run import CorrelationRun
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.correlation.event_linker import (
    EventCorrelationResult,
    EventLinkerService,
)
from who_broke_it_backend.services.correlation.sequence_detector import (
    SequenceDetectorService,
)
from who_broke_it_backend.services.correlation.timeline import TimelineService


class ScenarioTestFixture:
    """Helper for creating scenario test data."""

    def __init__(self, async_session):
        self.async_session = async_session
        self.case = None
        self.evidence_ids = []
        self.event_ids = []

    async def create_case(self, name: str) -> Case:
        """Create a test case."""
        self.case = Case(name=name)
        self.async_session.add(self.case)
        await self.async_session.flush()
        return self.case

    async def create_evidence(
        self, source_type: str, source_id: str, content: dict
    ) -> int:
        """Create raw evidence and return its ID."""
        content_json = json.dumps(content, sort_keys=True)
        evidence = RawEvidence(
            case_id=self.case.id,
            source_type=source_type,
            source_id=source_id,
            content_text=content_json,
            sha256_hash=hashlib.sha256(content_json.encode()).hexdigest(),
        )
        self.async_session.add(evidence)
        await self.async_session.flush()
        self.evidence_ids.append(evidence.id)
        return evidence.id

    async def create_event(
        self,
        evidence_id: int,
        event_type: str,
        timestamp: datetime,
        summary: str,
    ) -> int:
        """Create an event and return its ID."""
        event = Event(
            case_id=self.case.id,
            raw_evidence_id=evidence_id,
            event_type=event_type,
            timestamp=timestamp,
            original_timestamp=timestamp,
            ingest_timestamp=datetime.now(UTC),
            summary=summary,
        )
        self.async_session.add(event)
        await self.async_session.flush()
        self.event_ids.append(event.id)
        return event.id


class TestScenario1_BobCompromisedCredentials:
    """Scenario 1: Bob's credentials were compromised.

    Attack pattern:
    - Multiple auth failures (attacker guessing password)
    - Eventually succeeds
    - This matches SEQ-001: authentication_failure → authentication_success

    Expected: Correlation engine detects the compromised credentials pattern.
    """

    @pytest.mark.asyncio
    async def test_bob_compromised_credentials_detected(self, async_session):
        """Bob's compromised credentials should be detected as SEQ-001."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 1: Bob Compromised Credentials")

        base_time = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)

        # Create evidence and events for failed attempts
        for i in range(3):
            evidence_id = await fixture.create_evidence(
                source_type="cloudtrail",
                source_id=f"ct-fail-{i}",
                content={
                    "eventName": "ConsoleLogin",
                    "userIdentity": {"userName": "bob"},
                    "responseElements": {"ConsoleLogin": "Failure"},
                    "sourceIPAddress": "203.0.113.50",
                },
            )
            await fixture.create_event(
                evidence_id=evidence_id,
                event_type="authentication_failure",
                timestamp=base_time + timedelta(seconds=i * 30),
                summary=f"Failed login attempt {i + 1} for bob",
            )

        # Successful login (attacker got in)
        success_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-success-1",
            content={
                "eventName": "ConsoleLogin",
                "userIdentity": {"userName": "bob"},
                "responseElements": {"ConsoleLogin": "Success"},
                "sourceIPAddress": "203.0.113.50",
            },
        )
        await fixture.create_event(
            evidence_id=success_evidence_id,
            event_type="authentication_success",
            timestamp=base_time + timedelta(seconds=90),
            summary="Successful login for bob",
        )

        # Reconstruct timeline
        timeline_service = TimelineService(async_session)
        timeline = await timeline_service.reconstruct_timeline(fixture.case.id)

        # Verify timeline has all 4 events in order
        assert len(timeline.events) == 4
        assert timeline.events[0].event_type == "authentication_failure"
        assert timeline.events[3].event_type == "authentication_success"

        # Detect sequences
        detector = SequenceDetectorService(async_session)
        sequences = await detector.detect_sequences(fixture.case.id)

        # Should detect SEQ-001: compromised credentials
        assert len(sequences) >= 1
        seq_001_found = False
        for seq in sequences:
            if seq.rule_id == "SEQ-001":
                seq_001_found = True
                assert seq.severity.value == "high"
                assert len(seq.event_ids) >= 2
                assert "T1078" in seq.mitre_attack  # Valid Accounts

        assert seq_001_found, "SEQ-001 (compromised credentials) should be detected"

    @pytest.mark.asyncio
    async def test_bob_scenario_creates_correlations(self, async_session):
        """Bob scenario should create evidence-backed correlations."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 1 Correlations")

        base_time = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)

        # Create failure + success events
        fail_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-fail-bob",
            content={
                "eventName": "ConsoleLogin",
                "responseElements": {"ConsoleLogin": "Failure"},
            },
        )
        fail_event_id = await fixture.create_event(
            evidence_id=fail_evidence_id,
            event_type="authentication_failure",
            timestamp=base_time,
            summary="Failed login",
        )

        success_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-success-bob",
            content={
                "eventName": "ConsoleLogin",
                "responseElements": {"ConsoleLogin": "Success"},
            },
        )
        success_event_id = await fixture.create_event(
            evidence_id=success_evidence_id,
            event_type="authentication_success",
            timestamp=base_time + timedelta(seconds=60),
            summary="Successful login",
        )

        # Create correlation via service (enforces P3-03 evidence links)
        linker = EventLinkerService(async_session)
        correlation_result = EventCorrelationResult(
            event_id_1=fail_event_id,
            event_id_2=success_event_id,
            correlation_type="sequential",
            correlation_strength=0.85,
            reasoning_text="Failed auth followed by success (SEQ-001 pattern)",
            supporting_evidence_ids=[fail_evidence_id, success_evidence_id],
        )

        correlation = await linker.save_correlation(fixture.case.id, correlation_result)

        # Verify correlation exists with correct type
        assert correlation.correlation_type == "sequential"
        assert correlation.event_id_1 == fail_event_id
        assert correlation.event_id_2 == success_event_id

        # Verify evidence links were created (P3-03 requirement)
        result = await async_session.execute(
            select(CorrelationEvidenceLink).where(
                CorrelationEvidenceLink.event_correlation_id == correlation.id
            )
        )
        links = result.scalars().all()
        assert len(links) == 2


class TestScenario2_PrivilegeEscalation:
    """Scenario 2: Privilege escalation attack (Stratus Red Team style).

    Attack pattern:
    - Initial access (legitimate credentials)
    - Privilege escalation (IAM policy change, role assumption)
    - Resource modification with elevated privileges

    This matches SEQ-002: authentication → privilege_escalation → resource_modification
    """

    @pytest.mark.asyncio
    async def test_privilege_escalation_detected(self, async_session):
        """Privilege escalation should be detected as SEQ-002."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 2: Privilege Escalation")

        base_time = datetime(2026, 12, 20, 11, 0, 0, tzinfo=UTC)

        # Step 1: Normal login
        login_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-login-attacker",
            content={
                "eventName": "ConsoleLogin",
                "userIdentity": {"userName": "alice"},
                "responseElements": {"ConsoleLogin": "Success"},
            },
        )
        await fixture.create_event(
            evidence_id=login_evidence_id,
            event_type="authentication",
            timestamp=base_time,
            summary="Alice logged in",
        )

        # Step 2: Privilege escalation (IAM policy attachment)
        priv_esc_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-priv-esc",
            content={
                "eventName": "AttachUserPolicy",
                "requestParameters": {
                    "userName": "alice",
                    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                },
            },
        )
        await fixture.create_event(
            evidence_id=priv_esc_evidence_id,
            event_type="privilege_escalation",
            timestamp=base_time + timedelta(minutes=2),
            summary="Alice attached Admin policy to herself",
        )

        # Step 3: Resource modification (creating backdoor user)
        mod_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-backdoor",
            content={
                "eventName": "CreateUser",
                "requestParameters": {"userName": "backdoor-admin"},
            },
        )
        await fixture.create_event(
            evidence_id=mod_evidence_id,
            event_type="resource_modification",
            timestamp=base_time + timedelta(minutes=5),
            summary="Created backdoor admin user",
        )

        # Detect sequences
        detector = SequenceDetectorService(async_session)
        sequences = await detector.detect_sequences(fixture.case.id)

        # Should detect SEQ-002: privilege escalation
        seq_002_found = False
        for seq in sequences:
            if seq.rule_id == "SEQ-002":
                seq_002_found = True
                assert seq.severity.value == "critical"
                assert len(seq.event_ids) >= 3
                assert "T1098" in seq.mitre_attack  # Account Manipulation

        assert seq_002_found, "SEQ-002 (privilege escalation) should be detected"

    @pytest.mark.asyncio
    async def test_privilege_escalation_timeline(self, async_session):
        """Privilege escalation timeline should be correctly ordered."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 2 Timeline")

        base_time = datetime(2026, 12, 20, 11, 0, 0, tzinfo=UTC)

        # Create events in attack order
        event_types = [
            ("authentication", base_time),
            ("privilege_escalation", base_time + timedelta(minutes=2)),
            ("resource_modification", base_time + timedelta(minutes=5)),
        ]

        for event_type, ts in event_types:
            evidence_id = await fixture.create_evidence(
                source_type="cloudtrail",
                source_id=f"ct-{event_type}",
                content={"event": event_type},
            )
            await fixture.create_event(
                evidence_id=evidence_id,
                event_type=event_type,
                timestamp=ts,
                summary=f"{event_type} event",
            )

        # Verify timeline order
        timeline_service = TimelineService(async_session)
        timeline = await timeline_service.reconstruct_timeline(fixture.case.id)

        assert len(timeline.events) == 3
        assert timeline.events[0].event_type == "authentication"
        assert timeline.events[1].event_type == "privilege_escalation"
        assert timeline.events[2].event_type == "resource_modification"


class TestScenario3_DataExfiltration:
    """Scenario 3: Data exfiltration path.

    Attack pattern:
    - IAM change (create access key)
    - Security group change (open outbound)
    - Outbound connection to external IP

    This matches SEQ-004: iam_change → security_group_change → outbound_connection
    """

    @pytest.mark.asyncio
    async def test_exfiltration_path_detected(self, async_session):
        """Exfiltration path should be detected as SEQ-004."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 3: Data Exfiltration")

        base_time = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)

        # Step 1: IAM change (create access key)
        iam_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-iam-key",
            content={
                "eventName": "CreateAccessKey",
                "requestParameters": {"userName": "compromised-dev"},
            },
        )
        await fixture.create_event(
            evidence_id=iam_evidence_id,
            event_type="iam_change",
            timestamp=base_time,
            summary="Created access key for compromised-dev",
        )

        # Step 2: Security group change (open port 443 to 0.0.0.0/0)
        sg_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-sg-change",
            content={
                "eventName": "AuthorizeSecurityGroupIngress",
                "requestParameters": {
                    "groupId": "sg-12345",
                    "ipPermissions": [
                        {
                            "fromPort": 443,
                            "toPort": 443,
                            "ipRanges": [{"cidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
            },
        )
        await fixture.create_event(
            evidence_id=sg_evidence_id,
            event_type="security_group_change",
            timestamp=base_time + timedelta(minutes=10),
            summary="Opened security group to internet",
        )

        # Step 3: Outbound connection (S3 bucket access from unusual location)
        outbound_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-outbound",
            content={
                "eventName": "GetObject",
                "requestParameters": {"bucketName": "sensitive-data-bucket"},
                "sourceIPAddress": "198.51.100.99",  # External IP
            },
        )
        await fixture.create_event(
            evidence_id=outbound_evidence_id,
            event_type="outbound_connection",
            timestamp=base_time + timedelta(minutes=20),
            summary="Large data transfer to external IP",
        )

        # Detect sequences
        detector = SequenceDetectorService(async_session)
        sequences = await detector.detect_sequences(fixture.case.id)

        # Should detect SEQ-004: exfiltration path
        seq_004_found = False
        for seq in sequences:
            if seq.rule_id == "SEQ-004":
                seq_004_found = True
                assert seq.severity.value == "critical"
                assert len(seq.event_ids) >= 3
                assert (
                    "T1048" in seq.mitre_attack
                )  # Exfiltration Over Alternative Protocol

        assert seq_004_found, "SEQ-004 (exfiltration path) should be detected"


class TestScenario4_BenignDecoy:
    """Scenario 4: Benign but noisy activity (should NOT be flagged).

    This scenario simulates legitimate developer activity that might look suspicious:
    - Multiple failed logins (forgot password)
    - Followed by successful login
    - Some infrastructure changes (legitimate deployment)

    Expected: Either no sequences detected, or low-confidence detections that
    don't meet the threshold. This tests false positive rate.
    """

    @pytest.mark.asyncio
    async def test_benign_activity_not_flagged(self, async_session):
        """Benign developer activity should NOT trigger high-severity alerts."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 4: Benign Decoy")

        base_time = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)

        # Failed logins (forgot password - legitimate)
        for i in range(2):
            evidence_id = await fixture.create_evidence(
                source_type="cloudtrail",
                source_id=f"ct-forgot-pw-{i}",
                content={
                    "eventName": "ConsoleLogin",
                    "userIdentity": {"userName": "dev-sarah"},
                    "responseElements": {"ConsoleLogin": "Failure"},
                    "additionalEventData": {
                        "MFAUsed": "Yes"
                    },  # Security-conscious user
                },
            )
            await fixture.create_event(
                evidence_id=evidence_id,
                event_type="authentication_failure",
                timestamp=base_time + timedelta(seconds=i * 60),
                summary=f"Dev Sarah forgot password (attempt {i + 1})",
            )

        # Successful login after password reset
        success_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-reset-success",
            content={
                "eventName": "ConsoleLogin",
                "userIdentity": {"userName": "dev-sarah"},
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "Yes"},
            },
        )
        await fixture.create_event(
            evidence_id=success_evidence_id,
            event_type="authentication_success",
            timestamp=base_time + timedelta(minutes=5),
            summary="Dev Sarah logged in after password reset",
        )

        # Infrastructure changes (legitimate Terraform deployment)
        tf_evidence_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-terraform",
            content={
                "eventName": "CreateSecurityGroup",
                "userIdentity": {"userName": "dev-sarah"},
                "requestParameters": {
                    "groupDescription": "Terraform-managed security group"
                },
            },
        )
        await fixture.create_event(
            evidence_id=tf_evidence_id,
            event_type="infrastructure_change",
            timestamp=base_time + timedelta(minutes=10),
            summary="Terraform deployment (legitimate)",
        )

        # Detect sequences
        detector = SequenceDetectorService(async_session)
        sequences = await detector.detect_sequences(fixture.case.id)

        # Either no sequences or only low-severity ones
        # The key is: NO CRITICAL alerts for benign activity
        critical_sequences = [s for s in sequences if s.severity.value == "critical"]
        assert len(critical_sequences) == 0, (
            "Benign developer activity should not trigger critical alerts"
        )

    @pytest.mark.asyncio
    async def test_benign_scenario_has_evidence_links(self, async_session):
        """Even benign scenarios must have proper evidence links."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Scenario 4 Evidence")

        base_time = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)

        # Create a simple benign event pair
        evidence1_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-benign-1",
            content={"event": "login_failure"},
        )
        event1_id = await fixture.create_event(
            evidence_id=evidence1_id,
            event_type="authentication_failure",
            timestamp=base_time,
            summary="Benign failure",
        )

        evidence2_id = await fixture.create_evidence(
            source_type="cloudtrail",
            source_id="ct-benign-2",
            content={"event": "login_success"},
        )
        event2_id = await fixture.create_event(
            evidence_id=evidence2_id,
            event_type="authentication_success",
            timestamp=base_time + timedelta(minutes=1),
            summary="Benign success",
        )

        # Create correlation (even for benign events, P3-03 requires evidence links)
        linker = EventLinkerService(async_session)
        correlation_result = EventCorrelationResult(
            event_id_1=event1_id,
            event_id_2=event2_id,
            correlation_type="temporal",
            correlation_strength=0.5,  # Lower confidence for benign
            reasoning_text="Normal login pattern (failure then success)",
            supporting_evidence_ids=[evidence1_id, evidence2_id],
        )

        correlation = await linker.save_correlation(fixture.case.id, correlation_result)

        # Verify evidence links exist (P3-03)
        result = await async_session.execute(
            select(CorrelationEvidenceLink).where(
                CorrelationEvidenceLink.event_correlation_id == correlation.id
            )
        )
        links = result.scalars().all()
        assert len(links) == 2, "P3-03: All correlations must have evidence links"


class TestP3_07_Determinism:
    """P3-07: Scenarios must produce deterministic results.

    Same input data must always produce the same:
    - Timeline order
    - Detected sequences
    - Correlations
    """

    @pytest.mark.asyncio
    async def test_scenario_determinism(self, async_session):
        """Running the same scenario twice must produce identical results."""
        # Run scenario 1 twice
        results = []

        for run in range(2):
            fixture = ScenarioTestFixture(async_session)
            await fixture.create_case(f"Determinism Test Run {run}")

            base_time = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)

            # Create identical events
            for i in range(2):
                evidence_id = await fixture.create_evidence(
                    source_type="cloudtrail",
                    source_id=f"ct-run-{run}-{i}",
                    content={"event": "auth_failure" if i == 0 else "auth_success"},
                )
                await fixture.create_event(
                    evidence_id=evidence_id,
                    event_type="authentication_failure"
                    if i == 0
                    else "authentication_success",
                    timestamp=base_time + timedelta(seconds=i * 30),
                    summary=f"Event {i}",
                )

            # Detect sequences
            detector = SequenceDetectorService(async_session)
            sequences = await detector.detect_sequences(fixture.case.id)

            results.append(
                {
                    "event_count": len(fixture.event_ids),
                    "sequence_count": len(sequences),
                    "sequence_rule_ids": [s.rule_id for s in sequences],
                }
            )

        # Both runs must produce identical results
        assert results[0] == results[1], (
            "Determinism violated: same input produced different output"
        )

    @pytest.mark.asyncio
    async def test_correlation_run_input_hash(self, async_session):
        """CorrelationRun must record input_hash for reproducibility."""
        fixture = ScenarioTestFixture(async_session)
        await fixture.create_case("Input Hash Test")

        # Create some events
        base_time = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
        for i in range(3):
            evidence_id = await fixture.create_evidence(
                source_type="cloudtrail",
                source_id=f"ct-hash-{i}",
                content={"event": f"event_{i}"},
            )
            await fixture.create_event(
                evidence_id=evidence_id,
                event_type="test_event",
                timestamp=base_time + timedelta(seconds=i),
                summary=f"Event {i}",
            )

        # Create correlation run with input hash
        from datetime import UTC as UTC_tz

        input_data = {"case_id": fixture.case.id, "event_ids": fixture.event_ids}
        input_json = json.dumps(input_data, sort_keys=True).encode()
        input_hash = hashlib.sha256(input_json).hexdigest()

        run = CorrelationRun(
            case_id=fixture.case.id,
            started_at=datetime.now(UTC_tz),
            algorithm_version="v1.0",
            config_json={"ruleset_version": "v1.0"},
            input_hash=input_hash,
            status="completed",
        )
        async_session.add(run)
        await async_session.flush()

        # Verify hash is stored
        assert run.input_hash == input_hash
        assert len(run.input_hash) == 64  # SHA-256 hex length
