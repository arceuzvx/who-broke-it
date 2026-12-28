"""UBA baseline tests: deterministic per-principal baselines + deviations."""

from datetime import UTC, datetime, timedelta

import pytest

from who_broke_it_backend.services.uba.baseline import (
    build_baseline,
    compare_to_baseline,
    principal_of,
)


class FakeEvent:
    """Minimal event stand-in (attributes only, no DB)."""

    def __init__(self, id, event_type, timestamp, summary, structured_data):
        self.id = id
        self.event_type = event_type
        self.timestamp = timestamp
        self.summary = summary
        self.structured_data = structured_data
        self.raw_evidence_id = 1


BASE = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)


def _bob_history() -> list[FakeEvent]:
    """Ten days of bob logging in from one IP during work hours."""
    events = []
    event_id = 1
    for day in range(10):
        for hour in (9, 10, 11):
            events.append(
                FakeEvent(
                    event_id,
                    "authentication_success",
                    BASE + timedelta(days=day, hours=hour - 9),
                    "Successful login for user:bob",
                    {"principal": "user:bob", "sourceIPAddress": "192.168.1.100"},
                )
            )
            event_id += 1
    return events


def test_principal_of_prefers_structured_data():
    event = FakeEvent(1, "x", BASE, "bob performed Login", {"principal": "user:bob"})
    assert principal_of(event) == "user:bob"
    cloudtrail = FakeEvent(
        2, "x", BASE, "bob performed Login", {"userIdentity": {"userName": "bob"}}
    )
    assert principal_of(cloudtrail) == "user:bob"
    bare = FakeEvent(3, "x", BASE, "Login for alice from 1.2.3.4", {})
    assert principal_of(bare) == "user:alice"


def test_baseline_captures_known_ips_hours_and_types():
    events = _bob_history()
    # Cutoff after the newest event: the WHOLE history becomes baseline.
    from datetime import timedelta

    cutoff = max(e.timestamp for e in events) + timedelta(seconds=1)
    baselines = build_baseline(events, cutoff)
    bob = baselines["user:bob"]
    assert bob.total_events == len(events)
    assert set(bob.known_source_ips) == {"192.168.1.100"}
    assert bob.active_hours == {9, 10, 11}
    assert bob.event_type_counts["authentication_success"] == len(events)


def test_new_ip_and_unusual_hour_flagged_in_window():
    events = _bob_history()
    last_id = len(events)
    # The observed window: a login from a NEW IP at an unusual hour.
    events.append(
        FakeEvent(
            last_id + 1,
            "authentication_success",
            max(e.timestamp for e in events) + timedelta(hours=20),
            "Successful login for user:bob",
            {"principal": "user:bob", "sourceIPAddress": "203.0.113.50"},
        )
    )
    deviations, note = compare_to_baseline(events, window_hours=24)
    text = " | ".join(deviations)
    assert "203.0.113.50" in text
    assert "not seen in this principal's baseline" in text
    assert "unusual" in note or "baseline" in note
    # The baseline IPs must NOT be flagged as new.
    assert "192.168.1.100 not seen" not in text


def test_first_sensitive_action_and_new_resource_flagged():
    events = _bob_history()
    events.append(
        FakeEvent(
            len(events) + 1,
            "sensitive_access",
            max(e.timestamp for e in events) + timedelta(hours=1),
            "user:bob accessed s3:SecretBucket",
            {
                "principal": "user:bob",
                "sourceIPAddress": "192.168.1.100",
                "bucket": "s3:SecretBucket",
            },
        )
    )
    deviations, _note = compare_to_baseline(events, window_hours=24)
    text = " | ".join(deviations)
    assert "first sensitive_access" in text
    assert "s3:SecretBucket" in text
    assert "not touched in the baseline" in text


def test_no_history_yields_no_fabricated_baseline():
    """All events inside the window -> no baseline, no deviations."""
    events = [
        FakeEvent(
            1,
            "authentication_success",
            BASE,
            "Successful login for user:bob",
            {"principal": "user:bob", "sourceIPAddress": "192.168.1.100"},
        )
    ]
    deviations, note = compare_to_baseline(events, window_hours=24)
    assert deviations == []
    assert "insufficient history" in note


@pytest.mark.asyncio
async def test_behavioural_agent_includes_baseline_deviations(async_session):
    """The behavioural agent's default path carries UBA deviations."""
    from who_broke_it_backend.agents.behavioural_agent import BehaviouralAgent
    from who_broke_it_backend.agents.schemas import AgentTask, AgentType
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.raw_evidence import RawEvidence

    case = Case(name="uba case")
    async_session.add(case)
    await async_session.flush()
    evidence = RawEvidence(
        case_id=case.id,
        source_type="t",
        source_id="uba",
        content_text="x",
        sha256_hash="uba",
        is_immutable=True,
    )
    async_session.add(evidence)
    await async_session.flush()

    events = []
    for i, (etype, hour, ip) in enumerate(
        [
            ("authentication_success", 9, "192.168.1.100"),
            ("authentication_success", 10, "192.168.1.100"),
            ("authentication_success", 11, "192.168.1.100"),
        ]
    ):
        events.append(
            Event(
                case_id=case.id,
                raw_evidence_id=evidence.id,
                timestamp=BASE - timedelta(days=3, hours=hour),
                ingest_timestamp=BASE,
                event_type=etype,
                summary="Successful login for user:bob",
                structured_data={"principal": "user:bob", "sourceIPAddress": ip},
            )
        )
    # Observed window: new IP + first iam_change.
    events.append(
        Event(
            case_id=case.id,
            raw_evidence_id=evidence.id,
            timestamp=BASE,
            ingest_timestamp=BASE,
            event_type="authentication_success",
            summary="Successful login for user:bob",
            structured_data={
                "principal": "user:bob",
                "sourceIPAddress": "203.0.113.77",
            },
        )
    )
    events.append(
        Event(
            case_id=case.id,
            raw_evidence_id=evidence.id,
            timestamp=BASE + timedelta(minutes=5),
            ingest_timestamp=BASE,
            event_type="iam_change",
            summary="user:bob created an access key",
            structured_data={
                "principal": "user:bob",
                "sourceIPAddress": "203.0.113.77",
            },
        )
    )
    for event in events:
        async_session.add(event)
    await async_session.commit()

    agent = BehaviouralAgent(async_session)
    task = AgentTask(
        task_id="t",
        agent_type=AgentType.BEHAVIOURAL,
        case_id=case.id,
        description="d",
        parameters={"case_id": case.id, "analysis_type": "anomaly_detection"},
    )
    result = await agent.execute_task(task)

    joined = " | ".join(result.findings)
    assert "203.0.113.77" in joined  # new IP deviation
    assert "first iam_change" in joined  # first-time sensitive action
    # Baseline IPs are not flagged as new.
    assert "192.168.1.100 not seen" not in joined
