"""Unit tests for the canonical event-type taxonomy layer."""

import pytest

from who_broke_it_backend.services.evidence.event_taxonomy import (
    canonicalise_event,
    map_event_type,
)


@pytest.mark.parametrize(
    ("raw", "data", "expected"),
    [
        # ConsoleLogin: failure via responseElements...
        (
            "aws:ConsoleLogin",
            {"responseElements": {"ConsoleLogin": "Failure"}},
            "authentication_failure",
        ),
        # ...via errorMessage...
        (
            "aws:ConsoleLogin",
            {"errorMessage": "Failed authentication"},
            "authentication_failure",
        ),
        # ...and success by default.
        (
            "aws:ConsoleLogin",
            {"responseElements": {"ConsoleLogin": "Success"}},
            "authentication_success",
        ),
        ("aws:ConsoleLogin", {}, "authentication_success"),
        # IAM events
        ("aws:AssumeRole", {}, "iam_change"),
        (
            "aws:AttachUserPolicy",
            {"policyArn": "arn:aws:iam::1:policy/Admin"},
            "iam_change",
        ),
        ("aws:CreateAccessKey", {}, "iam_change"),
        # Security groups
        ("aws:AuthorizeSecurityGroupIngress", {}, "security_group_change"),
        # S3 reads and writes
        ("aws:GetObject", {"bucketName": "sensitive-data"}, "sensitive_access"),
        ("aws:PutObject", {"bucketName": "data"}, "resource_modification"),
        # GitHub pass-through (mapped to git_workflow_trigger for demo)
        ("github:push", {}, "git_workflow_trigger"),
        # Unknown types stay untouched
        ("custom_widget_spin", {}, "custom_widget_spin"),
        ("", {}, ""),
    ],
)
def test_map_event_type(raw, data, expected):
    assert map_event_type(raw, data) == expected


def test_canonicalise_event_preserves_raw_type():
    event = {
        "event_type": "aws:ConsoleLogin",
        "summary": "bob performed ConsoleLogin",
        "structured_data": {"errorMessage": "Failed authentication"},
    }
    out = canonicalise_event(event)
    assert out["event_type"] == "authentication_failure"
    assert out["structured_data"]["raw_event_type"] == "aws:ConsoleLogin"
    # the rest of the structured data is untouched
    assert out["structured_data"]["errorMessage"] == "Failed authentication"
    assert out["summary"] == "bob performed ConsoleLogin"


def test_canonicalise_event_leaves_unmapped_types_untouched():
    event = {"event_type": "custom_widget_spin", "structured_data": {"a": 1}}
    out = canonicalise_event(event)
    assert out["event_type"] == "custom_widget_spin"
    assert "raw_event_type" not in out["structured_data"]


def test_normalised_cloudtrail_events_match_sequence_rules(tmp_path):
    """The full normalise path emits canonical types the SEQ rules match."""
    import json

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker

    import who_broke_it_backend.models  # noqa: F401
    from who_broke_it_backend.database.connection import Base
    from who_broke_it_backend.models.case import Case
    from who_broke_it_backend.models.event import Event
    from who_broke_it_backend.models.raw_evidence import RawEvidence
    from who_broke_it_backend.services.evidence.normalisation import (
        EvidenceNormalisationService,
    )

    engine = create_engine(f"sqlite:///{tmp_path / 'tax.db'}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(engine)()

    case = Case(name="taxonomy test")
    session.add(case)
    session.flush()
    content = json.dumps(
        {
            "Records": [
                {
                    "eventTime": "2026-12-27T09:05:00Z",
                    "eventName": "ConsoleLogin",
                    "eventSource": "signin.amazonaws.com",
                    "userIdentity": {"userName": "bob"},
                    "sourceIPAddress": "203.0.113.50",
                    "errorMessage": "Failed authentication",
                },
                {
                    "eventTime": "2026-12-27T09:06:00Z",
                    "eventName": "ConsoleLogin",
                    "eventSource": "signin.amazonaws.com",
                    "userIdentity": {"userName": "bob"},
                    "sourceIPAddress": "203.0.113.50",
                    "responseElements": {"ConsoleLogin": "Success"},
                },
                {
                    "eventTime": "2026-12-27T09:12:00Z",
                    "eventName": "GetObject",
                    "eventSource": "s3.amazonaws.com",
                    "userIdentity": {"userName": "bob"},
                    "sourceIPAddress": "203.0.113.50",
                    "requestParameters": {"bucketName": "sensitive-data"},
                },
            ]
        }
    )
    evidence = RawEvidence(
        case_id=case.id,
        source_type="cloudtrail",
        source_id="tax-1",
        content_text=content,
        sha256_hash="tax-digest",
        is_immutable=True,
    )
    session.add(evidence)
    session.commit()

    result = EvidenceNormalisationService(session).normalise(evidence, force=True)
    assert result["status"] == "complete"

    types = [e.event_type for e in session.execute(select(Event)).scalars()]
    assert types == [
        "authentication_failure",
        "authentication_success",
        "sensitive_access",
    ]
