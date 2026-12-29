"""Demo-dataset fixes: label-leak sanitisation, NDJSON ingestion, source routing.

The demo breach case (docs/demo/breach_case) bakes ground-truth labels into
event metadata (``synthetic_label: "ATTACK_PHISHING"``). If those labels
reach the agents' structured data, the "investigation" answers without
reasoning — so normalisation must strip them from the DERIVED view (raw
evidence stays immutable). Also: Suricata exports are newline-delimited
JSON (NDJSON), which validation used to reject outright, and the firewall
syslog source needs its declared source type honoured instead of generic
JSON sniffing.
"""

import json

import pytest

from who_broke_it_backend.services.evidence.normalisation import (
    _parse_evidence_json,
)
from who_broke_it_backend.services.evidence.validation import EvidenceValidator
from who_broke_it_backend.services.ingestion.schema_mapper import apply_mapping

MAPPING = {
    "records_path": "events",
    "timestamp_field": "timestamp",
    "timestamp_format": "iso8601",
    "event_type_field": "event_type",
    "entity_map": {},
    "summary_template": "{event_type}",
}


# ---------------------------------------------------------------------------
# Ground-truth label stripping
# ---------------------------------------------------------------------------


def test_apply_mapping_strips_top_level_label():
    record = {
        "event_id": "EMAIL-000001",
        "timestamp": "2026-12-25T10:15:00Z",
        "event_type": "email_received",
        "synthetic_label": "ATTACK_PHISHING",
    }
    events = apply_mapping(MAPPING, {"events": [record]})
    assert len(events) == 1
    assert "synthetic_label" not in events[0]["structured_data"]
    # Everything else survives intact.
    assert events[0]["structured_data"]["event_id"] == "EMAIL-000001"


def test_apply_mapping_strips_nested_metadata_label():
    record = {
        "event_id": "FW-000200",
        "timestamp": "2026-12-25T10:24:00Z",
        "event_type": "outbound_connection",
        "metadata": {
            "synthetic": True,
            "synthetic_label": "ATTACK_C2",
            "sensor": "fw-gw-01",
        },
    }
    events = apply_mapping(MAPPING, {"events": [record]})
    metadata = events[0]["structured_data"]["metadata"]
    assert "synthetic_label" not in metadata
    assert "synthetic" not in metadata
    assert metadata["sensor"] == "fw-gw-01"  # legitimate fields kept


def test_apply_mapping_strips_all_label_variants():
    record = {
        "timestamp": "2026-12-25T10:15:00Z",
        "event_type": "x",
        "ground_truth": "attack",
        "is_attack": True,
        "attack_label": "yes",
    }
    events = apply_mapping(MAPPING, {"events": [record]})
    assert events[0]["structured_data"] == {
        "timestamp": "2026-12-25T10:15:00Z",
        "event_type": "x",
    }


# ---------------------------------------------------------------------------
# NDJSON ingestion (Suricata EVE style)
# ---------------------------------------------------------------------------


def test_validation_accepts_ndjson_for_generic_json():
    content = "\n".join(
        [
            json.dumps({"event_id": "IDS-1", "timestamp": "2026-12-25T10:24:00Z"}),
            json.dumps({"event_id": "IDS-2", "timestamp": "2026-12-25T10:45:00Z"}),
        ]
    )
    from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

    request = EvidenceIngestRequest(
        case_id=1,
        source_type="generic_json",
        source_id="ids-001",
        content=content,
    )
    validated = EvidenceValidator.validate_request(request)
    assert validated.source_id == "ids-001"


def test_parse_evidence_json_wraps_ndjson():
    content = '{"a": 1}\n{"a": 2}\n{"a": 3}\n'
    parsed = _parse_evidence_json(content)
    assert parsed == {"events": [{"a": 1}, {"a": 2}, {"a": 3}]}


def test_parse_evidence_json_single_document_untouched():
    parsed = _parse_evidence_json('{"events": [{"a": 1}]}')
    assert parsed == {"events": [{"a": 1}]}


def test_parse_evidence_json_garbage_still_fails():
    with pytest.raises(json.JSONDecodeError):
        _parse_evidence_json("this is not json at all")


# ---------------------------------------------------------------------------
# Declared source types are accepted and route to their normalizers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source_type",
    ["email_gateway", "endpoint_edr", "firewall", "ids_suricata", "auth_ad"],
)
def test_validation_accepts_domain_source_types(source_type):
    from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest

    request = EvidenceIngestRequest(
        case_id=1,
        source_type=source_type,
        source_id="src-001",
        content=json.dumps({"events": [{"timestamp": "2026-12-25T10:15:00Z"}]}),
    )
    validated = EvidenceValidator.validate_request(request)
    assert validated.source_type == source_type


def test_normaliser_for_source_type_maps_ids_alias():
    from who_broke_it_backend.services.evidence.normalisation import (
        EvidenceNormalisationService,
    )

    service = EvidenceNormalisationService.__new__(EvidenceNormalisationService)
    service.normalizers = {
        "ids": object(),
        "firewall": object(),
        "generic_json": object(),
    }
    assert (
        service._normalizer_for_source_type("ids_suricata")
        is service.normalizers["ids"]
    )
    assert (
        service._normalizer_for_source_type("firewall")
        is service.normalizers["firewall"]
    )
    assert (
        service._normalizer_for_source_type("generic_json")
        is service.normalizers["generic_json"]
    )
    assert service._normalizer_for_source_type("unknown_type") is None
    assert service._normalizer_for_source_type(None) is None
