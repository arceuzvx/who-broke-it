#!/usr/bin/env python3
"""Seed the demo breach case through the real API (the path the UI uses).

Steps: create case -> upload 5 evidence sources with their real source
types -> normalise (label-stripped, NDJSON-aware) -> correlate -> build
graph -> investigate. Prints the case id for the frontend.
"""

import json
import sys
import time
from pathlib import Path

import requests

BASE = "http://localhost:8000"
DOCS = Path(__file__).resolve().parent.parent / "docs" / "demo" / "breach_case"
# The API enforces 60 req/min with burst 10 (middleware/rate_limit.py);
# paced requests keep the seeding run clear of 429s.
PACE_SECONDS = 1.3

SOURCES = [
    ("email_gateway.json", "email_gateway"),
    ("endpoint_edr.json", "endpoint_edr"),
    ("firewall.syslog", "firewall"),
    ("ids_suricata.json", "ids_suricata"),
    ("auth_ad.json", "auth_ad"),
]


def paced(method: str, url: str, **kwargs) -> requests.Response:
    """One rate-limit-friendly request."""
    time.sleep(PACE_SECONDS)
    return requests.request(method, url, timeout=600, **kwargs)


def read_content(name: str) -> str:
    text = (DOCS / name).read_text()
    if name.endswith(".json"):
        try:
            return json.dumps(json.loads(text))  # canonical single document
        except json.JSONDecodeError:
            return text  # NDJSON — upload verbatim; validation wraps it
    return text


def main() -> int:
    case = paced(
        "POST",
        f"{BASE}/cases/",
        json={
            "title": "Demo: Phishing to Data Exfiltration (Synthetic)",
            "description": (
                "Synthetic breach scenario for demo purposes. NOT real data."
            ),
        },
    ).json()
    case_id = case["id"]
    print(f"case {case_id}: created")

    evidence_ids = []
    for name, source_type in SOURCES:
        response = paced(
            "POST",
            f"{BASE}/evidence",
            json={
                "case_id": case_id,
                "source_type": source_type,
                "source_id": name,
                "content": read_content(name),
            },
        )
        if response.status_code != 201:
            print(
                f"  UPLOAD FAILED {name}: {response.status_code} {response.text[:120]}"
            )
            return 1
        evidence_ids.append(response.json()["id"])
        print(f"case {case_id}: uploaded {name} (evidence {evidence_ids[-1]})")

    # Normalise — may require schema-mapping approval for unknown schemas.
    pending: list[int] = []
    for evidence_id in evidence_ids:
        result = paced(
            "POST",
            f"{BASE}/evidence/case/{case_id}/evidence/{evidence_id}/normalise",
            json={},
        ).json()
        status = result.get("status")
        if status == "schema_mapping_required":
            pending.append(result["schema_mapping_id"])
            print(
                f"  evidence {evidence_id}: mapping {result['schema_mapping_id']} proposed"
            )
        elif status == "complete":
            print(
                f"  evidence {evidence_id}: {result.get('events_created', 0)} events, "
                f"{result.get('entities_created', 0)} entities"
            )
        else:
            print(f"  evidence {evidence_id}: status={status} {str(result)[:120]}")

    for mapping_id in pending:
        approval = paced(
            "POST", f"{BASE}/schema-mappings/{mapping_id}/approve", json={}
        )
        print(
            f"  mapping {mapping_id}: {'approved' if approval.status_code == 200 else 'FAILED'}"
        )
    if pending:
        for evidence_id in evidence_ids:
            result = paced(
                "POST",
                f"{BASE}/evidence/case/{case_id}/evidence/{evidence_id}/normalise",
                json={},
            ).json()
            print(
                f"  evidence {evidence_id}: {result.get('status')} "
                f"{result.get('events_created', 0)} events"
            )

    timeline = paced("GET", f"{BASE}/cases/{case_id}/timeline").json()
    print(f"case {case_id}: timeline has {timeline.get('total_events', 0)} events")

    corr = paced("POST", f"{BASE}/cases/{case_id}/correlate", json={})
    print(f"case {case_id}: correlate -> {corr.status_code} {str(corr.json())[:120]}")

    graph = paced("POST", f"{BASE}/cases/{case_id}/graph/build", json={})
    stats = graph.json()
    print(
        f"case {case_id}: graph -> {stats.get('node_count', 0)} nodes, "
        f"{stats.get('edge_count', 0)} edges"
    )

    print(f"case {case_id}: investigating (LLM agents — takes a couple of minutes)...")
    started = time.time()
    result = paced("POST", f"{BASE}/cases/{case_id}/investigate", json={})
    elapsed = time.time() - started
    body = result.json()
    if result.status_code != 200:
        print(f"  INVESTIGATE FAILED: {result.status_code} {str(body)[:200]}")
        return 1

    verified = body.get("verified_findings", [])
    unsupported = body.get("unsupported_findings", [])
    contradicted = body.get("contradicted_findings", [])
    print(
        f"case {case_id}: investigation done in {elapsed:.0f}s — "
        f"{len(verified)} verified / {len(unsupported)} unsupported / "
        f"{len(contradicted)} contradicted, {len(body.get('agent_runs', []))} agent runs"
    )
    for finding in verified[:5]:
        print(f"  [verified] {finding.get('statement', '')[:100]}")

    print(f"\nFRONTEND: http://localhost:3000/app/investigations/{case_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
