#!/usr/bin/env python3
"""Demo: Skeptic Verifier in action.

Shows how the deterministic verifier catches unsupported claims
BEFORE they reach the LLM.
"""

from datetime import UTC, datetime

from who_broke_it_backend.services.skeptic_verifier import (
    Event,
    SkepticVerifier,
    Verdict,
    verify_claim_deterministic,
)


def main():
    print("=" * 70)
    print("SKEPTIC VERIFIER DEMO")
    print("=" * 70)
    print()

    # Create sample events (simulating normalized evidence)
    events = [
        Event(
            id="evt-001",
            timestamp=datetime(2024, 12, 20, 10, 0, 0, tzinfo=UTC),
            actor="user:bob",
            action="ConsoleLogin",
            source_ip="192.168.1.100",
            resource="AWS Console",
            sha256="a" * 64,  # Valid 64-char hash
            raw_content="Authentication success for user:bob at IP 192.168.1.100",
        ),
        Event(
            id="evt-002",
            timestamp=datetime(2024, 12, 20, 10, 5, 0, tzinfo=UTC),
            actor="user:bob",
            action="GetObject",
            source_ip="192.168.1.100",
            resource="s3://company-data/secrets.xlsx",
            sha256="b" * 64,
            raw_content="user:bob downloaded s3://company-data/secrets.xlsx",
        ),
    ]

    verifier = SkepticVerifier()

    # Test 1: SUPPORTED claim
    print("TEST 1: Claim that IS supported by evidence")
    print("-" * 70)
    claim1 = "user:bob accessed AWS Console and downloaded s3://company-data/secrets.xlsx (cites: evt-001, evt-002)"
    print(f"Claim: {claim1}")
    result1 = verifier.verify(claim1, events)
    print(f"Verdict: {result1.verdict.value}")
    print(f"Checks: {result1.checks}")
    print(f"Reason: {result1.reason}")
    print()

    # Test 2: UNSUPPORTED - actor mismatch
    print("TEST 2: Claim with WRONG ACTOR (unsupported)")
    print("-" * 70)
    claim2 = (
        "user:alice accessed AWS Console and downloaded files (cites: evt-001, evt-002)"
    )
    print(f"Claim: {claim2}")
    result2 = verifier.verify(claim2, events)
    print(f"Verdict: {result2.verdict.value}")
    print(f"Failed check: {result2.failed_check}")
    print(f"Alternative: {result2.alternative_explanation}")
    print()

    # Test 3: UNSUPPORTED - content doesn't match
    print("TEST 3: Claim with FABRICATED CONTENT (unsupported)")
    print("-" * 70)
    claim3 = (
        "user:bob deleted the S3 bucket and covered tracks (cites: evt-001, evt-002)"
    )
    print(f"Claim: {claim3}")
    result3 = verifier.verify(claim3, events)
    print(f"Verdict: {result3.verdict.value}")
    print(f"Failed check: {result3.failed_check}")
    print(f"Alternative: {result3.alternative_explanation}")
    print()

    # Test 4: UNSUPPORTED - missing event ID
    print("TEST 4: Claim citing NON-EXISTENT EVENT (unsupported)")
    print("-" * 70)
    claim4 = "user:bob's credentials were compromised (cites: evt-001, evt-003)"
    print(f"Claim: {claim4}")
    result4 = verifier.verify(claim4, events)
    print(f"Verdict: {result4.verdict.value}")
    print(f"Failed check: {result4.failed_check}")
    print(f"Alternative: {result4.alternative_explanation}")
    print()

    # Test 5: Using convenience function with dict events
    print("TEST 5: Using convenience function with dict events")
    print("-" * 70)
    claim5 = "user:bob performed ConsoleLogin from 192.168.1.100"
    dict_events = [
        {
            "id": "evt-001",
            "timestamp": "2024-12-20T10:00:00Z",
            "actor": "user:bob",
            "action": "ConsoleLogin",
            "source_ip": "192.168.1.100",
            "sha256": "c" * 64,
        },
    ]
    result5 = verify_claim_deterministic(claim5, dict_events)
    print(f"Claim: {claim5}")
    print(f"Verdict: {result5.verdict.value}")
    print(f"Checks: {result5.checks}")
    print()

    # Summary
    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print()
    print("The deterministic verifier catches these issues BEFORE the LLM sees them:")
    print("  ✓ Event ID existence")
    print("  ✓ SHA-256 hash validity")
    print("  ✓ Timestamp ordering")
    print("  ✓ Actor matching")
    print("  ✓ Content matching")
    print()
    print("Only claims that pass ALL checks reach the LLM.")
    print("The LLM then does judgment: benign alternatives, causal leaps, etc.")
    print()
    print("This prevents:")
    print("  ✗ Hallucinated event citations")
    print("  ✗ Fabricated technical details")
    print("  ✗ Actor/IP mismatches")
    print("  ✗ Temporal impossibilities")
    print()


if __name__ == "__main__":
    main()
