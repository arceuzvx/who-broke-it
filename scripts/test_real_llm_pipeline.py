#!/usr/bin/env uv run
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Test script to run the investigation pipeline with real LLM models.

This script demonstrates the full Phase 4 pipeline executing with real
Adaption API calls (Qwen 3.5 397B model).

Usage:
    uv run scripts/test_real_llm_pipeline.py

Requirements:
    - ADAPTION_API_KEY set in .env or environment
    - Database connection (DATABASE_URL)
"""

import asyncio
import sys
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from who_broke_it_backend.agents.investigation_pipeline import (
    PipelineOrchestrator,
)
from who_broke_it_backend.agents.model_factory import get_model
from who_broke_it_backend.config import settings
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.raw_evidence import RawEvidence


async def test_model_connectivity():
    """Test that we can connect to Adaption API via ADK agent."""
    print("\n" + "=" * 60)
    print("STEP 1: Testing Model Connectivity")
    print("=" * 60)

    try:
        from google.adk.agents import LlmAgent
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService
        from google.genai import types

        model = get_model("test")
        print(f"✓ Model created: {model.model}")
        print(f"  Base URL: {settings.adaption_base_url}")
        print(
            f"  API Key: {'***' + settings.adaption_api_key[-4:] if settings.adaption_api_key else 'NOT SET'}"
        )

        # Create a simple test agent
        test_agent = LlmAgent(
            name="connectivity_test",
            description="Tests model connectivity",
            model=model,
            instruction="Respond with just 'OK' if you can read this message.",
        )

        # Create runner
        session_service = InMemorySessionService()
        runner = Runner(
            agent=test_agent,
            app_name="connectivity_test",
            session_service=session_service,
        )

        # Create session and run
        session_id = "test_session"
        user_id = "test_user"

        await session_service.create_session(
            app_name="connectivity_test",
            session_id=session_id,
            user_id=user_id,
            state={},
        )

        print("\n  Sending test prompt to agent...")
        events = []
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session_id,
            new_message=types.Content(
                role="user",
                parts=[types.Part(text="Hello, can you respond?")],
            ),
        ):
            events.append(event)

        if events:
            last_event = events[-1]
            if hasattr(last_event, "content") and last_event.content:
                if isinstance(last_event.content, str):
                    text = last_event.content
                elif hasattr(last_event.content, "parts"):
                    text = next(
                        (
                            p.text
                            for p in last_event.content.parts
                            if hasattr(p, "text") and p.text
                        ),
                        None,
                    )
                else:
                    text = str(last_event.content)

                if text:
                    print(f"✓ Agent response: {text[:100]}")
                    return True

        print("✗ No response from agent")
        return False

    except Exception as e:  # noqa: BLE001 - e2e script: report and continue
        print(f"✗ Error: {e}")
        import traceback

        traceback.print_exc()
        return False


async def create_test_case(db_session: AsyncSession) -> Case:
    """Create a test case with realistic evidence."""
    print("\n" + "=" * 60)
    print("STEP 2: Creating Test Case with Evidence")
    print("=" * 60)

    # Create case
    case = Case(
        name="Real LLM Pipeline Test",
        description="Testing investigation pipeline with real Qwen models",
    )
    db_session.add(case)
    await db_session.flush()
    print(f"✓ Created case: {case.name} (ID: {case.id})")

    # Create realistic evidence chain
    evidence_items = [
        {
            "source_type": "cloudtrail",
            "source_id": "auth-fail-001",
            "content": "Authentication failure for principal user:admin at 2024-01-15T03:42:00Z from IP 192.168.1.100",
            "sha256": "evidence1",
        },
        {
            "source_type": "cloudtrail",
            "source_id": "auth-success-001",
            "content": "Authentication success for principal user:admin at 2024-01-15T03:42:15Z from IP 192.168.1.100",
            "sha256": "evidence2",
        },
        {
            "source_type": "cloudtrail",
            "source_id": "priv-escalation-001",
            "content": "Principal user:admin assumed role arn:aws:iam::123456789:role/AdminRole at 2024-01-15T03:43:00Z",
            "sha256": "evidence3",
        },
        {
            "source_type": "cloudtrail",
            "source_id": "sensitive-access-001",
            "content": "Principal arn:aws:iam::123456789:role/AdminRole accessed s3:SecretBucket at 2024-01-15T03:45:00Z",
            "sha256": "evidence4",
        },
        {
            "source_type": "vpc-flow-logs",
            "source_id": "outbound-001",
            "content": "Outbound connection from i-1234567890 to 203.0.113.50:443, bytes: 52428800 at 2024-01-15T03:47:00Z",
            "sha256": "evidence5",
        },
    ]

    for i, ev_data in enumerate(evidence_items, 1):
        evidence = RawEvidence(
            case_id=case.id,
            source_type=ev_data["source_type"],
            source_id=ev_data["source_id"],
            content_text=ev_data["content"],
            sha256_hash=ev_data["sha256"],
        )
        db_session.add(evidence)
        print(f"  Added evidence {i}: {ev_data['source_id']}")

    await db_session.flush()

    # Create events
    event_types = [
        "authentication_failure",
        "authentication_success",
        "privilege_escalation",
        "sensitive_access",
        "outbound_connection",
    ]

    base_time = datetime.now(UTC)
    for i, event_type in enumerate(event_types, 1):
        event = Event(
            case_id=case.id,
            raw_evidence_id=i,  # Matches evidence IDs
            event_type=event_type,
            timestamp=base_time,
            summary=f"{event_type.replace('_', ' ').title()} event",
        )
        db_session.add(event)

    await db_session.commit()
    print(
        f"✓ Created {len(evidence_items)} evidence items and {len(event_types)} events"
    )

    return case


async def run_investigation(db_session: AsyncSession, case: Case):
    """Run the full investigation pipeline."""
    print("\n" + "=" * 60)
    print("STEP 3: Running Investigation Pipeline")
    print("=" * 60)
    print("\nThis will call real LLM models for:")
    print("  1. Behavioural analysis (Qwen 3.5 397B)")
    print("  2. Forensic analysis (Qwen 3.5 397B)")
    print("  3. Attack path reconstruction (Qwen 3.5 397B)")
    print("  4. Skeptic loop (max 2 iterations)")
    print("  5. Verifier gate (code-only)")
    print("\n⏱️  This may take 30-60 seconds...\n")

    try:
        orchestrator = PipelineOrchestrator(
            db_session=db_session,
            case_id=case.id,
            max_skeptic_iterations=2,
        )

        results = await orchestrator.run_investigation()

        print("\n" + "=" * 60)
        print("STEP 4: Pipeline Results")
        print("=" * 60)

        print(f"\n✓ Case ID: {results['case_id']}")
        print(f"✓ Agent runs: {len(results['agent_runs'])}")

        print("\n📊 Findings Summary:")
        for i, run in enumerate(results["agent_runs"], 1):
            print(f"\n  Agent {i}: {run.get('agent', 'unknown')}")
            print(f"    Status: {run.get('status', 'unknown')}")
            findings = run.get("findings", [])
            if findings:
                print(f"    Findings: {len(findings)} items")
                for finding in findings[:3]:  # Show first 3
                    print(f"      - {finding[:100]}")

        print("\n🔍 Verifier Gate Results:")
        print(f"  Verified: {len(results['verified_findings'])}")
        print(f"  Unsupported: {len(results['unsupported_findings'])}")
        print(f"  Contradicted: {len(results['contradicted_findings'])}")

        if results["verified_findings"]:
            print("\n  ✓ Verified findings:")
            for vf in results["verified_findings"][:3]:
                print(f"    - {vf['finding'][:80]}...")
                print(f"      Reason: {vf['reason']}")

        return results

    except Exception as e:  # noqa: BLE001 - e2e script: report and continue
        print(f"\n✗ Pipeline error: {e}")
        import traceback

        traceback.print_exc()
        return None


async def main():
    """Main test runner."""
    print("\n" + "╔" + "=" * 58 + "╗")
    print("║" + " " * 10 + "Real LLM Pipeline Test" + " " * 24 + "║")
    print("╚" + "=" * 58 + "╝")

    # Check API key
    if not settings.adaption_api_key:
        print("\n✗ ADAPTION_API_KEY not configured!")
        print("  Please set it in .env or as environment variable")
        sys.exit(1)

    print("\n✓ API Key: Configured")
    print(f"✓ Base URL: {settings.adaption_base_url}")
    print(f"✓ Default Model: {settings.adaption_model_default}")

    # Test model connectivity
    model_ok = await test_model_connectivity()
    if not model_ok:
        print("\n✗ Model connectivity test failed")
        sys.exit(1)

    # Setup database (in-memory SQLite for testing)
    print("\n" + "=" * 60)
    print("Database Setup")
    print("=" * 60)

    # Use async SQLite for testing
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    AsyncSessionLocal = sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with AsyncSessionLocal() as db_session:
        # Create test case
        case = await create_test_case(db_session)

        # Run investigation
        results = await run_investigation(db_session, case)

        if results:
            print("\n" + "╔" + "=" * 58 + "╗")
            print("║" + " " * 15 + "TEST COMPLETE" + " " * 30 + "║")
            print("╚" + "=" * 58 + "╝")
            print("\n✓ Pipeline executed successfully with real LLM models!")
            print(f"✓ Total findings: {len(results['findings'])}")
            print(f"✓ Verified: {len(results['verified_findings'])}")
            return 0
        else:
            print("\n✗ Pipeline execution failed")
            return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
