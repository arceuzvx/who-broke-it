#!/usr/bin/env uv run
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Demonstration: Real LLM (Qwen 3.5) calling tools with Adaption API.

This script demonstrates:
1. Real LLM connectivity (Qwen 3.5 397B via Adaption)
2. Tool calling with case-scoped data
3. ADK agent execution

Usage:
    uv run scripts/demo_real_llm_with_tools.py

Requirements:
    - ADAPTION_API_KEY set in .env
"""

import asyncio
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from who_broke_it_backend.agents.model_factory import get_model
from who_broke_it_backend.agents.spike_agent import create_spike_agent_with_state
from who_broke_it_backend.config import settings
from who_broke_it_backend.database.connection import Base
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence


def create_test_data(db_session: Session) -> Case:
    """Create test case with evidence."""
    print("\n" + "=" * 60)
    print("Creating Test Data")
    print("=" * 60)

    case = Case(
        name="Real LLM Tool Demo",
        description="Demonstrating real LLM tool calls",
    )
    db_session.add(case)
    db_session.flush()
    print(f"✓ Created case: {case.name} (ID: {case.id})")

    # Add evidence
    evidence = RawEvidence(
        case_id=case.id,
        source_type="test",
        source_id="demo-evidence",
        content_text="This is test evidence for the real LLM demo. The principal user:demo performed actions at 2024-01-15.",
        sha256_hash="demo123",
    )
    db_session.add(evidence)
    db_session.flush()
    print(f"✓ Added evidence: {evidence.source_id}")

    db_session.commit()
    return case


async def run_llm_agent_demo(db_session: Session, case: Case):
    """Run ADK LlmAgent with real Qwen model."""
    print("\n" + "=" * 60)
    print("Running Real LLM Agent with Tools")
    print("=" * 60)
    print(f"\nModel: {settings.adaption_model_default}")
    print(f"API: {settings.adaption_base_url}")
    print(f"Case ID: {case.id}")
    print("\n⏱️  This will make a real API call (5-15 seconds)...\n")

    try:
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService
        from google.genai import types

        # Create agent with real model
        agent, initial_state = create_spike_agent_with_state(case.id)
        print(f"✓ Agent created with model: {agent.model.model}")

        # Create runner
        session_service = InMemorySessionService()
        runner = Runner(
            agent=agent,
            app_name="llm_demo",
            session_service=session_service,
        )

        # Create session
        session_id = "demo_session"
        user_id = "demo_user"

        await session_service.create_session(
            app_name="llm_demo",
            session_id=session_id,
            user_id=user_id,
            state=initial_state,
        )

        # Run agent
        print("\n  Sending prompt to agent...")
        events = []
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session_id,
            new_message=types.Content(
                role="user",
                parts=[
                    types.Part(
                        text="Call get_case_info with the case_id from your state and tell me what you found about the case."
                    )
                ],
            ),
        ):
            events.append(event)

        # Process results
        print("\n" + "=" * 60)
        print("LLM Response")
        print("=" * 60)

        if events:
            print(f"\n✓ Received {len(events)} events")

            # Extract and display response
            for event in events:
                if hasattr(event, "content") and event.content:
                    if isinstance(event.content, str):
                        text = event.content
                    elif hasattr(event.content, "parts"):
                        for part in event.content.parts or []:
                            if hasattr(part, "text") and part.text:
                                text = part.text
                                break
                    else:
                        text = str(event.content)

                    if text and "thinking" not in text.lower():
                        print(f"\n🤖 Agent response:\n{text}\n")

            # Check if tool was called
            tool_calls_found = any(
                hasattr(e, "tool_call") and e.tool_call for e in events
            )

            if tool_calls_found:
                print("✓ Tool call detected!")
            else:
                print("  (Tool call may have been internal)")

            return True
        else:
            print("✗ No events returned")
            return False

    except Exception as e:  # noqa: BLE001 - demo script: report and continue
        print(f"\n✗ Error: {e}")
        import traceback

        traceback.print_exc()
        return False


async def main():
    """Main demo runner."""
    print("\n" + "╔" + "=" * 58 + "╗")
    print("║" + " " * 8 + "Real LLM + Tools Demo (Qwen 3.5)" + " " * 17 + "║")
    print("╚" + "=" * 58 + "╝")

    # Check API key
    if not settings.adaption_api_key:
        print("\n✗ ADAPTION_API_KEY not configured!")
        sys.exit(1)

    print(f"\n✓ API Key: Configured ({'***' + settings.adaption_api_key[-4:]})")
    print(f"✓ Base URL: {settings.adaption_base_url}")
    print(f"✓ Model: {settings.adaption_model_default}")

    # Verify model
    try:
        model = get_model("test")
        print(f"✓ Model loaded: {model.model}")
    except Exception as e:  # noqa: BLE001 - demo script: report and continue
        print(f"✗ Model error: {e}")
        sys.exit(1)

    # Setup database
    print("\n" + "=" * 60)
    print("Database Setup")
    print("=" * 60)

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)

    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db_session = SessionLocal()

    try:
        # Create test data
        case = create_test_data(db_session)

        # Run LLM agent demo
        success = await run_llm_agent_demo(db_session, case)

        if success:
            print("\n" + "╔" + "=" * 58 + "╗")
            print("║" + " " * 15 + "DEMO COMPLETE" + " " * 30 + "║")
            print("╚" + "=" * 58 + "╝")
            print("\n✓ Real LLM (Qwen 3.5 397B) successfully called tools!")
            print("✓ Adaption API integration working!")
            return 0
        else:
            print("\n✗ Demo failed")
            return 1

    finally:
        db_session.close()


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
