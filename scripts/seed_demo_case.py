#!/usr/bin/env uv run
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Seed the demo breach case into the database.

Run this when DEMO_MODE=1 to pre-populate the demo case.
Deterministic, synthetic data — clearly labelled as such.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from who_broke_it_backend.database.session import create_async_engine, get_async_session_factory
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.evidence.normalisation import (
    EvidenceNormalisationService,
)


async def seed_demo_case(database_url: str):
    """Seed the synthetic breach case."""
    engine = create_async_engine(database_url)
    factory = get_async_session_factory(engine)

    async with factory() as session:
        # Create the demo case
        case = Case(
            name="Demo: Phishing -> C2 -> Lateral Movement (Synthetic)",
            description="Synthetic breach scenario for demo purposes. NOT real data.",
            owner_id="demo-user",  # Demo user ID
        )
        session.add(case)
        await session.flush()

        # Load the breach case files
        breach_dir = Path(__file__).parent.parent / "docs" / "demo" / "breach_case"
        if not breach_dir.exists():
            print(f"ERROR: Breach case directory not found: {breach_dir}")
            print("Run: python scripts/make_breach_case.py first")
            return False

        # Read each source file and create raw evidence
        source_files = list(breach_dir.glob("*.json")) + list(breach_dir.glob("*.log"))
        if not source_files:
            print(f"ERROR: No source files found in {breach_dir}")
            return False

        normalisation = EvidenceNormalisationService(session)

        for source_file in source_files:
            content = source_file.read_text()
            sha256_hash = hashlib.sha256(content.encode()).hexdigest()

            # Check if already exists
            from sqlalchemy import select

            existing = await session.execute(
                select(RawEvidence).where(
                    RawEvidence.case_id == case.id,
                    RawEvidence.sha256_hash == sha256_hash,
                )
            )
            if existing.scalar_one_or_none():
                print(f"Skipping {source_file.name} (already exists)")
                continue

            evidence = RawEvidence(
                case_id=case.id,
                source_type="file",
                source_id=source_file.name,
                content_text=content,
                sha256_hash=sha256_hash,
                is_immutable=True,
            )
            session.add(evidence)

        await session.commit()

        # Normalise all evidence
        print(f"Normalising {len(source_files)} source files...")
        for source_file in source_files:
            content = source_file.read_text()
            sha256_hash = hashlib.sha256(content.encode()).hexdigest()

            # Find the evidence
            from sqlalchemy import select

            result = await session.execute(
                select(RawEvidence).where(
                    RawEvidence.case_id == case.id,
                    RawEvidence.sha256_hash == sha256_hash,
                )
            )
            evidence = result.scalar_one_or_none()
            if evidence:
                normalisation.normalise_evidence(evidence)

        await session.commit()

        print(f"✓ Demo case seeded: {case.name}")
        print(f"  Case ID: {case.id}")
        print(f"  Owner: {case.owner_id}")
        print(f"  Source files: {len(source_files)}")
        return True


def main():
    import asyncio
    import os

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("ERROR: DATABASE_URL not set")
        sys.exit(1)

    success = asyncio.run(seed_demo_case(database_url))
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
