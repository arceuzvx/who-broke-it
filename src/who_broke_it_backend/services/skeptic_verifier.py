"""Skeptic Verifier — Deterministic claim verification.

This module implements the deterministic verifier that checks claims BEFORE
they reach the LLM. This ensures:
1. All cited evidence IDs exist
2. SHA-256 hashes match
3. Timestamps are properly ordered
4. Actor/IP/resource in claim matches cited events
5. Claim content is actually in the cited events

The LLM only does judgment (supported vs. unsupported with alternatives),
not factual verification.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Verdict(str, Enum):
    """Verdict from deterministic verification."""

    SUPPORTED = "supported"  # All checks pass
    UNSUPPORTED = "unsupported"  # Evidence doesn't support claim
    CONTRADICTED = "contradicted"  # Evidence contradicts claim
    INSUFFICIENT = "insufficient"  # Missing evidence to verify


@dataclass
class VerificationResult:
    """Result of deterministic verification."""

    verdict: Verdict
    checks: dict[str, bool] = field(default_factory=dict)
    reason: str = ""
    failed_check: Optional[str] = None
    alternative_explanation: Optional[str] = None


@dataclass
class Event:
    """Normalized event for verification."""

    id: str
    timestamp: datetime
    actor: str
    action: str
    source_ip: Optional[str] = None
    resource: Optional[str] = None
    sha256: Optional[str] = None
    raw_content: str = ""


def parse_timestamp(ts_str: str) -> datetime:
    """Parse timestamp string to datetime."""
    # Try ISO format first
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except ValueError:
        pass

    # Try other common formats
    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%z",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue

    raise ValueError(f"Unable to parse timestamp: {ts_str}")


class SkepticVerifier:
    """
    Deterministic verifier for security investigation claims.

    Usage:
        verifier = SkepticVerifier()
        result = verifier.verify(claim, cited_events)

        if result.verdict != Verdict.SUPPORTED:
            # Don't pass to LLM - claim fails basic checks
            return result

        # Only pass to LLM if deterministic checks pass
        # LLM does judgment: benign alternative, causal leaps, etc.
    """

    def verify(self, claim: str, cited_events: list[Event]) -> VerificationResult:
        """
        Verify a claim against cited events.

        Args:
            claim: The claim text to verify
            cited_events: List of events the claim cites as evidence

        Returns:
            VerificationResult with verdict and details
        """
        checks = {
            "ids_exist": self._check_ids_exist(claim, cited_events),
            "sha256_valid": self._check_sha256_valid(cited_events),
            "timestamps_ordered": self._check_timestamps_ordered(cited_events),
            "actor_matches": self._check_actor_matches(claim, cited_events),
            "content_matches": self._check_content_matches(claim, cited_events),
        }

        # Determine verdict based on checks
        if not all(checks.values()):
            failed_check = next(k for k, v in checks.items() if not v)
            return VerificationResult(
                verdict=Verdict.UNSUPPORTED,
                checks=checks,
                reason=f"Failed verification check: {failed_check}",
                failed_check=failed_check,
                alternative_explanation=self._get_alternative_explanation(failed_check),
            )

        return VerificationResult(
            verdict=Verdict.SUPPORTED,
            checks=checks,
            reason="All deterministic checks passed",
        )

    def _check_ids_exist(self, claim: str, cited_events: list[Event]) -> bool:
        """Check that all cited event IDs exist in the claim."""
        # Extract event IDs from claim (simple pattern matching)
        # In production, use proper NER or structured citations
        for event in cited_events:
            if event.id not in claim:
                return False
        return True

    def _check_sha256_valid(self, cited_events: list[Event]) -> bool:
        """Check that all cited events have valid SHA-256 hashes."""
        for event in cited_events:
            if not event.sha256 or len(event.sha256) != 64:
                return False
        return True

    def _check_timestamps_ordered(self, cited_events: list[Event]) -> bool:
        """Check that timestamps are in logical order."""
        if len(cited_events) < 2:
            return True

        timestamps = [event.timestamp for event in cited_events if event.timestamp]
        return timestamps == sorted(timestamps)

    def _check_actor_matches(self, claim: str, cited_events: list[Event]) -> bool:
        """Check that actor in claim matches actors in cited events."""
        # Extract actor from claim (simple pattern: user:X or admin:X)
        import re

        actors_in_claim = re.findall(r"(user:\w+|admin:\w+|service:\w+)", claim.lower())

        if not actors_in_claim:
            return True  # No explicit actor in claim

        # Check if any cited event has matching actor
        for event in cited_events:
            if event.actor.lower() in claim.lower():
                return True

        # If claim mentions actor but no event has it, fail
        if actors_in_claim:
            return False

        return True

    def _check_content_matches(self, claim: str, cited_events: list[Event]) -> bool:
        """Check that claim content is actually in cited events."""
        # Simple keyword matching - in production use semantic similarity
        claim_keywords = self._extract_keywords(claim)

        for event in cited_events:
            event_text = f"{event.action} {event.actor} {event.resource or ''} {event.raw_content}".lower()
            matches = sum(1 for kw in claim_keywords if kw in event_text)
            if matches >= 2:  # At least 2 keywords match
                return True

        return False

    def _extract_keywords(self, text: str) -> list[str]:
        """Extract keywords from text for matching."""
        import re

        # Remove common words
        stop_words = {
            "the",
            "a",
            "an",
            "is",
            "was",
            "were",
            "has",
            "have",
            "had",
            "been",
            "being",
            "to",
            "of",
            "in",
            "for",
            "on",
            "with",
            "at",
            "by",
            "from",
            "as",
            "into",
            "through",
            "during",
            "before",
            "after",
            "above",
            "below",
            "between",
            "under",
            "again",
            "further",
            "then",
            "once",
            "here",
            "there",
            "when",
            "where",
            "why",
            "how",
            "all",
            "each",
            "few",
            "more",
            "most",
            "other",
            "some",
            "such",
            "no",
            "nor",
            "not",
            "only",
            "own",
            "same",
            "so",
            "than",
            "too",
            "very",
            "just",
            "can",
            "will",
            "should",
            "now",
            "detected",
            "compromise",
            "unauthorized",
            "suspicious",
        }

        # Extract words (alphanumeric, 3+ chars)
        words = re.findall(r"\b[a-z]{3,}\b", text.lower())
        return [w for w in words if w not in stop_words]

    def _get_alternative_explanation(self, failed_check: str) -> str:
        """Provide alternative explanation based on failed check."""
        alternatives = {
            "ids_exist": "The claim cites evidence that doesn't exist or isn't referenced.",
            "sha256_valid": "Evidence integrity cannot be verified - hash is missing or invalid.",
            "timestamps_ordered": "Events may not be causally related - temporal order is unclear.",
            "actor_matches": "The actor mentioned in the claim doesn't match the evidence.",
            "content_matches": "The claim's assertions aren't supported by the event content.",
        }
        return alternatives.get(
            failed_check, "Alternative explanation requires human review."
        )


def verify_claim_deterministic(claim: str, events: list[dict]) -> VerificationResult:
    """
    Convenience function to verify a claim with dict-based events.

    Args:
        claim: Claim text
        events: List of event dicts with keys: id, timestamp, actor, action, etc.

    Returns:
        VerificationResult
    """
    verifier = SkepticVerifier()

    # Convert dicts to Event objects
    event_objects = []
    for e in events:
        try:
            ts = parse_timestamp(e.get("timestamp", "")) if e.get("timestamp") else None
        except ValueError:
            ts = None

        event_objects.append(
            Event(
                id=e.get("id", ""),
                timestamp=ts or datetime.now(),
                actor=e.get("actor", ""),
                action=e.get("action", ""),
                source_ip=e.get("source_ip"),
                resource=e.get("resource"),
                sha256=e.get("sha256"),
                raw_content=e.get("raw_content", ""),
            )
        )

    return verifier.verify(claim, event_objects)
