"""Evidence normalisation service for extracting events and entities."""

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from who_broke_it_backend.models.entity import Entity
from who_broke_it_backend.models.event import Event
from who_broke_it_backend.models.event_entity import EventEntity
from who_broke_it_backend.models.raw_evidence import RawEvidence
from who_broke_it_backend.services.evidence.normalizers import (
    AWSNormalizer,
    GenericJSONNormalizer,
    GitHubNormalizer,
)


class NormalisationStatus:
    """Normalisation status constants."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


class NormalisationError(Exception):
    """Error during evidence normalisation."""

    def __init__(self, message: str, evidence_id: int | None = None):
        self.evidence_id = evidence_id
        super().__init__(message)


class EvidenceNormalisationService:
    """
    Service for normalising raw evidence into structured events and entities.

    Supports multiple source formats:
    - Generic JSON security events
    - AWS CloudTrail events
    - GitHub audit log events
    """

    def __init__(self, db_session: Session):
        """
        Initialize the normalisation service.

        Args:
            db_session: SQLAlchemy database session
        """
        self.db = db_session
        self.normalizers = {
            "aws_cloudtrail": AWSNormalizer(),
            "github_audit": GitHubNormalizer(),
            "generic_json": GenericJSONNormalizer(),
        }

    def normalise(
        self,
        evidence: RawEvidence,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Normalise raw evidence into events and entities.

        Args:
            evidence: RawEvidence record to normalise
            force: If True, re-normalise even if events already exist

        Returns:
            NormalisationResult dict with status, counts and IDs.
            Status is 'complete' if all events created successfully,
            'partial' if some events failed, 'failed' if all failed.

        Raises:
            NormalisationError: If normalisation fails completely
        """
        # Check if already normalised (query to ensure relationship is loaded)
        if not force:
            existing_events = list(
                self.db.execute(
                    select(Event).where(Event.raw_evidence_id == evidence.id)
                ).scalars()
            )

            if existing_events:
                # Already normalised - return existing results (idempotent)
                # Calculate unique entity IDs correctly
                entity_ids = self._get_entity_ids(existing_events)
                return {
                    "status": NormalisationStatus.COMPLETE,
                    "events_created": len(existing_events),
                    "entities_created": len(entity_ids),
                    "event_ids": [e.id for e in existing_events],
                    "entity_ids": entity_ids,
                    "errors": [],
                }

        # Get content
        if evidence.content_text is None:
            raise NormalisationError(
                "Cannot normalise evidence without content",
                evidence_id=evidence.id,
            )

        # Detect format
        content = evidence.content_text
        detected_format = self._detect_format(content)

        # Get appropriate normalizer
        normalizer = self.normalizers.get(
            detected_format, self.normalizers["generic_json"]
        )

        # Parse content
        try:
            parsed_data = json.loads(content)
        except json.JSONDecodeError as e:
            raise NormalisationError(
                f"Invalid JSON in evidence: {e!s}",
                evidence_id=evidence.id,
            ) from e

        # Normalise to events
        events_data = normalizer.normalise_events(parsed_data)

        # Create events and entities
        event_ids = []
        entity_map: dict[str, int] = {}  # Cache to avoid duplicate entities
        errors = []

        for event_data in events_data:
            try:
                event = self._create_event(evidence, event_data)
                event_ids.append(event.id)

                # Create entity relationships
                for entity_data in event_data.get("entities", []):
                    entity_key = self._get_entity_key(entity_data)
                    if entity_key not in entity_map:
                        entity = self._create_or_get_entity(
                            evidence.case_id, entity_data
                        )
                        entity_map[entity_key] = entity.id

                    # Create event-entity relationship
                    self._create_event_entity(
                        event_id=event.id,
                        entity_id=entity_map[entity_key],
                        relationship=entity_data.get("relationship", "related"),
                        confidence=entity_data.get("confidence"),
                    )

            except Exception as e:  # noqa: BLE001 - Normalisation should catch all errors
                errors.append(f"Failed to create event: {e!s}")

        # Determine status based on results
        total_expected = len(events_data)
        if len(event_ids) == 0 and total_expected > 0:
            status = NormalisationStatus.FAILED
        elif len(event_ids) < total_expected or len(errors) > 0:
            status = NormalisationStatus.PARTIAL
        else:
            status = NormalisationStatus.COMPLETE

        return {
            "status": status,
            "events_created": len(event_ids),
            "entities_created": len(entity_map),
            "event_ids": event_ids,
            "entity_ids": list(entity_map.values()),
            "errors": errors,
        }

    def _detect_format(self, content: str) -> str:
        """Detect the format of JSON content."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return "generic_json"

        # Handle both single object and Records array
        if isinstance(data, dict):
            if (
                "Records" in data
                and isinstance(data["Records"], list)
                and data["Records"]
            ):
                # Check first record in Records array
                data = data["Records"][0]
            # else use data as-is
        elif isinstance(data, list):
            if not data:
                return "generic_json"
            data = data[0]
        else:
            return "generic_json"

        if not isinstance(data, dict):
            return "generic_json"

        # AWS CloudTrail detection
        if any(
            key in data
            for key in ["eventVersion", "userIdentity", "eventSource", "eventName"]
        ):
            return "aws_cloudtrail"

        # GitHub audit detection
        if any(key in data for key in ["action", "org", "repo", "user", "created_at"]):
            return "github_audit"

        return "generic_json"

    def _create_event(self, evidence: RawEvidence, event_data: dict[str, Any]) -> Event:
        """Create an event from normalised data."""
        # Parse timestamp
        timestamp_str = event_data.get("timestamp")
        if timestamp_str:
            try:
                # Handle "Z" suffix for UTC (Python 3.11+ handles this, but be explicit)
                timestamp = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))  # noqa: FURB162
            except (ValueError, AttributeError):
                timestamp = datetime.now(UTC)
        else:
            timestamp = datetime.now(UTC)

        event = Event(
            case_id=evidence.case_id,
            raw_evidence_id=evidence.id,
            timestamp=timestamp,
            event_type=event_data.get("event_type", "unknown"),
            summary=event_data.get("summary", ""),
            structured_data=event_data.get("structured_data"),
            confidence=event_data.get("confidence"),
        )

        self.db.add(event)
        self.db.flush()

        return event

    def _create_or_get_entity(
        self,
        case_id: int,
        entity_data: dict[str, Any],
    ) -> Entity:
        """Create a new entity or return existing one."""
        entity_type = entity_data.get("entity_type", "unknown")
        name = entity_data.get("name", "unknown")

        # Check for existing entity
        existing = self.db.execute(
            select(Entity).where(
                Entity.case_id == case_id,
                Entity.entity_type == entity_type,
                Entity.name == name,
            )
        ).scalar_one_or_none()

        if existing:
            return existing

        entity = Entity(
            case_id=case_id,
            entity_type=entity_type,
            name=name,
            attributes=entity_data.get("attributes"),
        )

        self.db.add(entity)
        self.db.flush()

        return entity

    def _create_event_entity(
        self,
        event_id: int,
        entity_id: int,
        relationship: str,
        confidence: float | None = None,
    ) -> EventEntity:
        """Create an event-entity relationship."""
        event_entity = EventEntity(
            event_id=event_id,
            entity_id=entity_id,
            relationship=relationship,
            confidence=confidence,
        )

        self.db.add(event_entity)
        self.db.flush()

        return event_entity

    def _get_entity_key(self, entity_data: dict[str, Any]) -> str:
        """Generate a unique key for an entity."""
        return f"{entity_data.get('entity_type', 'unknown')}:{entity_data.get('name', 'unknown')}"

    def _get_entity_ids(self, events: list[Event]) -> list[int]:
        """Get unique entity IDs from a list of events."""
        entity_ids = set()
        for event in events:
            for event_entity in event.event_entities:
                entity_ids.add(event_entity.entity_id)
        return list(entity_ids)
