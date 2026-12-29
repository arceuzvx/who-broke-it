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
from who_broke_it_backend.models.schema_mapping import SchemaMapping
from who_broke_it_backend.services.evidence.event_taxonomy import canonicalise_event
from who_broke_it_backend.services.evidence.normalizers import (
    AuthADNormalizer,
    AWSNormalizer,
    EmailGatewayNormalizer,
    EndpointEDRNormalizer,
    FirewallNormalizer,
    GenericJSONNormalizer,
    GitHubNormalizer,
    IDSNormalizer,
)
from who_broke_it_backend.services.ingestion.schema_mapper import (
    MappedNormalizer,
    extract_records,
    sanitise_record,
)
from who_broke_it_backend.services.ingestion.schema_mapper import (
    fingerprint as compute_schema_fingerprint,
)
from who_broke_it_backend.services.ingestion.schema_mapper import (
    propose_mapping as propose_schema_mapping,
)


def _parse_evidence_json(content: str) -> Any:
    """Parse evidence content as JSON or newline-delimited JSON (NDJSON).

    Mirrors ``EvidenceValidator._parse_json_content``: a single JSON
    document parses normally; NDJSON (one object per line, e.g. Suricata
    EVE exports) is wrapped as ``{"events": [...]}`` so normalisers see an
    ordinary record array. Deterministic — no content interpretation.
    """
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        lines = [line for line in content.splitlines() if line.strip()]
        if len(lines) <= 1:
            raise  # re-raise the single-document error verbatim
        return {"events": [json.loads(line) for line in lines]}


class NormalisationStatus:
    """Normalisation status constants."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    SCHEMA_MAPPING_REQUIRED = "schema_mapping_required"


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
            "email_gateway": EmailGatewayNormalizer(),
            "endpoint_edr": EndpointEDRNormalizer(),
            "firewall": FirewallNormalizer(),
            "ids": IDSNormalizer(),
            "auth_ad": AuthADNormalizer(),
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
        normalizer_override = None

        # The DECLARED source type is authoritative when a dedicated
        # normalizer exists (email_gateway, endpoint_edr, firewall, ids,
        # auth_ad): content sniffing falls back to generic_json for
        # non-JSON logs, which then fails JSON parsing. ids_suricata is
        # an alias for the ids normalizer.
        source_normalizer = self._normalizer_for_source_type(
            getattr(evidence, "source_type", None)
        )

        # Unknown schema? Consult the schema-mapper layer: reuse an approved
        # mapping if one exists, otherwise propose one (LLM) and ask for
        # approval. Known formats (cloudtrail/github/generic) never hit the LLM.
        if detected_format == "generic_json" and source_normalizer is None:
            try:
                parsed_probe = _parse_evidence_json(content)
            except json.JSONDecodeError:
                parsed_probe = None
            if parsed_probe is not None and extract_records(parsed_probe):
                resolution = self._resolve_schema_mapping(parsed_probe, evidence)
                if isinstance(resolution, dict):
                    return resolution
                normalizer_override = resolution

        # Get appropriate normalizer: mapped (schema-mapper) override first,
        # then the declared source type's normalizer, then content sniffing.
        normalizer = (
            normalizer_override
            or source_normalizer
            or self.normalizers.get(detected_format, self.normalizers["generic_json"])
        )

        # Parse content (JSON document or newline-delimited JSON — see
        # validation._parse_json_content; both paths must agree or an
        # upload that passed validation fails at normalisation).
        try:
            parsed_data = _parse_evidence_json(content)
        except json.JSONDecodeError as e:
            # Non-JSON log formats (CEF/key=value syslog) are handled by
            # their source normalizer as line records — the firewall
            # normalizer parses each line itself. Everything else is a
            # genuine parse failure.
            if isinstance(normalizer, FirewallNormalizer):
                parsed_data = [line for line in content.splitlines() if line.strip()]
            else:
                raise NormalisationError(
                    f"Invalid JSON in evidence: {e!s}",
                    evidence_id=evidence.id,
                ) from e

        # Source normalizers operate on RECORD LISTS. A wrapper document
        # ({"events": [...]}) is one dict to them — it produced a single
        # bogus event (observed live 2026-12-29). Unwrap deterministically;
        # objects without a record array pass through unchanged. The
        # schema-mapped normalizer is excluded: validate_mapping checks
        # records_path against the ORIGINAL document shape.
        if isinstance(parsed_data, dict) and not isinstance(
            normalizer, MappedNormalizer
        ):
            records = extract_records(parsed_data)
            if records:
                parsed_data = records

        # Normalise to events
        try:
            events_data = normalizer.normalise_events(parsed_data)
        except Exception as e:
            raise NormalisationError(
                f"Mapped normalisation failed: {e!s}",
                evidence_id=evidence.id,
            ) from e

        # Canonical event-type taxonomy: source-specific types become the
        # vocabulary the correlation rules match against; the raw type is
        # preserved in structured_data["raw_event_type"]. Deterministic.
        events_data = [canonicalise_event(event) for event in events_data]

        # Ground-truth label stripping at the single pipeline choke point:
        # EVERY normalizer (source-specific or mapped) embeds the raw record
        # in structured_data, so sanitising only inside apply_mapping missed
        # them (observed live 2026-12-29: 653 events carried labels). Raw
        # evidence stays immutable; only the derived view is cleaned.
        for event_data in events_data:
            record = event_data.get("structured_data")
            if isinstance(record, dict):
                event_data["structured_data"] = sanitise_record(record)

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

    def _resolve_schema_mapping(
        self, parsed_data: Any, evidence: RawEvidence
    ) -> MappedNormalizer | dict[str, Any]:
        """Resolve the schema-mapping path for an unknown-format evidence.

        Returns a MappedNormalizer when an approved mapping exists, otherwise a
        ``schema_mapping_required`` response dict (with a fresh proposal when
        the LLM is configured). Known formats never reach this method.
        """
        fp = compute_schema_fingerprint(parsed_data)
        approved = (
            self.db.execute(
                select(SchemaMapping)
                .where(
                    SchemaMapping.schema_fingerprint == fp,
                    SchemaMapping.status == "approved",
                )
                .order_by(SchemaMapping.id.desc())
            )
            .scalars()
            .first()
        )
        if approved is not None:
            return MappedNormalizer(approved.mapping_json)

        # Any existing valid proposal for this fingerprint? Reuse it — do not
        # re-call the LLM for the same schema.
        existing = (
            self.db.execute(
                select(SchemaMapping)
                .where(
                    SchemaMapping.schema_fingerprint == fp,
                    SchemaMapping.status == "proposed",
                )
                .order_by(SchemaMapping.id.desc())
            )
            .scalars()
            .first()
        )
        if existing is not None and not (existing.validation_errors or []):
            return self._mapping_required_response(existing, evidence.id)

        proposal = propose_schema_mapping(
            parsed_data, source_type_hint=evidence.source_type
        )
        row = SchemaMapping(
            schema_fingerprint=proposal["schema_fingerprint"],
            source_type_hint=proposal.get("source_type_hint"),
            mapping_json=proposal["mapping"],
            sample_digest=proposal["sample_digest"],
            validation_errors=proposal["validation_errors"],
            model_name=proposal.get("model_name"),
            status="proposed",
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return self._mapping_required_response(row, evidence.id)

    def _mapping_required_response(
        self, row: SchemaMapping, evidence_id: int
    ) -> dict[str, Any]:
        """Response payload asking the human to approve the proposed mapping."""
        return {
            "status": NormalisationStatus.SCHEMA_MAPPING_REQUIRED,
            "schema_mapping_id": row.id,
            "schema_fingerprint": row.schema_fingerprint,
            "evidence_id": evidence_id,
            "proposal": row.mapping_json,
            "validation_errors": row.validation_errors or [],
            "message": (
                "Unknown data schema. Review the proposed schema mapping and "
                "POST /schema-mappings/{id}/approve, then re-run normalisation."
            ),
        }

    def _normalizer_for_source_type(self, source_type: str | None):
        """Map a declared source type to its dedicated normalizer, if any.

        Deterministic: the source_type recorded at ingestion selects the
        normalizer; content sniffing is only the fallback.
        """
        if not source_type:
            return None
        aliases = {"ids_suricata": "ids"}
        return self.normalizers.get(aliases.get(source_type, source_type))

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

        # Email gateway detection
        if any(
            key in data
            for key in ["sender", "recipient", "subject", "attachment", "verdict"]
        ):
            return "email_gateway"

        # Endpoint/EDR detection
        if any(
            key in data
            for key in ["process_name", "process_path", "hostname", "event_subtype"]
        ):
            return "endpoint_edr"

        # IDS detection (Suricata EVE)
        if any(key in data for key in ["event_type", "alert", "dest_ip", "src_ip"]):
            if data.get("event_type") == "alert" or "alert" in data:
                return "ids"

        # Auth/AD detection
        if any(
            key in data
            for key in ["event_id", "logon_type", "target_user", "logon_type"]
        ):
            # Windows Event ID check
            event_id = data.get("event_id")
            if event_id:
                try:
                    eid = int(event_id)
                    if 4600 <= eid <= 4999:  # Windows Security log range
                        return "auth_ad"
                except (ValueError, TypeError):
                    pass
            return "auth_ad"

        # Firewall detection (CEF or key=value parsed to JSON)
        if any(
            key in data
            for key in ["src", "dst", "device_vendor", "device_product", "action"]
        ):
            return "firewall"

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

        # Get source category from event data or evidence source_type
        source_category = event_data.get("source_category")
        if not source_category:
            # Map evidence source_type to source_category
            source_type = evidence.source_type or ""
            source_category = self._map_source_type_to_category(source_type)

        event = Event(
            case_id=evidence.case_id,
            raw_evidence_id=evidence.id,
            timestamp=timestamp,
            event_type=event_data.get("event_type", "unknown"),
            summary=event_data.get("summary", ""),
            structured_data=event_data.get("structured_data"),
            confidence=event_data.get("confidence"),
            source_category=source_category,
        )

        self.db.add(event)
        self.db.flush()

        return event

    def _map_source_type_to_category(self, source_type: str) -> str:
        """Map evidence source_type to source_category.

        Args:
            source_type: Evidence source type string

        Returns:
            Source category string
        """
        source_type_lower = source_type.lower() if source_type else ""

        if any(
            kw in source_type_lower
            for kw in ["email", "smtp", "mimecast", "proofpoint"]
        ):
            return "email"
        if any(
            kw in source_type_lower
            for kw in ["endpoint", "edr", "crowdstrike", "defender"]
        ):
            return "endpoint"
        if any(
            kw in source_type_lower for kw in ["firewall", "palo", "fortinet", "asa"]
        ):
            return "firewall"
        if any(kw in source_type_lower for kw in ["ids", "ips", "suricata", "snort"]):
            return "ids"
        if any(kw in source_type_lower for kw in ["auth", "ad", "okta", "azure"]):
            return "auth"
        if any(
            kw in source_type_lower
            for kw in ["cloud", "aws", "cloudtrail", "gcp", "azure"]
        ):
            return "cloud"
        if any(kw in source_type_lower for kw in ["app", "application", "github"]):
            return "application"

        return "unknown"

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
