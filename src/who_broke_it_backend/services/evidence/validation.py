"""Evidence validation service."""

import json
from typing import Any, ClassVar

from who_broke_it_backend.api.schemas.evidence import EvidenceIngestRequest


class ValidationErrorDetail(Exception):
    """Detailed validation error with field information."""

    def __init__(self, field: str, message: str, value: Any = None):
        self.field = field
        self.message = message
        self.value = value
        super().__init__(f"Validation error in '{field}': {message}")


class EvidenceValidator:
    """
    Validates evidence before ingestion.

    Performs structural validation, format detection, and security checks.
    """

    # Maximum content size: 10MB
    MAX_CONTENT_SIZE: ClassVar[int] = 10 * 1024 * 1024

    # Supported source types
    SUPPORTED_SOURCE_TYPES: ClassVar[set[str]] = {
        "generic_json",
        "aws_cloudtrail",
        "github_audit",
        "log_file",
        "config",
        "network_capture",
        "memory_dump",
        # Domain-specific source types with dedicated normalizers
        # (services/evidence/normalizers.py). Keeping them in the allowlist
        # lets uploads declare their real type instead of masquerading as
        # generic_json, so normalisation uses the source-aware normalizer.
        "email_gateway",
        "endpoint_edr",
        "firewall",
        "ids_suricata",
        "auth_ad",
    }

    @classmethod
    def validate_request(cls, request: EvidenceIngestRequest) -> EvidenceIngestRequest:
        """
        Validate an evidence ingestion request.

        Args:
            request: The ingestion request to validate

        Returns:
            The validated request

        Raises:
            ValidationErrorDetail: If validation fails
        """
        # Validate content size
        if request.content is not None:
            content_size = len(request.content.encode("utf-8"))
            if content_size > cls.MAX_CONTENT_SIZE:
                raise ValidationErrorDetail(
                    field="content",
                    message=f"Content size ({content_size} bytes) exceeds maximum ({cls.MAX_CONTENT_SIZE} bytes)",
                    value=request.content,
                )

        # Validate source type
        if request.source_type not in cls.SUPPORTED_SOURCE_TYPES:
            raise ValidationErrorDetail(
                field="source_type",
                message=f"Unsupported source type '{request.source_type}'. Supported: {', '.join(sorted(cls.SUPPORTED_SOURCE_TYPES))}",
                value=request.source_type,
            )

        # Validate content is not empty if provided
        if request.content is not None and not request.content.strip():
            raise ValidationErrorDetail(
                field="content",
                message="Content cannot be empty or whitespace-only",
                value=request.content,
            )

        # Validate JSON structure for JSON-based source types
        if (
            request.source_type in {"generic_json", "aws_cloudtrail", "github_audit"}
            and request.content is not None
        ):
            try:
                cls._parse_json_content(request.content)
            except json.JSONDecodeError as e:
                raise ValidationErrorDetail(
                    field="content",
                    message=f"Invalid JSON: {e!s}",
                    value=request.content,
                ) from e

        return request

    @classmethod
    def _parse_json_content(cls, content: str) -> Any:
        """
        Parse JSON content safely.

        Accepts a single JSON document or newline-delimited JSON (NDJSON —
        one JSON object per line, a common log-export format, e.g. Suricata
        EVE). NDJSON input is wrapped as a record list so downstream
        normalisation sees an ordinary array of records.

        Args:
            content: JSON or NDJSON string to parse

        Returns:
            Parsed JSON data (object, array, or NDJSON wrapper object)

        Raises:
            json.JSONDecodeError: If content is neither JSON nor NDJSON
        """
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            lines = [line for line in content.splitlines() if line.strip()]
            if len(lines) <= 1:
                raise  # re-raise the single-document error verbatim
            records = []
            for line in lines:
                records.append(json.loads(line))  # raises with line context
            return {"events": records}

    @classmethod
    def detect_format(cls, content: str) -> str | None:
        """
        Detect the format of JSON content.

        Args:
            content: JSON string to analyze

        Returns:
            Detected format: 'aws_cloudtrail', 'github_audit', 'generic_json', or None
        """
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return None

        # Handle both single object and array of objects
        if isinstance(data, list):
            if not data:
                return "generic_json"
            data = data[0]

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
