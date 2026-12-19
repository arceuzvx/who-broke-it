"""Source-specific normalizers for different evidence formats."""

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any


class BaseNormalizer(ABC):
    """Abstract base class for evidence normalizers."""

    @abstractmethod
    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """
        Normalise source-specific data into generic events.

        Args:
            data: Parsed source data (dict or list)

        Returns:
            List of normalised event dictionaries
        """

    @abstractmethod
    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """
        Extract entities from source-specific data.

        Args:
            data: Parsed source data (dict or list)

        Returns:
            List of entity dictionaries
        """


class GenericJSONNormalizer(BaseNormalizer):
    """Normalizer for generic JSON security events."""

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise generic JSON events."""
        # Handle both single object and array
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for item in data:
            if not isinstance(item, dict):
                continue

            # Extract common fields
            timestamp = self._extract_timestamp(item)
            event_type = item.get("event_type", item.get("type", "unknown"))
            summary = item.get(
                "summary", item.get("message", item.get("description", ""))
            )

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": item,
                    "confidence": item.get("confidence"),
                    "entities": self._extract_generic_entities(item),
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from generic JSON."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for item in data:
            if not isinstance(item, dict):
                continue
            entities.extend(self._extract_generic_entities(item))

        return entities

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from generic JSON."""
        # Try common timestamp field names
        for field in ["timestamp", "time", "created_at", "datetime", "date"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _extract_generic_entities(self, item: dict) -> list[dict[str, Any]]:
        """Extract entities from a generic JSON object."""
        entities = []

        # Common entity patterns
        if "user" in item:
            entities.append(
                {
                    "entity_type": "user",
                    "name": str(item["user"]),
                    "relationship": "actor",
                }
            )

        if "username" in item:
            entities.append(
                {
                    "entity_type": "user",
                    "name": str(item["username"]),
                    "relationship": "actor",
                }
            )

        if "ip" in item or "ip_address" in item:
            ip = item.get("ip") or item.get("ip_address")
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(ip),
                    "relationship": "related",
                }
            )

        if "host" in item or "hostname" in item:
            host = item.get("host") or item.get("hostname")
            entities.append(
                {
                    "entity_type": "host",
                    "name": str(host),
                    "relationship": "related",
                }
            )

        if "resource" in item:
            entities.append(
                {
                    "entity_type": "resource",
                    "name": str(item["resource"]),
                    "relationship": "target",
                }
            )

        return entities


class AWSNormalizer(BaseNormalizer):
    """Normalizer for AWS CloudTrail events."""

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise AWS CloudTrail events."""
        # Handle both single object and Records array
        if isinstance(data, dict):
            if "Records" in data:
                records = data["Records"]
            else:
                records = [data]
        elif isinstance(data, list):
            records = data
        else:
            return []

        events = []
        for record in records:
            if not isinstance(record, dict):
                continue

            # Extract CloudTrail fields
            event_time = record.get("eventTime", datetime.now(UTC).isoformat())
            event_name = record.get("eventName", "UnknownEvent")
            event_source = record.get("eventSource", "unknown")

            # Build summary
            user_identity = record.get("userIdentity", {})
            user_name = user_identity.get(
                "userName", user_identity.get("accessKeyId", "unknown")
            )
            summary = f"{user_name} performed {event_name} on {event_source}"

            # Extract entities
            entities = self._extract_aws_entities(record)

            events.append(
                {
                    "timestamp": event_time,
                    "event_type": f"aws:{event_name}",
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 1.0,  # CloudTrail events are authoritative
                    "entities": entities,
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from AWS CloudTrail events."""
        if isinstance(data, dict):
            if "Records" in data:
                data = data["Records"]
            else:
                data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_aws_entities(record))

        return entities

    def _extract_aws_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from a CloudTrail record."""
        entities = []

        # User identity
        user_identity = record.get("userIdentity", {})
        if user_identity:
            user_name = user_identity.get("userName") or user_identity.get(
                "accessKeyId"
            )
            if user_name:
                entities.append(
                    {
                        "entity_type": "user",
                        "name": str(user_name),
                        "relationship": "actor",
                        "attributes": {
                            "type": user_identity.get("type"),
                            "principal_id": user_identity.get("principalId"),
                            "arn": user_identity.get("arn"),
                        },
                    }
                )

        # Source IP
        source_ip = record.get("sourceIPAddress")
        if source_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(source_ip),
                    "relationship": "related",
                }
            )

        # Resource ARN
        resources = record.get("resources", [])
        for resource in resources:
            if isinstance(resource, dict) and "ARN" in resource:
                entities.append(
                    {
                        "entity_type": "aws_resource",
                        "name": resource["ARN"],
                        "relationship": "target",
                        "attributes": {
                            "type": resource.get("type"),
                            "region": resource.get("region"),
                        },
                    }
                )

        # Request parameters (may contain additional entities)
        request_params = record.get("requestParameters", {})
        if isinstance(request_params, dict):
            if "roleName" in request_params:
                entities.append(
                    {
                        "entity_type": "aws_role",
                        "name": str(request_params["roleName"]),
                        "relationship": "target",
                    }
                )
            if "policyName" in request_params:
                entities.append(
                    {
                        "entity_type": "aws_policy",
                        "name": str(request_params["policyName"]),
                        "relationship": "target",
                    }
                )

        return entities


class GitHubNormalizer(BaseNormalizer):
    """Normalizer for GitHub audit log events."""

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise GitHub audit log events."""
        # Handle both single object and array
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                continue

            # Extract GitHub fields
            created_at = record.get("created_at", datetime.now(UTC).isoformat())
            action = record.get("action", "unknown")
            org = record.get("org")
            repo = record.get("repo")

            # Build summary
            user = record.get("user", "unknown")
            summary = f"User {user} performed {action}"
            if org:
                summary += f" in org {org}"
            if repo:
                summary += f" on repo {repo}"

            # Extract entities
            entities = self._extract_github_entities(record)

            events.append(
                {
                    "timestamp": created_at,
                    "event_type": f"github:{action}",
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 1.0,  # Audit log events are authoritative
                    "entities": entities,
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from GitHub audit log events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_github_entities(record))

        return entities

    def _extract_github_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from a GitHub audit record."""
        entities = []

        # User
        user = record.get("user")
        if user:
            entities.append(
                {
                    "entity_type": "user",
                    "name": str(user),
                    "relationship": "actor",
                }
            )

        # Organization
        org = record.get("org")
        if org:
            entities.append(
                {
                    "entity_type": "github_org",
                    "name": str(org),
                    "relationship": "related",
                }
            )

        # Repository
        repo = record.get("repo")
        if repo:
            entities.append(
                {
                    "entity_type": "github_repo",
                    "name": str(repo),
                    "relationship": "target",
                }
            )

        # Workflow (if present)
        workflow = record.get("workflow")
        if workflow:
            entities.append(
                {
                    "entity_type": "github_workflow",
                    "name": str(workflow),
                    "relationship": "related",
                }
            )

        return entities
