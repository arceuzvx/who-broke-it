"""Source-specific normalizers for different evidence formats.

Deterministic normalisers (hard rule 2): no LLM calls, no network.
Each normaliser extracts structured events and entities from its source format.
"""

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any


class BaseNormalizer(ABC):
    """Base class for source-specific normalizers."""

    @abstractmethod
    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise source data into canonical events."""

    @abstractmethod
    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from source data."""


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


class EmailGatewayNormalizer(BaseNormalizer):
    """Normalizer for email gateway/security appliance logs (JSON format).

    Handles formats from: Proofpoint, Mimecast, Cisco ESA, Microsoft Defender for Office 365.
    """

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise email gateway events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                continue

            timestamp = self._extract_timestamp(record)
            event_type = self._determine_event_type(record)
            summary = self._build_summary(record)
            entities = self._extract_email_entities(record)

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 1.0,
                    "entities": entities,
                    "source_category": "email",
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from email gateway events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_email_entities(record))
        return entities

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from email event."""
        for field in ["timestamp", "time", "received_time", "created_at", "date"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _determine_event_type(self, record: dict) -> str:
        """Determine canonical event type from email record."""
        action = str(record.get("action", "")).lower()
        verdict = str(record.get("verdict", "")).lower()
        event_type_field = str(record.get("event_type", "")).lower()

        # Check for phishing/malware
        if any(
            kw in event_type_field for kw in ["phish", "malware", "virus", "threat"]
        ):
            return "phishing_detected"
        if verdict in ["malicious", "threat", "phishing", "malware"]:
            return "phishing_detected"

        # Check for spam
        if verdict in ["spam", "bulk", "high_spam"]:
            return "spam_detected"

        # Check for attachment events - check event_type field first
        if event_type_field == "attachment_opened":
            return "attachment_opened"
        if "attachment" in event_type_field or "attach" in action:
            if any(kw in action for kw in ["open", "download", "access"]):
                return "attachment_opened"
            return "email_received"

        # Check for link clicks
        if any(kw in event_type_field for kw in ["click", "url", "rewrite"]):
            return "link_clicked"

        # Default to email_received for delivered messages
        if action in ["delivered", "received", "allow"]:
            return "email_received"

        return "email_received"

    def _build_summary(self, record: dict) -> str:
        """Build human-readable summary."""
        sender = record.get("sender", record.get("from", "unknown"))
        recipient = record.get("recipient", record.get("to", "unknown"))
        subject = record.get("subject", "")
        action = record.get("action", "processed")
        verdict = record.get("verdict", "")

        summary = f"Email from {sender} to {recipient}"
        if subject:
            summary += f' subject="{subject[:50]}"'
        summary += f" - {action}"
        if verdict:
            summary += f" (verdict: {verdict})"
        return summary

    def _extract_email_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from email record."""
        entities = []

        # Sender
        sender = record.get("sender") or record.get("from")
        if sender:
            entities.append(
                {
                    "entity_type": "email_address",
                    "name": str(sender),
                    "relationship": "actor",
                }
            )

        # Recipient
        recipient = record.get("recipient") or record.get("to")
        if recipient:
            entities.append(
                {
                    "entity_type": "email_address",
                    "name": str(recipient),
                    "relationship": "target",
                }
            )

        # Source IP
        source_ip = record.get("source_ip") or record.get("connecting_ip")
        if source_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(source_ip),
                    "relationship": "related",
                }
            )

        # Attachment info
        attachment = record.get("attachment")
        if isinstance(attachment, dict):
            filename = attachment.get("filename")
            if filename:
                entities.append(
                    {
                        "entity_type": "file",
                        "name": str(filename),
                        "relationship": "related",
                    }
                )
            sha256 = attachment.get("sha256")
            if sha256:
                entities.append(
                    {
                        "entity_type": "file_hash",
                        "name": str(sha256),
                        "relationship": "related",
                    }
                )

        # URL info
        url = record.get("url") or record.get("link")
        if url:
            entities.append(
                {"entity_type": "url", "name": str(url), "relationship": "related"}
            )

        return entities


class EndpointEDRNormalizer(BaseNormalizer):
    """Normalizer for Endpoint Detection and Response (EDR) logs (JSON format).

    Handles formats from: CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne, Carbon Black.
    """

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise EDR events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                continue

            timestamp = self._extract_timestamp(record)
            event_type = self._determine_event_type(record)
            summary = self._build_summary(record)
            entities = self._extract_endpoint_entities(record)

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 1.0,
                    "entities": entities,
                    "source_category": "endpoint",
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from EDR events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_endpoint_entities(record))
        return entities

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from EDR event."""
        for field in ["timestamp", "time", "event_time", "created_at", "@timestamp"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _determine_event_type(self, record: dict) -> str:
        """Determine canonical event type from EDR record."""
        event_type = str(record.get("event_type", "")).lower()
        event_subtype = str(record.get("event_subtype", "")).lower()
        action = str(record.get("action", "")).lower()
        severity = str(record.get("severity", "")).lower()

        # Process events
        if any(kw in event_type for kw in ["process", "exec"]):
            if any(kw in action for kw in ["start", "create", "launch", "exec"]):
                return "process_start"
            if any(kw in action for kw in ["end", "stop", "terminat"]):
                return "process_termination"
            if "inject" in action or "inject" in event_subtype:
                return "process_injection"

        # File events
        if any(kw in event_type for kw in ["file", "document"]):
            if any(kw in action for kw in ["create", "write", "new"]):
                return "file_created"
            if any(kw in action for kw in ["modif", "update", "change"]):
                return "file_modified"
            if any(kw in action for kw in ["delet", "remov"]):
                return "file_deleted"
            return "file_accessed"

        # Registry events (Windows)
        if any(kw in event_type for kw in ["registry", "reg"]):
            return "registry_change"

        # Service events
        if any(kw in event_type for kw in ["service", "daemon"]):
            if any(kw in action for kw in ["start", "begin"]):
                return "service_started"
            if any(kw in action for kw in ["stop", "end"]):
                return "service_stopped"
            return "service_started"

        # Scheduled task events
        if any(kw in event_type for kw in ["scheduled", "task", "cron"]):
            if any(kw in action for kw in ["create", "new"]):
                return "scheduled_task_created"
            return "scheduled_task_executed"

        # Malware/threat detection
        if any(kw in event_type for kw in ["malware", "threat", "detection", "virus"]):
            return "malware_detected"

        # Default based on severity
        if severity in ["critical", "high"]:
            return "ids_alert"

        return event_type if event_type else "unknown"

    def _build_summary(self, record: dict) -> str:
        """Build human-readable summary.

        Handles both flat and nested record shapes: the demo EDR feed nests
        process/host data (``process.name``, ``host.hostname``), which the
        flat-field lookups missed, degrading summaries to bare event types
        and starving the plain-language attack narrative.
        """
        event_type = record.get("event_type", "event")
        process_block = record.get("process")
        process_block = process_block if isinstance(process_block, dict) else {}
        host_block = record.get("host")
        host_block = host_block if isinstance(host_block, dict) else {}

        process = (
            record.get("process_name")
            or record.get("image")
            or process_block.get("name")
            or ""
        )
        user = (
            record.get("user")
            or record.get("username")
            or process_block.get("user")
            or ""
        )
        hostname = (
            record.get("hostname")
            or record.get("computer")
            or host_block.get("hostname")
            or ""
        )
        path = (
            record.get("file_path")
            or record.get("path")
            or process_block.get("path")
            or ""
        )
        cmdline = process_block.get("cmdline") or record.get("cmdline") or ""
        network = record.get("network")
        network = network if isinstance(network, dict) else {}

        summary = f"{event_type}"
        if process:
            summary += f": {process}"
        if user:
            summary += f" by {user}"
        if hostname:
            summary += f" on {hostname}"
        if path:
            summary += f" ({path})"
        if network.get("remote_ip"):
            summary += f" -> {network['remote_ip']}:{network.get('remote_port', '?')}"
        if cmdline and not path:
            summary += f" [{str(cmdline)[:80]}]"
        return summary

    def _extract_endpoint_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from EDR record."""
        entities = []

        # User (flat field or nested inside the process block)
        user = (
            record.get("user")
            or record.get("username")
            or (
                record["process"].get("user")
                if isinstance(record.get("process"), dict)
                else None
            )
        )
        if user:
            entities.append(
                {"entity_type": "user", "name": str(user), "relationship": "actor"}
            )

        # Hostname (flat or nested host block)
        hostname = (
            record.get("hostname")
            or record.get("computer")
            or (
                record["host"].get("hostname")
                if isinstance(record.get("host"), dict)
                else None
            )
        )
        if hostname:
            entities.append(
                {
                    "entity_type": "host",
                    "name": str(hostname),
                    "relationship": "related",
                }
            )

        # Process (flat or nested process block)
        process_block = (
            record["process"] if isinstance(record.get("process"), dict) else {}
        )
        process_name = (
            record.get("process_name")
            or record.get("image")
            or process_block.get("name")
        )
        if process_name:
            entities.append(
                {
                    "entity_type": "process",
                    "name": str(process_name),
                    "relationship": "actor",
                }
            )

        # Process path
        process_path = record.get("process_path") or record.get("image_path")
        if process_path and process_path != process_name:
            entities.append(
                {
                    "entity_type": "file",
                    "name": str(process_path),
                    "relationship": "related",
                }
            )

        # File path
        file_path = record.get("file_path") or record.get("path")
        if file_path:
            entities.append(
                {
                    "entity_type": "file",
                    "name": str(file_path),
                    "relationship": "target",
                }
            )

        # Parent process
        parent_process = record.get("parent_process_name") or record.get("parent_image")
        if parent_process:
            entities.append(
                {
                    "entity_type": "process",
                    "name": str(parent_process),
                    "relationship": "related",
                }
            )

        # Command line
        cmd_line = record.get("command_line")
        if cmd_line:
            entities.append(
                {
                    "entity_type": "command",
                    "name": str(cmd_line)[:200],
                    "relationship": "related",
                }
            )

        return entities


class FirewallNormalizer(BaseNormalizer):
    """Normalizer for firewall logs (CEF or key=value syslog format).

    Handles formats from: Palo Alto, Fortinet, Cisco ASA, Check Point.
    """

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise firewall events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                # Try to parse CEF or key=value format
                if isinstance(record, str):
                    record = self._parse_syslog(record)
                    if not record:
                        continue
                else:
                    continue

            timestamp = self._extract_timestamp(record)
            event_type = self._determine_event_type(record)
            summary = self._build_summary(record)
            entities = self._extract_firewall_entities(record)

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 0.9,
                    "entities": entities,
                    "source_category": "firewall",
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from firewall events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict) and isinstance(record, str):
                record = self._parse_syslog(record)
                if not record:
                    continue
            entities.extend(self._extract_firewall_entities(record))
        return entities

    def _parse_syslog(self, line: str) -> dict[str, Any] | None:
        """Parse CEF or key=value syslog format."""
        result: dict[str, Any] = {}

        # Try CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        # Example: CEF:0|SecurityVendor|SecurityProduct|1.0|100|Attack Detected|5|src=1.1.1.1 dst=2.2.2.2
        # After split: parts[0]="CEF:0", parts[1]=Vendor, parts[2]=Product, parts[3]=Version, parts[4]=SigID, parts[5]=Name, parts[6]=Severity, parts[7]=Extension
        if line.startswith("CEF:"):
            parts = line.split("|")
            if len(parts) >= 8:
                # parts[0] = "CEF:Version"
                # parts[1] = Device Vendor
                # parts[2] = Device Product
                # parts[3] = Device Version
                # parts[4] = Signature ID
                # parts[5] = Name
                # parts[6] = Severity
                # parts[7:] = Extension (key=value pairs, may contain |)
                result["cef_version"] = (
                    parts[0].split(":")[1] if ":" in parts[0] else "0"
                )
                result["device_vendor"] = parts[1]
                result["device_product"] = parts[2]
                result["device_version"] = parts[3]
                result["signature_id"] = parts[4]
                result["name"] = parts[5]
                result["severity"] = parts[6]
                # Parse extension (key=value pairs)
                if len(parts) > 7:
                    extension = "|".join(parts[7:])
                    result.update(self._parse_key_value(extension))
                return result

        # Try key=value format
        if "=" in line:
            return self._parse_key_value(line)

        return None

    def _parse_key_value(self, text: str) -> dict[str, Any]:
        """Parse key=value pairs from text."""
        result: dict[str, Any] = {}
        # Simple key=value parsing (handles spaces in values with quotes)
        import re

        pattern = r'(\w+)=("([^"]*)"|([^\s]+))'
        for match in re.finditer(pattern, text):
            key = match.group(1)
            value = match.group(3) if match.group(3) else match.group(4)
            result[key] = value
        return result

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from firewall event."""
        for field in ["timestamp", "time", "rt", "received_time", "@timestamp"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _determine_event_type(self, record: dict) -> str:
        """Determine canonical event type from firewall record."""
        action = str(record.get("action", "")).lower()
        str(record.get("event_type", "")).lower()
        str(record.get("name", "")).lower()

        # Check for large transfers FIRST (before checking action)
        bytes_sent = record.get("bytes_sent", record.get("sent", 0))
        bytes_received = record.get("bytes_received", record.get("recv", 0))
        try:
            total_bytes = int(bytes_sent) + int(bytes_received)
            if total_bytes > 100 * 1024 * 1024:  # 100MB threshold
                return "large_data_transfer"
        except (ValueError, TypeError):
            pass

        # Check for blocked/denied connections
        if any(kw in action for kw in ["deny", "drop", "block", "reject"]):
            return "outbound_connection"  # Still a connection attempt

        # Check for allowed connections
        if any(kw in action for kw in ["allow", "accept", "permit", "established"]):
            return "outbound_connection"

        return "outbound_connection"

    def _build_summary(self, record: dict) -> str:
        """Build human-readable summary."""
        src = record.get("src") or record.get("source_ip", "unknown")
        dst = record.get("dst") or record.get("destination_ip", "unknown")
        action = record.get("action", "processed")
        port = record.get("dst_port") or record.get("dpt", "")

        summary = f"Firewall: {src} -> {dst}"
        if port:
            summary += f":{port}"
        summary += f" - {action}"

        device = record.get("device_product") or record.get("device_vendor")
        if device:
            summary += f" ({device})"
        return summary

    def _extract_firewall_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from firewall record."""
        entities = []

        # Source IP
        src_ip = record.get("src") or record.get("source_ip")
        if src_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(src_ip),
                    "relationship": "actor",
                }
            )

        # Destination IP
        dst_ip = record.get("dst") or record.get("destination_ip")
        if dst_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(dst_ip),
                    "relationship": "target",
                }
            )

        # Source port
        src_port = record.get("src_port") or record.get("spt")
        if src_port:
            entities.append(
                {
                    "entity_type": "port",
                    "name": str(src_port),
                    "relationship": "related",
                }
            )

        # Destination port
        dst_port = record.get("dst_port") or record.get("dpt")
        if dst_port:
            entities.append(
                {
                    "entity_type": "port",
                    "name": str(dst_port),
                    "relationship": "related",
                }
            )

        # Protocol
        protocol = record.get("protocol")
        if protocol:
            entities.append(
                {
                    "entity_type": "protocol",
                    "name": str(protocol),
                    "relationship": "related",
                }
            )

        return entities


class IDSNormalizer(BaseNormalizer):
    """Normalizer for IDS/IPS logs (Suricata EVE JSON format).

    Handles Suricata EVE-JSON output and similar IDS formats.
    """

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise IDS events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                continue

            # Skip non-alert events in Suricata EVE
            event_type_field = record.get("event_type")
            if event_type_field != "alert" and "alert" not in record:
                # Still process other event types (flow, dns, http, etc.)
                pass

            timestamp = self._extract_timestamp(record)
            event_type = self._determine_event_type(record)
            summary = self._build_summary(record)
            entities = self._extract_ids_entities(record)

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 0.95,
                    "entities": entities,
                    "source_category": "ids",
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from IDS events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_ids_entities(record))
        return entities

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from IDS event."""
        for field in ["timestamp", "time", "@timestamp", "event_time"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _determine_event_type(self, record: dict) -> str:
        """Determine canonical event type from IDS record.

        Every Suricata record that carries an ``alert`` dict IS an IDS
        alert; that is the canonical type. Signature/category specifics
        (trojan-activity, ET POLICY rule-family names, severity) stay in
        structured_data. Classifying by signature substrings misfires on
        Emerging Threats naming conventions — "ET POLICY" is a rule-family
        prefix, not a policy violation, which sent the demo's C2 and
        lateral-movement alerts to ``policy_violation`` while baseline
        alerts stayed ``ids_alert`` (observed live 2026-12-29).
        """
        if isinstance(record.get("alert"), dict) and record.get("alert"):
            return "ids_alert"
        return "ids_alert" if record.get("event_type") == "alert" else "network_flow"

    def _build_summary(self, record: dict) -> str:
        """Build human-readable summary."""
        alert = record.get("alert", {})
        signature = (
            alert.get("signature", "Alert") if isinstance(alert, dict) else "Alert"
        )
        category = alert.get("category", "") if isinstance(alert, dict) else ""
        severity = alert.get("severity", "") if isinstance(alert, dict) else ""

        src = record.get("src_ip") or record.get("src", "unknown")
        dst = record.get("dest_ip") or record.get("dest", "unknown")

        summary = f"IDS Alert: {signature}"
        if category:
            summary += f" ({category})"
        summary += f" from {src} to {dst}"
        if severity:
            summary += f" [severity: {severity}]"
        return summary

    def _extract_ids_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from IDS record."""
        entities = []

        # Source IP
        src_ip = record.get("src_ip") or record.get("src")
        if src_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(src_ip),
                    "relationship": "actor",
                }
            )

        # Destination IP
        dst_ip = record.get("dest_ip") or record.get("dest")
        if dst_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(dst_ip),
                    "relationship": "target",
                }
            )

        # Source port
        src_port = record.get("src_port")
        if src_port:
            entities.append(
                {
                    "entity_type": "port",
                    "name": str(src_port),
                    "relationship": "related",
                }
            )

        # Destination port
        dst_port = record.get("dest_port")
        if dst_port:
            entities.append(
                {
                    "entity_type": "port",
                    "name": str(dst_port),
                    "relationship": "related",
                }
            )

        # Alert signature
        alert = record.get("alert", {})
        signature = alert.get("signature") if isinstance(alert, dict) else None
        if signature:
            entities.append(
                {
                    "entity_type": "signature",
                    "name": str(signature),
                    "relationship": "related",
                }
            )

        # Protocol
        proto = record.get("proto")
        if proto:
            entities.append(
                {
                    "entity_type": "protocol",
                    "name": str(proto),
                    "relationship": "related",
                }
            )

        return entities


class AuthADNormalizer(BaseNormalizer):
    """Normalizer for Authentication/Active Directory logs (JSON format).

    Handles formats from: Windows Event Log (Security), Okta, Azure AD, LDAP.
    """

    def normalise_events(self, data: Any) -> list[dict[str, Any]]:
        """Normalise auth/AD events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        events = []
        for record in data:
            if not isinstance(record, dict):
                continue

            timestamp = self._extract_timestamp(record)
            event_type = self._determine_event_type(record)
            summary = self._build_summary(record)
            entities = self._extract_auth_entities(record)

            events.append(
                {
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "summary": summary,
                    "structured_data": record,
                    "confidence": 1.0,
                    "entities": entities,
                    "source_category": "auth",
                }
            )

        return events

    def extract_entities(self, data: Any) -> list[dict[str, Any]]:
        """Extract entities from auth/AD events."""
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return []

        entities = []
        for record in data:
            if not isinstance(record, dict):
                continue
            entities.extend(self._extract_auth_entities(record))
        return entities

    def _extract_timestamp(self, item: dict) -> str:
        """Extract timestamp from auth event."""
        for field in ["timestamp", "time", "event_time", "created_at", "@timestamp"]:
            if field in item:
                return str(item[field])
        return datetime.now(UTC).isoformat()

    def _determine_event_type(self, record: dict) -> str:
        """Determine canonical event type from auth record."""
        event_type = str(record.get("event_type", "")).lower()
        action = str(record.get("action", "")).lower()
        outcome = str(record.get("outcome", "")).lower()
        status = str(record.get("status", "")).lower()

        # Windows Event ID mapping
        event_id = record.get("event_id")
        if event_id:
            try:
                eid = int(event_id)
                # 4624: Successful logon
                if eid == 4624:
                    return "authentication_success"
                # 4625: Failed logon
                if eid == 4625:
                    return "authentication_failure"
                # 4720: User account created
                if eid == 4720:
                    return "account_created"
                # 4722/4725: User account enabled/disabled
                if eid in (4722, 4725):
                    return "account_modified"
                # 4732/4733: Member added/removed from group
                if eid in (4732, 4733):
                    return "group_membership_change"
                # 4724: Password reset
                if eid == 4724:
                    return "password_change"
            except (ValueError, TypeError):
                pass

        # Check for authentication events
        if any(kw in event_type for kw in ["auth", "login", "logon", "signin"]):
            if any(kw in outcome for kw in ["fail", "denied", "error"]):
                return "authentication_failure"
            if any(kw in outcome for kw in ["success", "ok", "grant"]):
                return "authentication_success"
            if status in ["failure", "failed", "error"]:
                return "authentication_failure"
            return "authentication_success"

        # Check for privilege escalation
        if any(kw in event_type for kw in ["privilege", "escalat", "elevat", "sudo"]):
            return "privilege_escalation"
        if "admin" in action or "elevated" in outcome:
            return "privilege_escalation"

        # Check for account management
        if any(kw in event_type for kw in ["account", "user"]):
            if any(kw in action for kw in ["create", "new", "add"]):
                return "account_created"
            if any(kw in action for kw in ["modif", "update", "change"]):
                return "account_modified"
            if any(kw in action for kw in ["disable", "lock", "suspend", "delete"]):
                return "account_disabled"
            if any(kw in action for kw in ["password", "passwd", "reset"]):
                return "password_change"
            if any(kw in action for kw in ["group", "member", "role"]):
                return "group_membership_change"

        return event_type if event_type else "authentication_success"

    def _build_summary(self, record: dict) -> str:
        """Build human-readable summary."""
        user = (
            record.get("user")
            or record.get("username")
            or record.get("target_user", "unknown")
        )
        action = record.get("action", record.get("event_type", "event"))
        outcome = record.get("outcome", record.get("status", ""))
        source_ip = record.get("source_ip") or record.get("client_ip", "")

        summary = f"Auth: {user} - {action}"
        if outcome:
            summary += f" ({outcome})"
        if source_ip:
            summary += f" from {source_ip}"
        return summary

    def _extract_auth_entities(self, record: dict) -> list[dict[str, Any]]:
        """Extract entities from auth record."""
        entities = []

        # User
        user = record.get("user") or record.get("username") or record.get("target_user")
        if user:
            entities.append(
                {"entity_type": "user", "name": str(user), "relationship": "actor"}
            )

        # Source IP
        source_ip = (
            record.get("source_ip") or record.get("client_ip") or record.get("ip")
        )
        if source_ip:
            entities.append(
                {
                    "entity_type": "ip_address",
                    "name": str(source_ip),
                    "relationship": "related",
                }
            )

        # Target user (for privilege escalation or account changes)
        target_user = record.get("target_user")
        if target_user and target_user != user:
            entities.append(
                {
                    "entity_type": "user",
                    "name": str(target_user),
                    "relationship": "target",
                }
            )

        # Group (for membership changes)
        group = record.get("group") or record.get("group_name")
        if group:
            entities.append(
                {"entity_type": "group", "name": str(group), "relationship": "related"}
            )

        # Domain
        domain = record.get("domain")
        if domain:
            entities.append(
                {
                    "entity_type": "domain",
                    "name": str(domain),
                    "relationship": "related",
                }
            )

        return entities
