"""Canonical event-type taxonomy.

Sits between the normalisers and the correlation rules: source-specific event
types (``aws:ConsoleLogin``, ``AssumeRole``, ``GetObject`` ...) are mapped to
the canonical vocabulary the deterministic sequence rules match against
(``authentication_success``, ``iam_change``, ``sensitive_access`` ...).

Purely deterministic code (hard rule 2): no LLM, no network. The raw source
type is always preserved in ``structured_data["raw_event_type"]`` so no
information is lost.
"""

from __future__ import annotations

import re
from typing import Any

# The canonical vocabulary the sequence rules match against.
CANONICAL_EVENT_TYPES = frozenset(
    {
        # Authentication & Identity
        "authentication_success",
        "authentication_failure",
        "privilege_escalation",
        "iam_change",
        # Access & Modification
        "resource_modification",
        "sensitive_access",
        "security_group_change",
        "infrastructure_change",
        # Network & Connections
        "outbound_connection",
        "lateral_movement",
        "large_data_transfer",
        # Email Security
        "email_received",
        "attachment_opened",
        "link_clicked",
        "phishing_detected",
        # Endpoint Activity
        "process_start",
        "process_termination",
        "file_created",
        "file_modified",
        "file_deleted",
        "registry_change",
        "scheduled_task_created",
        "service_started",
        "service_stopped",
        # Security Alerts
        "ids_alert",
        "malware_detected",
        "policy_violation",
        # Workflow & Git
        "git_workflow_trigger",
        # Unknown / Passthrough
        "unknown",
    }
)

# Source prefixes stripped before matching (the raw type stays preserved).
_SOURCE_PREFIXES = ("aws:", "github:", "gcp:", "azure:", "okta:")

_FAILURE_RE = re.compile(r"fail|denied|error|invalid", re.IGNORECASE)

# CloudTrail/IAM events that change identity or authorisation state.
_IAM_EVENTS = frozenset(
    {
        "CreateUser",
        "DeleteUser",
        "CreateRole",
        "DeleteRole",
        "CreatePolicy",
        "DeletePolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
        "AttachUserPolicy",
        "AttachRolePolicy",
        "DetachUserPolicy",
        "DetachRolePolicy",
        "CreateAccessKey",
        "DeleteAccessKey",
        "UpdateAccessKey",
        "UpdateAssumeRolePolicy",
        "AddUserToGroup",
        "AddRoleToInstanceProfile",
        "RemoveUserFromGroup",
        "TagUser",
        "TagRole",
        "UntagUser",
        "UntagRole",
        "AssumeRole",
    }
)

# Security-group mutations.
_SECURITY_GROUP_EVENTS = frozenset(
    {
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress",
        "CreateSecurityGroup",
        "DeleteSecurityGroup",
    }
)

# Sensitive reads (data access without modification).
_SENSITIVE_READ_EVENTS = frozenset(
    {"GetObject", "HeadObject", "GetObjectAcl", "ListBucket", "GetBucketPolicy"}
)

# Data/resource mutations.
_RESOURCE_WRITE_EVENTS = frozenset(
    {"PutObject", "CopyObject", "DeleteObject", "DeleteBucket", "CreateBucket"}
)

# Email-related events
_EMAIL_EVENTS = frozenset(
    {
        "email_received",
        "email_sent",
        "attachment_opened",
        "link_clicked",
        "phishing_detected",
        "spam_detected",
        "malware_attachment",
    }
)

# Endpoint/EDR events
_PROCESS_EVENTS = frozenset(
    {"process_start", "process_termination", "process_injection"}
)
_FILE_EVENTS = frozenset(
    {"file_created", "file_modified", "file_deleted", "file_accessed"}
)
_REGISTRY_EVENTS = frozenset(
    {"registry_change", "registry_key_created", "registry_key_deleted"}
)
_SERVICE_EVENTS = frozenset({"service_started", "service_stopped", "service_installed"})
_SCHEDULED_TASK_EVENTS = frozenset(
    {"scheduled_task_created", "scheduled_task_executed"}
)

# IDS/Security alert events
_IDS_ALERT_EVENTS = frozenset(
    {
        "ids_alert",
        "malware_detected",
        "exploit_attempt",
        "policy_violation",
        "anomaly_detected",
    }
)

# Network events
_NETWORK_EVENTS = frozenset(
    {
        "outbound_connection",
        "inbound_connection",
        "lateral_movement",
        "large_data_transfer",
        "dns_query",
    }
)

# Auth/AD events
_AUTH_EVENTS = frozenset(
    {
        "authentication_success",
        "authentication_failure",
        "privilege_escalation",
        "account_created",
        "account_modified",
        "account_disabled",
        "password_change",
        "group_membership_change",
    }
)


def _base_type(raw_type: str) -> str:
    """Strip a known source prefix: ``aws:ConsoleLogin`` -> ``ConsoleLogin``."""
    for prefix in _SOURCE_PREFIXES:
        if raw_type.startswith(prefix):
            return raw_type[len(prefix) :]
    return raw_type


def _is_authentication_failure(base: str, structured_data: dict[str, Any]) -> bool:
    """ConsoleLogin success/failure lives in responseElements or errorMessage."""
    if base not in ("ConsoleLogin", "ConsoleSignin"):
        return False
    response_elements = structured_data.get("responseElements")
    if (
        isinstance(response_elements, dict)
        and str(response_elements.get("ConsoleLogin", "")).lower() == "failure"
    ):
        return True
    error_message = structured_data.get("errorMessage")
    return isinstance(error_message, str) and bool(_FAILURE_RE.search(error_message))


def map_event_type(raw_type: str, structured_data: dict[str, Any] | None) -> str:
    """Map a source-specific event type to the canonical vocabulary.

    Returns the input unchanged when no canonical mapping applies (the raw
    type is then already the best deterministic label we have).
    """
    if not raw_type:
        return raw_type
    data = structured_data or {}
    base = _base_type(raw_type)
    raw_lower = raw_type.lower()
    base_lower = base.lower()

    # Email gateway events - check for email-specific patterns first
    if any(kw in raw_lower for kw in ["email", "message", "smtp"]):
        if any(kw in raw_lower for kw in ["received", "deliver"]):
            return "email_received"
        if any(kw in raw_lower for kw in ["sent", "submit"]):
            return "email_sent"
        if any(kw in raw_lower for kw in ["phish", "spoof"]):
            return "phishing_detected"
        if any(kw in raw_lower for kw in ["spam", "bulk"]):
            return "spam_detected"
        if any(kw in raw_lower for kw in ["malware", "virus", "trojan"]):
            return "malware_attachment"
        return "email_received"

    # Attachment events - only if email-related context
    if any(kw in raw_lower for kw in ["attachment", "attach"]):
        # Make sure this is email-related, not IAM AttachUserPolicy
        if any(kw in raw_lower for kw in ["email", "message", "smtp"]):
            if any(kw in raw_lower for kw in ["open", "download", "access"]):
                return "attachment_opened"
            return "email_received"

    if any(kw in raw_lower for kw in ["link", "url", "click"]):
        return "link_clicked"

    # Endpoint/EDR events
    if any(kw in raw_lower for kw in ["process", "exec", "spawn"]):
        if any(kw in raw_lower for kw in ["start", "create", "launch", "exec"]):
            return "process_start"
        if any(kw in raw_lower for kw in ["end", "stop", "kill", "terminat"]):
            return "process_termination"
        if any(kw in raw_lower for kw in ["inject"]):
            return "process_injection"

    if any(kw in raw_lower for kw in ["file", "document"]):
        if any(kw in raw_lower for kw in ["create", "new", "write"]):
            return "file_created"
        if any(kw in raw_lower for kw in ["modif", "update", "change", "edit"]):
            return "file_modified"
        if any(kw in raw_lower for kw in ["delet", "remov", "unlink"]):
            return "file_deleted"
        if any(kw in raw_lower for kw in ["access", "read", "open"]):
            return "file_accessed"

    if any(kw in raw_lower for kw in ["registry", "reg"]):
        if any(kw in raw_lower for kw in ["create", "add", "set", "modif"]):
            return "registry_change"
        if any(kw in raw_lower for kw in ["delet", "remov"]):
            return "registry_change"
        return "registry_change"

    if any(kw in raw_lower for kw in ["service", "daemon"]):
        if any(kw in raw_lower for kw in ["start", "begin", "launch"]):
            return "service_started"
        if any(kw in raw_lower for kw in ["stop", "end", "terminat"]):
            return "service_stopped"
        if any(kw in raw_lower for kw in ["install", "creat"]):
            return "service_started"

    if any(kw in raw_lower for kw in ["scheduled", "cron", "task"]):
        if any(kw in raw_lower for kw in ["create", "new"]):
            return "scheduled_task_created"
        if any(kw in raw_lower for kw in ["execut", "run", "trigger"]):
            return "scheduled_task_executed"

    # IDS/Security alert events
    if any(kw in raw_lower for kw in ["alert", "detection", "ids", "ips"]):
        return "ids_alert"
    if any(
        kw in raw_lower
        for kw in ["malware", "virus", "trojan", "ransomware", "backdoor"]
    ):
        return "malware_detected"
    if any(kw in raw_lower for kw in ["exploit", "attack", "intrusion"]):
        return "ids_alert"
    # IAM events before policy check (AttachUserPolicy should not match policy_violation)
    if base in _IAM_EVENTS:
        return "iam_change"
    if any(kw in raw_lower for kw in ["policy", "violation", "compliance"]):
        return "policy_violation"
    if any(kw in raw_lower for kw in ["anomal", "unusual", "suspicious"]):
        return "anomaly_detected"

    # Network events
    if any(kw in raw_lower for kw in ["connection", "connect", "network", "socket"]):
        if any(kw in raw_lower for kw in ["outbound", "outgoing", "egress"]):
            return "outbound_connection"
        if any(kw in raw_lower for kw in ["inbound", "incoming", "ingress"]):
            return "inbound_connection"
        return "outbound_connection"

    if any(kw in raw_lower for kw in ["lateral", "pivot", "spread"]):
        return "lateral_movement"

    if any(kw in raw_lower for kw in ["transfer", "upload", "download", "exfil"]):
        size = data.get("bytes_transferred", data.get("size", 0))
        if (
            isinstance(size, (int, float)) and size > 100 * 1024 * 1024
        ):  # 100MB threshold
            return "large_data_transfer"
        return "outbound_connection"

    if any(kw in raw_lower for kw in ["dns", "query", "lookup", "resolve"]):
        return "dns_query"

    # Cloud events (existing logic) - check these BEFORE generic auth checks
    # ConsoleLogin has special handling in responseElements/errorMessage
    if base in ("ConsoleLogin", "ConsoleSignin"):
        if _is_authentication_failure(base, data):
            return "authentication_failure"
        return "authentication_success"

    if base in ("SignIn", "UserAuthentication"):
        if _FAILURE_RE.search(str(data.get("outcome", ""))):
            return "authentication_failure"
        return "authentication_success"

    # IAM/Security group events - check BEFORE generic auth (AuthorizeSecurityGroup contains "auth")
    if base in _IAM_EVENTS:
        return "iam_change"
    if base in _SECURITY_GROUP_EVENTS:
        return "security_group_change"
    if base in _SENSITIVE_READ_EVENTS:
        return "sensitive_access"
    if base in _RESOURCE_WRITE_EVENTS:
        return "resource_modification"

    # Auth/AD events (generic) - after specific cloud events
    if any(kw in raw_lower for kw in ["auth", "login", "logon", "signin", "sign-in"]):
        if any(kw in raw_lower for kw in ["fail", "denied", "error", "invalid"]):
            return "authentication_failure"
        if any(kw in raw_lower for kw in ["success", "ok", "grant"]):
            return "authentication_success"
        # Default for auth events without explicit outcome - check errorMessage for failure indicators
        error_msg = str(data.get("errorMessage", "")).lower()
        if any(kw in error_msg for kw in ["fail", "denied", "error", "invalid"]):
            return "authentication_failure"
        return "authentication_success"

    if any(
        kw in raw_lower for kw in ["privilege", "escalat", "elevat", "sudo", "admin"]
    ):
        return "privilege_escalation"

    if any(kw in raw_lower for kw in ["account", "user"]):
        if any(kw in raw_lower for kw in ["create", "new", "add"]):
            return "account_created"
        if any(kw in raw_lower for kw in ["modif", "update", "change"]):
            return "account_modified"
        if any(kw in raw_lower for kw in ["disable", "lock", "suspend"]):
            return "account_disabled"
        if any(kw in raw_lower for kw in ["password", "passwd", "credential"]):
            return "password_change"
        if any(kw in raw_lower for kw in ["group", "member", "role"]):
            return "group_membership_change"

    # Git workflow events
    if any(kw in raw_lower for kw in ["git", "workflow", "pipeline", "ci", "cd"]):
        return "git_workflow_trigger"

    return raw_type


def canonicalise_event(event: dict[str, Any]) -> dict[str, Any]:
    """Canonicalise one normaliser output event in place-safe fashion.

    Keeps the raw type in ``structured_data["raw_event_type"]`` whenever the
    type is rewritten; unmapped types pass through untouched.
    """
    raw_type = event.get("event_type")
    if not isinstance(raw_type, str) or not raw_type:
        return event
    canonical = map_event_type(raw_type, event.get("structured_data"))
    if canonical == raw_type:
        return event
    structured = dict(event.get("structured_data") or {})
    structured["raw_event_type"] = raw_type
    return {**event, "event_type": canonical, "structured_data": structured}
