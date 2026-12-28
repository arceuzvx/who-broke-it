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
        "authentication_success",
        "authentication_failure",
        "privilege_escalation",
        "resource_modification",
        "sensitive_access",
        "iam_change",
        "security_group_change",
        "outbound_connection",
        "git_workflow_trigger",
        "infrastructure_change",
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

    if base in ("ConsoleLogin", "ConsoleSignin"):
        if _is_authentication_failure(base, data):
            return "authentication_failure"
        return "authentication_success"

    if base in ("SignIn", "UserAuthentication"):
        if _FAILURE_RE.search(str(data.get("outcome", ""))):
            return "authentication_failure"
        return "authentication_success"

    if base in _IAM_EVENTS:
        return "iam_change"
    if base in _SECURITY_GROUP_EVENTS:
        return "security_group_change"
    if base in _SENSITIVE_READ_EVENTS:
        return "sensitive_access"
    if base in _RESOURCE_WRITE_EVENTS:
        return "resource_modification"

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
