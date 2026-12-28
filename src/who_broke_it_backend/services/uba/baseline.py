"""UBA-style behavioural baselines (deterministic, per principal).

Builds a per-principal baseline from a case's events (active hours, known
source IPs, event-type history, resources touched) and compares the most
recent observation window against it. Pure code — no LLM, no network (hard
rule 2). The output is FACTS for the behavioural layer: hedged motive
hypotheses remain the LLM's job and the verifier's gate applies as always.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

_USER_RE = re.compile(r"\b(?:user|principal)[:\s]*([\w.\-]+)", re.IGNORECASE)

# The observed window: the last N hours before the newest event in the case.
DEFAULT_WINDOW_HOURS = 24


@dataclass
class PrincipalBaseline:
    """What a principal looked like BEFORE the observed window."""

    principal: str
    total_events: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    active_hours: set[int] = field(default_factory=set)
    known_source_ips: Counter = field(default_factory=Counter)
    event_type_counts: Counter = field(default_factory=Counter)
    resources: set[str] = field(default_factory=set)


def principal_of(event) -> str:
    """Principal label: structured_data (principal/userIdentity), then summary."""
    data = event.structured_data or {}
    if isinstance(data, dict):
        if data.get("principal"):
            return str(data["principal"])
        identity = data.get("userIdentity")
        if isinstance(identity, dict) and identity.get("userName"):
            return f"user:{identity['userName']}"
    summary = event.summary or ""
    marker = summary.find(" for ")
    if marker >= 0:
        token = summary[marker + 5 :].split(" ")[0].strip(",.;")
        if token:
            return token if ":" in token else f"user:{token}"
    match = _USER_RE.search(summary)
    if match:
        return f"user:{match.group(1)}"
    return "unknown"


def source_ip_of(event) -> str | None:
    data = event.structured_data or {}
    if isinstance(data, dict):
        for key in ("sourceIPAddress", "source_ip", "ip_address"):
            if data.get(key):
                return str(data[key])
    return None


def resources_of(event) -> set[str]:
    data = event.structured_data or {}
    found: set[str] = set()
    if isinstance(data, dict):
        params = data.get("requestParameters")
        if isinstance(params, dict):
            for key in ("bucketName", "objectKey", "key", "path", "resource"):
                if params.get(key):
                    found.add(str(params[key]))
        for key in ("bucket", "resource", "object"):
            if data.get(key):
                found.add(str(data[key]))
    return found


def _ts(event) -> datetime | None:
    ts = getattr(event, "timestamp", None)
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def build_baseline(events: list, cutoff: datetime) -> dict[str, PrincipalBaseline]:
    """Baseline from events strictly BEFORE the cutoff (history)."""
    baselines: dict[str, PrincipalBaseline] = {}
    for event in events:
        ts = _ts(event)
        if ts is None or ts >= cutoff:
            continue
        baseline = baselines.setdefault(
            principal_of(event), PrincipalBaseline(principal=principal_of(event))
        )
        baseline.total_events += 1
        baseline.first_seen = (
            ts if baseline.first_seen is None else min(baseline.first_seen, ts)
        )
        baseline.last_seen = (
            ts if baseline.last_seen is None else max(baseline.last_seen, ts)
        )
        if ts:
            baseline.active_hours.add(ts.hour)
        if (ip := source_ip_of(event)) is not None:
            baseline.known_source_ips[ip] += 1
        baseline.event_type_counts[event.event_type] += 1
        baseline.resources.update(resources_of(event))
    return baselines


def compare_to_baseline(
    events: list, window_hours: int = DEFAULT_WINDOW_HOURS
) -> tuple[list[str], str]:
    """Deterministic deviations of the observed window vs the prior baseline.

    Returns (deviation_statements, window_note). Each statement cites the
    concrete event id(s). Empty history yields no deviations — never a
    fabricated baseline.
    """
    if not events:
        return [], "no events"

    timestamps = [t for t in (_ts(e) for e in events) if t is not None]
    if not timestamps:
        return [], "no timestamps"
    newest = max(timestamps)
    cutoff = newest - timedelta(hours=window_hours)

    baselines = build_baseline(events, cutoff)
    if not baselines:
        return (
            [],
            (
                f"insufficient history for a baseline (all events within "
                f"the last {window_hours}h)"
            ),
        )

    deviations: list[str] = []
    for event in events:
        ts = _ts(event)
        if ts is None or ts < cutoff:
            continue
        baseline = baselines.get(principal_of(event))
        if baseline is None:
            continue  # brand-new principal in the window: reported elsewhere

        # 1. New source IP for a known principal
        ip = source_ip_of(event)
        if ip and ip not in baseline.known_source_ips:
            prior = ", ".join(sorted(baseline.known_source_ips)) or "none recorded"
            deviations.append(
                f"Principal {baseline.principal}: {event.event_type} "
                f"(event {event.id}) from source IP {ip} not seen in this "
                f"principal's baseline (prior: {prior})"
            )

        # 2. Activity outside the principal's usual active hours
        if (
            baseline.active_hours
            and ts.hour not in baseline.active_hours
            and event.event_type.startswith("authentication")
        ):
            hours = ", ".join(f"{h:02d}h" for h in sorted(baseline.active_hours))
            deviations.append(
                f"Principal {baseline.principal}: authentication activity "
                f"(event {event.id}) at {ts:%H}h, outside the usual hours "
                f"({hours})"
            )

        # 3. First event of a sensitive type for this principal
        if (
            event.event_type in ("iam_change", "sensitive_access")
            and baseline.event_type_counts.get(event.event_type, 0) == 0
        ):
            deviations.append(
                f"Principal {baseline.principal}: first {event.event_type} "
                f"in their history (event {event.id})"
            )

        # 4. Resource never touched before by this principal
        for resource in sorted(resources_of(event)):
            if resource and resource not in baseline.resources:
                deviations.append(
                    f"Principal {baseline.principal}: access to {resource} "
                    f"(event {event.id}) — not touched in the baseline"
                )

    return deviations, (
        f"baseline from events before {cutoff.isoformat()} (window {window_hours}h)"
    )
