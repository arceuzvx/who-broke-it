"""Add endpoint/network sequence rules (demo breach-chain coverage).

The seeded SEQ-001..005 rules cover credential/IAM/cloud attack patterns
only. The breach demo chain runs through endpoint and network events —
canonical types ``process_start``, ``ids_alert``, ``outbound_connection``,
``authentication_success`` — so the sequence detector matched nothing and
the attack-path agent had no chain to reconstruct (observed live
2026-12-29).

These rules anchor on ``ids_alert`` deliberately: it is a rare, high-signal
type, so matches stay few even though the other types are common in
baseline traffic. Deterministic rules; no LLM involvement.

Revision ID: p14_sequence_rules_network
Revises: p13_add_source_category
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "p14_sequence_rules_network"
down_revision: str | None = "p13_add_source_category"
branch_labels: str | Sequence[str] = None
depends_on: str | Sequence[str] = None

# (rule_id, version, name, description, pattern, window_s, min_events,
#  severity, mitre)
NEW_RULES = [
    (
        "SEQ-006",
        "1.1.0",
        "Lateral Movement After Alert",
        (
            "IDS network alert followed by a successful authentication "
            "(possible lateral movement followed by new access)"
        ),
        ["ids_alert", "authentication_success"],
        600.0,
        2,
        "high",
        ["T1021", "T1078"],
    ),
    (
        "SEQ-007",
        "1.1.0",
        "Suspicious Process Beacons Out",
        (
            "New process start followed by an IDS network alert "
            "(suspicious process beaconing or exploitation traffic)"
        ),
        ["process_start", "ids_alert"],
        900.0,
        2,
        "high",
        ["T1059", "T1071"],
    ),
    (
        "SEQ-008",
        "1.1.0",
        "Alert Followed by Outbound Connection",
        (
            "IDS alert followed by an outbound connection "
            "(command-and-control traffic or data transfer)"
        ),
        ["ids_alert", "outbound_connection"],
        900.0,
        2,
        "high",
        ["T1071", "T1048"],
    ),
]


def upgrade() -> None:
    rules_table = sa.table(
        "sequence_rules",
        sa.column("rule_id", sa.String),
        sa.column("version", sa.String),
        sa.column("name", sa.String),
        sa.column("description", sa.Text),
        sa.column("pattern", sa.JSON),
        sa.column("time_window_seconds", sa.Float),
        sa.column("min_events", sa.Integer),
        sa.column("severity", sa.String),
        sa.column("mitre_attack", sa.JSON),
        sa.column("is_active", sa.Boolean),
        sa.column("config_json", sa.JSON),
    )
    op.bulk_insert(
        rules_table,
        [
            {
                "rule_id": rule_id,
                "version": version,
                "name": name,
                "description": description,
                "pattern": pattern,
                "time_window_seconds": window_s,
                "min_events": min_events,
                "severity": severity,
                "mitre_attack": mitre,
                "is_active": True,
                "config_json": {},
            }
            for (
                rule_id,
                version,
                name,
                description,
                pattern,
                window_s,
                min_events,
                severity,
                mitre,
            ) in NEW_RULES
        ],
    )


def downgrade() -> None:
    rule_ids = [rule[0] for rule in NEW_RULES]
    op.execute(
        sa.text("DELETE FROM sequence_rules WHERE rule_id IN :ids").bindparams(
            sa.bindparam("ids", expanding=True)
        ),
        {"ids": tuple(rule_ids)},
    )
