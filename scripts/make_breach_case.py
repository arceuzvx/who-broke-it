#!/usr/bin/env python3
"""
Synthetic breach scenario data generator.

Generates deterministic, clearly synthetic data for the "Who Broke It" demo.
No LLM calls, no live DB - completely offline and reproducible.

Story:
  Phishing email to bob -> bob opens malicious attachment on WS-014 ->
  powershell spawned -> outbound C2 connection to public IP ->
  SMB lateral movement to SRV-DB-01 -> new admin login on SRV-DB-01 ->
  large outbound transfer

Includes:
  - 3 days of normal baseline for 4 principals (bob, alice, admin-backup, svc-deploy)
  - ~5% benign noise per source
  - One decoy (legitimate admin backup job that looks like bulk transfer)

Output:
  - docs/demo/breach_case/email_gateway.json
  - docs/demo/breach_case/endpoint_edr.json
  - docs/demo/breach_case/firewall.syslog (CEF format)
  - docs/demo/breach_case/ids_suricata.json (Suricata EVE JSON)
  - docs/demo/breach_case/auth_ad.json
  - docs/demo/breach_case/ground_truth.json

All data is SYNTHETIC and labeled as such.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# =============================================================================
# CONFIGURATION - All times relative to the breach timeline
# =============================================================================

# Base date for the scenario (arbitrary, clearly synthetic)
BASE_DATE = datetime(2026, 12, 25, 0, 0, 0, tzinfo=UTC)  # Christmas Day 2026

# Attack timeline (relative to BASE_DATE)
ATTACK_START = BASE_DATE + timedelta(
    hours=10, minutes=15
)  # 10:15 AM - phishing received
ATTACHMENT_OPEN = BASE_DATE + timedelta(
    hours=10, minutes=23
)  # 10:23 AM - bob opens attachment
POWERSHELL_SPAWN = BASE_DATE + timedelta(
    hours=10, minutes=25, seconds=30
)  # 10:25:30 AM
C2_CONNECTION = BASE_DATE + timedelta(hours=10, minutes=24)  # 10:24 AM - outbound to C2
SMB_LATERAL = BASE_DATE + timedelta(hours=10, minutes=35)  # 10:35 AM - SMB to DB server
ADMIN_LOGIN = BASE_DATE + timedelta(
    hours=10, minutes=36
)  # 10:36 AM - admin login on DB
DATA_TRANSFER = BASE_DATE + timedelta(
    hours=10, minutes=45
)  # 10:45 AM - large outbound transfer

# Decoy event (legitimate admin backup - looks suspicious but benign)
DECOY_BACKUP = BASE_DATE + timedelta(hours=14, minutes=0)  # 2:00 PM - scheduled backup

# Principals and their normal patterns
PRINCIPALS = {
    "bob": {
        "email": "bob@acme-corp.local",
        "normal_ip": "10.1.14.52",
        "normal_host": "WS-014",
        "department": "finance",
        "work_hours": (8, 18),  # 8 AM - 6 PM
    },
    "alice": {
        "email": "alice@acme-corp.local",
        "normal_ip": "10.1.12.31",
        "normal_host": "WS-007",
        "department": "engineering",
        "work_hours": (9, 19),
    },
    "admin-backup": {
        "email": "admin-backup@acme-corp.local",
        "normal_ip": "10.1.100.10",
        "normal_host": "SRV-BACKUP-01",
        "department": "it-ops",
        "work_hours": (0, 24),  # 24/7 service account
    },
    "svc-deploy": {
        "email": "svc-deploy@acme-corp.local",
        "normal_ip": "10.1.100.20",
        "normal_host": "SRV-DEPLOY-01",
        "department": "it-ops",
        "work_hours": (0, 24),
    },
}

# Network topology
NETWORK = {
    "workstations": {
        "WS-014": "10.1.14.52",
        "WS-007": "10.1.12.31",
        "WS-023": "10.1.14.61",
        "WS-009": "10.1.12.45",
    },
    "servers": {
        "SRV-DB-01": "10.1.100.50",
        "SRV-BACKUP-01": "10.1.100.10",
        "SRV-DEPLOY-01": "10.1.100.20",
        "SRV-MAIL-01": "10.1.100.30",
    },
    "external": {
        "C2_SERVER": "185.234.72.19",  # Clearly synthetic public IP
        "LEGIT_CDN": "104.16.132.229",  # Cloudflare-like
        "LEGIT_SAAS": "52.84.125.100",  # AWS-like
    },
}

# Output directory
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "docs" / "demo" / "breach_case"


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================


def generate_event_id(prefix: str, counter: int) -> str:
    """Generate a deterministic event ID."""
    return f"{prefix}-{counter:06d}"


def compute_sha256(content: str) -> str:
    """Compute SHA-256 hash of content."""
    return hashlib.sha256(content.encode()).hexdigest()


def iso_timestamp(dt: datetime) -> str:
    """Format datetime as ISO 8601."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def syslog_timestamp(dt: datetime) -> str:
    """Format datetime for syslog CEF format."""
    return dt.strftime("%b %d %H:%M:%S")


def generate_baseline_events(
    principal: str,
    source_type: str,
    days: int = 3,
    noise_ratio: float = 0.05,
) -> list[dict[str, Any]]:
    """
    Generate baseline events for a principal over N days.

    Args:
        principal: Principal name (bob, alice, admin-backup, svc-deploy)
        source_type: Type of source (email, endpoint, firewall, ids, auth)
        days: Number of days of baseline
        noise_ratio: Ratio of noise events (default 5%)

    Returns:
        List of baseline event dictionaries
    """
    events = []
    principal_data = PRINCIPALS[principal]
    work_start, work_end = principal_data["work_hours"]

    for day_offset in range(-days, 0):  # -3, -2, -1 (before attack day)
        base_dt = BASE_DATE.replace(hour=12) + timedelta(days=day_offset)

        # Regular work activities (8-12 events per day per principal)
        num_regular = 8 + (hash(f"{principal}-{day_offset}") % 5)

        for i in range(num_regular):
            # Spread events across work hours
            hour = work_start + ((work_end - work_start) * i) // num_regular
            minute = hash(f"{principal}-{day_offset}-{i}") % 60
            event_time = base_dt.replace(hour=hour, minute=minute)

            event = generate_event_for_source(
                source_type, principal, event_time, is_baseline=True
            )
            if event:
                events.append(event)

        # Add noise events (~5% of total)
        if noise_ratio > 0:
            num_noise = max(1, int(len(events) * noise_ratio / (1 - noise_ratio)))
            for j in range(num_noise):
                noise_hour = hash(f"{principal}-{day_offset}-noise-{j}") % 24
                noise_minute = hash(f"{principal}-{day_offset}-noise-{j}-m") % 60
                noise_time = base_dt.replace(hour=noise_hour, minute=noise_minute)

                noise_event = generate_event_for_source(
                    source_type,
                    principal,
                    noise_time,
                    is_baseline=True,
                    is_noise=True,
                )
                if noise_event:
                    events.append(noise_event)

    return events


def generate_event_for_source(
    source_type: str,
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate an event for a specific source type."""
    PRINCIPALS[principal]

    if source_type == "email":
        return generate_email_event(
            principal, timestamp, is_baseline, is_noise, is_attack, is_decoy
        )
    elif source_type == "endpoint":
        return generate_endpoint_event(
            principal, timestamp, is_baseline, is_noise, is_attack, is_decoy
        )
    elif source_type == "firewall":
        return generate_firewall_event(
            principal, timestamp, is_baseline, is_noise, is_attack, is_decoy
        )
    elif source_type == "ids":
        return generate_ids_event(
            principal, timestamp, is_baseline, is_noise, is_attack, is_decoy
        )
    elif source_type == "auth":
        return generate_auth_event(
            principal, timestamp, is_baseline, is_noise, is_attack, is_decoy
        )

    return None


# =============================================================================
# EMAIL GATEWAY EVENTS (JSON format)
# =============================================================================


def generate_email_event(
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate email gateway event."""
    principal_data = PRINCIPALS[principal]

    if is_attack and principal == "bob":
        # The phishing email
        return {
            "event_id": generate_event_id("EMAIL", 1),
            "timestamp": iso_timestamp(timestamp),
            "event_type": "email_received",
            "direction": "inbound",
            "sender": "attacker@malicious-domain.xyz",
            "recipient": principal_data["email"],
            "subject": "Urgent: Invoice #INV-2026-9847 - Payment Required",
            "attachment": {
                "filename": "Invoice_INV-2026-9847.pdf.exe",
                "size_bytes": 245760,
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "detected_malicious": False,  # Zero-day, not in signatures
            },
            "headers": {
                "message_id": "<20261225101530.12345@malicious-domain.xyz>",
                "x_originating_ip": "185.234.72.19",
                "spf_result": "fail",
                "dkim_result": "none",
                "dmarc_result": "fail",
            },
            "verdict": {
                "spam_score": 6.5,
                "virus_detected": False,
                "phishing_detected": False,
                "action": "delivered",  # Failed to detect
            },
            "metadata": {
                "gateway": "mail-gw-01",
                "policy": "default",
                "synthetic": True,
                "synthetic_label": "ATTACK_PHISHING",
            },
        }

    if is_baseline or is_noise:
        # Normal email activity
        domains = ["acme-corp.local", "partner.com", "vendor.net", "cloud-provider.io"]
        subjects = [
            "Weekly Report",
            "Meeting Reminder",
            "Project Update",
            "Re: Question",
            "Newsletter",
        ]

        return {
            "event_id": generate_event_id(
                "EMAIL", hash(f"{principal}-{timestamp}") % 10000
            ),
            "timestamp": iso_timestamp(timestamp),
            "event_type": "email_received",
            "direction": "inbound",
            "sender": f"user@{domains[hash(f'{principal}-{timestamp}') % len(domains)]}",
            "recipient": principal_data["email"],
            "subject": subjects[hash(f"{principal}-{timestamp}-subj") % len(subjects)],
            "attachment": (
                {
                    "filename": f"document_{hash(f'{principal}-{timestamp}') % 100}.pdf",
                    "size_bytes": 50000
                    + (hash(f"{principal}-{timestamp}-size") % 500000),
                    "md5": compute_sha256(f"{principal}-{timestamp}")[:32],
                    "detected_malicious": False,
                }
                if hash(f"{principal}-{timestamp}-att") % 3 == 0
                else None
            ),
            "headers": {
                "message_id": f"<{int(timestamp.timestamp())}@{domains[0]}>",
                "spf_result": "pass",
                "dkim_result": "pass",
                "dmarc_result": "pass",
            },
            "verdict": {
                "spam_score": hash(f"{principal}-{timestamp}-spam") % 3,
                "virus_detected": False,
                "phishing_detected": False,
                "action": "delivered",
            },
            "metadata": {
                "gateway": "mail-gw-01",
                "policy": "default",
                "synthetic": True,
                "synthetic_label": "BASELINE" if not is_noise else "NOISE",
            },
        }

    return None


# =============================================================================
# ENDPOINT/EDR EVENTS (JSON format)
# =============================================================================


def generate_endpoint_event(
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate endpoint/EDR event."""
    principal_data = PRINCIPALS[principal]
    host = principal_data["normal_host"]
    ip = principal_data["normal_ip"]

    if is_attack and principal == "bob":
        # Attack chain events on WS-014
        events = []

        # Event 1: Attachment execution
        events.append(
            {
                "event_id": generate_event_id("EDR", 100),
                "timestamp": iso_timestamp(ATTACHMENT_OPEN),
                "event_type": "process_start",
                "host": {
                    "hostname": host,
                    "ip": ip,
                    "os": "Windows 10 Enterprise",
                    "agent_version": "5.2.1",
                },
                "process": {
                    "pid": 4832,
                    "ppid": 1204,
                    "name": "AcroRd32.exe",
                    "path": "C:\\Program Files\\Adobe\\Acrobat Reader DC\\Reader\\AcroRd32.exe",
                    "cmdline": '"C:\\Program Files\\Adobe\\Acrobat Reader DC\\Reader\\AcroRd32.exe" "C:\\Users\\bob\\Downloads\\Invoice_INV-2026-9847.pdf.exe"',
                    "user": "bob",
                    "integrity_level": "medium",
                },
                "file": {
                    "path": "C:\\Users\\bob\\Downloads\\Invoice_INV-2026-9847.pdf.exe",
                    "name": "Invoice_INV-2026-9847.pdf.exe",
                    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                },
                "detection": {
                    "rule": None,
                    "severity": None,
                    "action": "allowed",
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "ATTACHMENT_EXECUTION",
                },
            }
        )

        # Event 2: PowerShell spawned (child of the PDF reader - suspicious!)
        events.append(
            {
                "event_id": generate_event_id("EDR", 101),
                "timestamp": iso_timestamp(POWERSHELL_SPAWN),
                "event_type": "process_start",
                "host": {
                    "hostname": host,
                    "ip": ip,
                    "os": "Windows 10 Enterprise",
                    "agent_version": "5.2.1",
                },
                "process": {
                    "pid": 5124,
                    "ppid": 4832,  # Child of AcroRd32 - HIGHLY SUSPICIOUS
                    "name": "powershell.exe",
                    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "cmdline": "powershell.exe -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAxADgANQAuADIAMwA0AC4ANwAyAC4AMQA5AC8AcwB0AGEAZwBlAC4AcABzADEAJwApAA==",
                    "user": "bob",
                    "integrity_level": "medium",
                },
                "detection": {
                    "rule": "Suspicious Parent-Child Process",
                    "severity": "high",
                    "action": "alerted",
                    "technique": "T1059.001",  # ATT&CK: PowerShell
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "POWERSHELL_SPAWN",
                },
            }
        )

        # Event 3: PowerShell downloads payload
        events.append(
            {
                "event_id": generate_event_id("EDR", 102),
                "timestamp": iso_timestamp(POWERSHELL_SPAWN + timedelta(seconds=5)),
                "event_type": "network_connection",
                "host": {
                    "hostname": host,
                    "ip": ip,
                },
                "network": {
                    "direction": "outbound",
                    "remote_ip": NETWORK["external"]["C2_SERVER"],
                    "remote_port": 443,
                    "local_port": 49152 + (hash(str(timestamp)) % 10000),
                    "protocol": "tcp",
                },
                "process": {
                    "pid": 5124,
                    "name": "powershell.exe",
                    "user": "bob",
                },
                "detection": {
                    "rule": None,
                    "severity": None,
                    "action": "allowed",
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "C2_DOWNLOAD",
                },
            }
        )

        return events  # Return list for attack chain

    if is_baseline or is_noise:
        # Normal endpoint activity
        processes = [
            "explorer.exe",
            "chrome.exe",
            "outlook.exe",
            "excel.exe",
            "teams.exe",
        ]

        return {
            "event_id": generate_event_id(
                "EDR", hash(f"{principal}-{timestamp}") % 10000
            ),
            "timestamp": iso_timestamp(timestamp),
            "event_type": "process_start",
            "host": {
                "hostname": host,
                "ip": ip,
                "os": "Windows 10 Enterprise",
                "agent_version": "5.2.1",
            },
            "process": {
                "pid": 1000 + (hash(f"{principal}-{timestamp}-pid") % 60000),
                "ppid": 4 + (hash(f"{principal}-{timestamp}-ppid") % 1000),
                "name": processes[
                    hash(f"{principal}-{timestamp}-proc") % len(processes)
                ],
                "user": principal,
                "integrity_level": "medium",
            },
            "detection": {
                "rule": None,
                "severity": None,
                "action": "allowed",
            },
            "metadata": {
                "synthetic": True,
                "synthetic_label": "BASELINE" if not is_noise else "NOISE",
            },
        }

    return None


# =============================================================================
# FIREWALL EVENTS (CEF format - Common Event Format)
# =============================================================================


def generate_firewall_event(
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate firewall event in CEF format."""
    principal_data = PRINCIPALS[principal]
    src_ip = principal_data["normal_ip"]

    if is_attack and principal == "bob":
        # Determine which attack event based on timestamp
        if abs((timestamp - C2_CONNECTION).total_seconds()) < 60:
            # C2 connection from WS-014
            return {
                "format": "CEF",
                "raw": generate_cef_raw(
                    timestamp,
                    severity=5,
                    device_vendor="Palo Alto Networks",
                    device_product="PA-5200",
                    device_version="10.2.3",
                    signature_id="THREAT-OUTBOUND",
                    name="Outbound Connection to Known Malicious IP",
                    severity_label="Medium",
                    source_ip=src_ip,
                    destination_ip=NETWORK["external"]["C2_SERVER"],
                    destination_port=443,
                    protocol="tcp",
                    action="allowed",  # Not blocked - zero-day C2
                    bytes_sent=15420,
                    bytes_received=89234,
                    additional={
                        "src_host": principal_data["normal_host"],
                        "dst_country": "RU",
                        "threat_category": "c2",
                        "synthetic": True,
                        "synthetic_label": "C2_CONNECTION",
                    },
                ),
                "parsed": {
                    "event_id": generate_event_id("FW", 200),
                    "timestamp": iso_timestamp(timestamp),
                    "source_ip": src_ip,
                    "source_host": principal_data["normal_host"],
                    "destination_ip": NETWORK["external"]["C2_SERVER"],
                    "destination_port": 443,
                    "protocol": "tcp",
                    "action": "allowed",
                    "bytes_sent": 15420,
                    "bytes_received": 89234,
                    "threat_category": "c2",
                    "synthetic": True,
                    "synthetic_label": "C2_CONNECTION",
                },
            }

        elif abs((timestamp - SMB_LATERAL).total_seconds()) < 60:
            # SMB lateral movement to SRV-DB-01
            return {
                "format": "CEF",
                "raw": generate_cef_raw(
                    timestamp,
                    severity=3,
                    device_vendor="Palo Alto Networks",
                    device_product="PA-5200",
                    device_version="10.2.3",
                    signature_id="LATERAL-SMB",
                    name="SMB Connection to Database Server",
                    severity_label="Low",
                    source_ip=src_ip,
                    destination_ip=NETWORK["servers"]["SRV-DB-01"],
                    destination_port=445,
                    protocol="tcp",
                    action="allowed",
                    bytes_sent=245000,
                    bytes_received=1890000,
                    additional={
                        "src_host": principal_data["normal_host"],
                        "dst_host": "SRV-DB-01",
                        "application": "smb",
                        "synthetic": True,
                        "synthetic_label": "SMB_LATERAL",
                    },
                ),
                "parsed": {
                    "event_id": generate_event_id("FW", 201),
                    "timestamp": iso_timestamp(timestamp),
                    "source_ip": src_ip,
                    "source_host": principal_data["normal_host"],
                    "destination_ip": NETWORK["servers"]["SRV-DB-01"],
                    "destination_port": 445,
                    "protocol": "tcp",
                    "action": "allowed",
                    "bytes_sent": 245000,
                    "bytes_received": 1890000,
                    "application": "smb",
                    "synthetic": True,
                    "synthetic_label": "SMB_LATERAL",
                },
            }

        elif abs((timestamp - DATA_TRANSFER).total_seconds()) < 60:
            # Large outbound data transfer
            return {
                "format": "CEF",
                "raw": generate_cef_raw(
                    timestamp,
                    severity=7,
                    device_vendor="Palo Alto Networks",
                    device_product="PA-5200",
                    device_version="10.2.3",
                    signature_id="EXFIL-LARGE",
                    name="Large Outbound Data Transfer",
                    severity_label="High",
                    source_ip=NETWORK["servers"]["SRV-DB-01"],
                    destination_ip=NETWORK["external"]["C2_SERVER"],
                    destination_port=443,
                    protocol="tcp",
                    action="allowed",
                    bytes_sent=524288000,  # 500 MB
                    bytes_received=1024,
                    additional={
                        "src_host": "SRV-DB-01",
                        "dst_country": "RU",
                        "duration": 3600,
                        "synthetic": True,
                        "synthetic_label": "DATA_EXFILTRATION",
                    },
                ),
                "parsed": {
                    "event_id": generate_event_id("FW", 202),
                    "timestamp": iso_timestamp(timestamp),
                    "source_ip": NETWORK["servers"]["SRV-DB-01"],
                    "source_host": "SRV-DB-01",
                    "destination_ip": NETWORK["external"]["C2_SERVER"],
                    "destination_port": 443,
                    "protocol": "tcp",
                    "action": "allowed",
                    "bytes_sent": 524288000,
                    "bytes_received": 1024,
                    "duration": 3600,
                    "synthetic": True,
                    "synthetic_label": "DATA_EXFILTRATION",
                },
            }

    if is_decoy and principal == "admin-backup":
        # Legitimate backup job - looks like bulk transfer
        return {
            "format": "CEF",
            "raw": generate_cef_raw(
                DECOY_BACKUP,
                severity=4,
                device_vendor="Palo Alto Networks",
                device_product="PA-5200",
                device_version="10.2.3",
                signature_id="BACKUP-LARGE",
                name="Large Outbound Backup Transfer",
                severity_label="Medium",
                source_ip=NETWORK["servers"]["SRV-BACKUP-01"],
                destination_ip=NETWORK["external"]["LEGIT_SAAS"],
                destination_port=443,
                protocol="tcp",
                action="allowed",
                bytes_sent=314572800,  # 300 MB
                bytes_received=2048,
                additional={
                    "src_host": "SRV-BACKUP-01",
                    "dst_country": "US",
                    "application": "backup-service",
                    "synthetic": True,
                    "synthetic_label": "DECOY_BACKUP",
                },
            ),
            "parsed": {
                "event_id": generate_event_id("FW", 900),
                "timestamp": iso_timestamp(DECOY_BACKUP),
                "source_ip": NETWORK["servers"]["SRV-BACKUP-01"],
                "source_host": "SRV-BACKUP-01",
                "destination_ip": NETWORK["external"]["LEGIT_SAAS"],
                "destination_port": 443,
                "protocol": "tcp",
                "action": "allowed",
                "bytes_sent": 314572800,
                "bytes_received": 2048,
                "application": "backup-service",
                "synthetic": True,
                "synthetic_label": "DECOY_BACKUP",
            },
        }

    if is_baseline or is_noise:
        # Normal firewall activity
        dest_ips = list(NETWORK["servers"].values()) + list(
            NETWORK["external"].values()
        )

        return {
            "format": "CEF",
            "raw": generate_cef_raw(
                timestamp,
                severity=1,
                device_vendor="Palo Alto Networks",
                device_product="PA-5200",
                device_version="10.2.3",
                signature_id="NORMAL-TRAFFIC",
                name="Normal Network Traffic",
                severity_label="Informational",
                source_ip=src_ip,
                destination_ip=dest_ips[
                    hash(f"{principal}-{timestamp}") % len(dest_ips)
                ],
                destination_port=80 + (hash(f"{principal}-{timestamp}-port") % 65000),
                protocol=["tcp", "udp"][hash(f"{principal}-{timestamp}-proto") % 2],
                action="allowed",
                bytes_sent=1000 + (hash(f"{principal}-{timestamp}-bs") % 100000),
                bytes_received=2000 + (hash(f"{principal}-{timestamp}-br") % 200000),
                additional={
                    "synthetic": True,
                    "synthetic_label": "BASELINE" if not is_noise else "NOISE",
                },
            ),
            "parsed": {
                "event_id": generate_event_id(
                    "FW", hash(f"{principal}-{timestamp}") % 10000
                ),
                "timestamp": iso_timestamp(timestamp),
                "source_ip": src_ip,
                "destination_port": 80
                + (hash(f"{principal}-{timestamp}-port") % 65000),
                "protocol": ["tcp", "udp"][hash(f"{principal}-{timestamp}-proto") % 2],
                "action": "allowed",
                "synthetic": True,
                "synthetic_label": "BASELINE" if not is_noise else "NOISE",
            },
        }

    return None


def generate_cef_raw(
    timestamp: datetime,
    severity: int,
    device_vendor: str,
    device_product: str,
    device_version: str,
    signature_id: str,
    name: str,
    severity_label: str,
    source_ip: str,
    destination_ip: str,
    destination_port: int,
    protocol: str,
    action: str,
    bytes_sent: int,
    bytes_received: int,
    additional: dict[str, Any] | None = None,
) -> str:
    """Generate CEF formatted log line."""
    # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extended
    cef_version = "0"
    extended = (
        f"src={source_ip} dst={destination_ip} spt=0 dpt={destination_port} "
        f"proto={protocol} act={action} sbytes={bytes_sent} rbytes={bytes_received}"
    )

    if additional:
        for key, value in additional.items():
            extended += f" {key}={value}"

    return (
        f"{syslog_timestamp(timestamp)} fw-gw-01 "
        f"CEF:{cef_version}|{device_vendor}|{device_product}|{device_version}|"
        f"{signature_id}|{name}|{severity}|{extended}"
    )


# =============================================================================
# IDS/SURICATA EVENTS (EVE JSON format)
# =============================================================================


def generate_ids_event(
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate Suricata EVE JSON event."""
    principal_data = PRINCIPALS[principal]
    src_ip = principal_data["normal_ip"]

    if is_attack and principal == "bob":
        # Determine which attack event based on timestamp
        if abs((timestamp - C2_CONNECTION).total_seconds()) < 60:
            # C2 detection
            return {
                "timestamp": iso_timestamp(timestamp),
                "event_type": "alert",
                "src_ip": src_ip,
                "src_port": 49152 + (hash(str(timestamp)) % 10000),
                "dest_ip": NETWORK["external"]["C2_SERVER"],
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2026001,
                    "category": "trojan-activity",
                    "severity": 1,
                    "signature": "ET POLICY Possible PowerShell Download from External IP",
                    "gid": 1,
                    "rev": 3,
                },
                "http": None,
                "tls": {
                    "subject": "CN=185.234.72.19",
                    "issuerdn": "CN=Self-Signed",
                    "fingerprint": "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
                },
                "flow": {
                    "pkts_toserver": 45,
                    "pkts_toclient": 120,
                    "bytes_toserver": 15420,
                    "bytes_toclient": 89234,
                    "start": iso_timestamp(timestamp - timedelta(seconds=1)),
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "C2_ALERT",
                },
            }

        elif abs((timestamp - SMB_LATERAL).total_seconds()) < 60:
            # SMB lateral movement detection
            return {
                "timestamp": iso_timestamp(timestamp),
                "event_type": "alert",
                "src_ip": src_ip,
                "src_port": 49200 + (hash(str(timestamp)) % 10000),
                "dest_ip": NETWORK["servers"]["SRV-DB-01"],
                "dest_port": 445,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2026002,
                    "category": "attempted-recon",
                    "severity": 2,
                    "signature": "ET POLICY SMB2 NT Create AndX Request For an Executable File",
                    "gid": 1,
                    "rev": 2,
                },
                "smb": {
                    "dialect": "3.1.1",
                    "command": "NT_CREATE_ANDX",
                },
                "flow": {
                    "pkts_toserver": 200,
                    "pkts_toclient": 150,
                    "bytes_toserver": 245000,
                    "bytes_toclient": 1890000,
                    "start": iso_timestamp(timestamp - timedelta(seconds=5)),
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "SMB_LATERAL_ALERT",
                },
            }

    if is_decoy and principal == "admin-backup":
        # Backup traffic - might trigger alerts but benign
        return {
            "timestamp": iso_timestamp(DECOY_BACKUP),
            "event_type": "alert",
            "src_ip": NETWORK["servers"]["SRV-BACKUP-01"],
            "src_port": 50000,
            "dest_ip": NETWORK["external"]["LEGIT_SAAS"],
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature_id": 2026003,
                "category": "misc-activity",
                "severity": 3,
                "signature": "ET POLICY Large Outbound Data Transfer",
                "gid": 1,
                "rev": 1,
            },
            "flow": {
                "pkts_toserver": 250000,
                "pkts_toclient": 5000,
                "bytes_toserver": 314572800,
                "bytes_toclient": 2048,
                "start": iso_timestamp(DECOY_BACKUP - timedelta(minutes=30)),
            },
            "metadata": {
                "synthetic": True,
                "synthetic_label": "DECOY_BACKUP_ALERT",
            },
        }

    if is_baseline or is_noise:
        # Normal IDS traffic (mostly flow records, few alerts)
        if hash(f"{principal}-{timestamp}-alert") % 20 == 0:
            # Occasional benign alert
            return {
                "timestamp": iso_timestamp(timestamp),
                "event_type": "alert",
                "src_ip": src_ip,
                "src_port": 1024 + (hash(f"{principal}-{timestamp}") % 64000),
                "dest_ip": NETWORK["external"]["LEGIT_CDN"],
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2026010,
                    "category": "misc-activity",
                    "severity": 3,
                    "signature": "ET INFO Observed DNS Query for Dynamic DNS Domain",
                    "gid": 1,
                    "rev": 1,
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "BASELINE" if not is_noise else "NOISE",
                },
            }
        else:
            # Normal flow record
            return {
                "timestamp": iso_timestamp(timestamp),
                "event_type": "flow",
                "src_ip": src_ip,
                "src_port": 1024 + (hash(f"{principal}-{timestamp}") % 64000),
                "dest_ip": NETWORK["external"]["LEGIT_CDN"],
                "dest_port": 443,
                "proto": "TCP",
                "flow": {
                    "pkts_toserver": 10 + (hash(f"{principal}-{timestamp}-p") % 100),
                    "pkts_toclient": 20 + (hash(f"{principal}-{timestamp}-q") % 200),
                    "bytes_toserver": 1000
                    + (hash(f"{principal}-{timestamp}-r") % 10000),
                    "bytes_toclient": 5000
                    + (hash(f"{principal}-{timestamp}-s") % 50000),
                    "start": iso_timestamp(timestamp),
                    "end": iso_timestamp(timestamp + timedelta(seconds=30)),
                },
                "metadata": {
                    "synthetic": True,
                    "synthetic_label": "BASELINE" if not is_noise else "NOISE",
                },
            }

    return None


# =============================================================================
# AUTH/AD EVENTS (JSON format)
# =============================================================================


def generate_auth_event(
    principal: str,
    timestamp: datetime,
    is_baseline: bool = False,
    is_noise: bool = False,
    is_attack: bool = False,
    is_decoy: bool = False,
) -> dict[str, Any] | None:
    """Generate Active Directory authentication event."""
    principal_data = PRINCIPALS[principal]

    if is_attack and principal == "bob" and timestamp >= ADMIN_LOGIN:
        # New admin session on SRV-DB-01 (attacker using compromised creds)
        return {
            "event_id": generate_event_id("AUTH", 300),
            "timestamp": iso_timestamp(timestamp),
            "event_type": "logon_success",
            "domain": "ACME-CORP.LOCAL",
            "account": {
                "name": "bob",
                "type": "user",
                "sid": "S-1-5-21-1234567890-1234567890-1234567890-1104",
            },
            "logon": {
                "type": "network",
                "id": 3,
                "guid": "12345678-1234-1234-1234-123456789abc",
            },
            "source": {
                "ip": NETWORK["workstations"]["WS-014"],
                "hostname": "WS-014",
            },
            "target": {
                "hostname": "SRV-DB-01",
                "ip": NETWORK["servers"]["SRV-DB-01"],
            },
            "privileges": ["SeRemoteInteractiveLogonRight"],
            "process": {
                "name": "lsass.exe",
                "pid": 800,
            },
            "metadata": {
                "synthetic": True,
                "synthetic_label": "ATTACK_ADMIN_LOGIN",
            },
        }

    if is_decoy and principal == "admin-backup":
        # Legitimate admin backup login
        return {
            "event_id": generate_event_id("AUTH", 900),
            "timestamp": iso_timestamp(DECOY_BACKUP - timedelta(minutes=5)),
            "event_type": "logon_success",
            "domain": "ACME-CORP.LOCAL",
            "account": {
                "name": "admin-backup",
                "type": "service",
                "sid": "S-1-5-21-1234567890-1234567890-1234567890-2000",
            },
            "logon": {
                "type": "service",
                "id": 5,
                "guid": "87654321-4321-4321-4321-cba987654321",
            },
            "source": {
                "ip": NETWORK["servers"]["SRV-BACKUP-01"],
                "hostname": "SRV-BACKUP-01",
            },
            "target": {
                "hostname": "SRV-DB-01",
                "ip": NETWORK["servers"]["SRV-DB-01"],
            },
            "privileges": ["SeBackupPrivilege", "SeRestorePrivilege"],
            "process": {
                "name": "backup-service.exe",
                "pid": 4200,
            },
            "metadata": {
                "synthetic": True,
                "synthetic_label": "DECOY_BACKUP_LOGIN",
            },
        }

    if is_baseline or is_noise:
        # Normal authentication activity
        logon_types = [2, 3, 7, 10]  # Interactive, Network, Unlock, RemoteInteractive
        target_hosts = list(NETWORK["servers"].keys())

        return {
            "event_id": generate_event_id(
                "AUTH", hash(f"{principal}-{timestamp}") % 10000
            ),
            "timestamp": iso_timestamp(timestamp),
            "event_type": "logon_success",
            "domain": "ACME-CORP.LOCAL",
            "account": {
                "name": principal,
                "type": "service"
                if "svc" in principal or "admin" in principal
                else "user",
                "sid": f"S-1-5-21-1234567890-1234567890-1234567890-{hash(principal) % 9000 + 1000}",
            },
            "logon": {
                "type": "network"
                if "svc" in principal or "admin" in principal
                else "interactive",
                "id": logon_types[hash(f"{principal}-{timestamp}") % len(logon_types)],
            },
            "source": {
                "ip": principal_data["normal_ip"],
                "hostname": principal_data["normal_host"],
            },
            "target": {
                "hostname": target_hosts[
                    hash(f"{principal}-{timestamp}-host") % len(target_hosts)
                ],
                "ip": NETWORK["servers"][
                    target_hosts[
                        hash(f"{principal}-{timestamp}-host") % len(target_hosts)
                    ]
                ],
            },
            "privileges": [],
            "process": {
                "name": "lsass.exe",
                "pid": 800,
            },
            "metadata": {
                "synthetic": True,
                "synthetic_label": "BASELINE" if not is_noise else "NOISE",
            },
        }

    return None


# =============================================================================
# MAIN GENERATION FUNCTION
# =============================================================================


def generate_all_events() -> dict[str, list[dict[str, Any]]]:
    """Generate all events for the breach scenario."""
    all_events = {
        "email": [],
        "endpoint": [],
        "firewall": [],
        "ids": [],
        "auth": [],
    }

    # Generate baseline for all principals (3 days before attack)
    for principal in PRINCIPALS:
        for source_type in all_events:
            baseline = generate_baseline_events(principal, source_type, days=3)
            all_events[source_type].extend(baseline)

    # Generate attack chain events
    # 1. Phishing email to bob
    phishing_email = generate_email_event("bob", ATTACK_START, is_attack=True)
    if phishing_email:
        all_events["email"].append(phishing_email)

    # 2. Endpoint events (attachment + powershell + c2)
    endpoint_attack = generate_endpoint_event("bob", ATTACHMENT_OPEN, is_attack=True)
    if endpoint_attack:
        all_events["endpoint"].extend(endpoint_attack)

    # 3. Firewall events (C2, SMB, data exfil)
    fw_c2 = generate_firewall_event("bob", C2_CONNECTION, is_attack=True)
    if fw_c2:
        all_events["firewall"].append(fw_c2)

    fw_smb = generate_firewall_event("bob", SMB_LATERAL, is_attack=True)
    if fw_smb:
        all_events["firewall"].append(fw_smb)

    fw_exfil = generate_firewall_event("bob", DATA_TRANSFER, is_attack=True)
    if fw_exfil:
        all_events["firewall"].append(fw_exfil)

    # 4. IDS alerts (C2, SMB)
    ids_c2 = generate_ids_event("bob", C2_CONNECTION, is_attack=True)
    if ids_c2:
        all_events["ids"].append(ids_c2)

    ids_smb = generate_ids_event("bob", SMB_LATERAL, is_attack=True)
    if ids_smb:
        all_events["ids"].append(ids_smb)

    # 5. Auth events (admin login on DB server)
    auth_attack = generate_auth_event("bob", ADMIN_LOGIN, is_attack=True)
    if auth_attack:
        all_events["auth"].append(auth_attack)

    # Generate decoy events
    decoy_fw = generate_firewall_event("admin-backup", DECOY_BACKUP, is_decoy=True)
    if decoy_fw:
        all_events["firewall"].append(decoy_fw)

    decoy_ids = generate_ids_event("admin-backup", DECOY_BACKUP, is_decoy=True)
    if decoy_ids:
        all_events["ids"].append(decoy_ids)

    decoy_auth = generate_auth_event("admin-backup", DECOY_BACKUP, is_decoy=True)
    if decoy_auth:
        all_events["auth"].append(decoy_auth)

    # Sort all events by timestamp
    for source_type in all_events:
        all_events[source_type].sort(key=lambda x: x.get("timestamp", ""))

    return all_events


def generate_ground_truth(events: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Generate ground truth JSON for the scenario."""

    # Extract attack event IDs (deduplicated)
    attack_event_ids_set: set[str] = set()
    attack_entities_set: set[tuple[str, str]] = set()
    attack_techniques_set: set[str] = set()

    # Email: phishing
    for evt in events["email"]:
        if evt.get("metadata", {}).get("synthetic_label") == "ATTACK_PHISHING":
            attack_event_ids_set.add(evt["event_id"])
            attack_entities_set.add(("email", evt["sender"]))
            attack_entities_set.add(("user", "bob"))
            attack_techniques_set.add("T1566.001")  # Phishing: Spearphishing Attachment

    # Endpoint: attachment + powershell + c2
    for evt in events["endpoint"]:
        label = evt.get("metadata", {}).get("synthetic_label", "")
        if label in ["ATTACHMENT_EXECUTION", "POWERSHELL_SPAWN", "C2_DOWNLOAD"]:
            attack_event_ids_set.add(evt["event_id"])
            if label == "POWERSHELL_SPAWN":
                attack_entities_set.add(("process", "powershell.exe"))
                attack_techniques_set.add("T1059.001")
            elif label == "C2_DOWNLOAD":
                attack_techniques_set.add("T1071.001")
            elif label == "ATTACHMENT_EXECUTION":
                attack_techniques_set.add("T1204.002")  # User Execution: Malicious File

    # Firewall: C2, SMB, exfil
    for evt in events["firewall"]:
        label = evt.get("parsed", {}).get("synthetic_label", "")
        if label in ["C2_CONNECTION", "SMB_LATERAL", "DATA_EXFILTRATION"]:
            attack_event_ids_set.add(evt["parsed"]["event_id"])
            if label == "C2_CONNECTION":
                attack_entities_set.add(("ip", NETWORK["external"]["C2_SERVER"]))
                attack_techniques_set.add("T1071.001")
            elif label == "SMB_LATERAL":
                attack_entities_set.add(("host", "SRV-DB-01"))
                attack_techniques_set.add("T1021.002")
            elif label == "DATA_EXFILTRATION":
                attack_techniques_set.add("T1041")

    # IDS: alerts
    for evt in events["ids"]:
        label = evt.get("metadata", {}).get("synthetic_label", "")
        if label in ["C2_ALERT", "SMB_LATERAL_ALERT"]:
            evt_id = evt.get("event_id") or str(
                evt.get("alert", {}).get("signature_id", "")
            )
            if evt_id:
                attack_event_ids_set.add(evt_id)
            if label == "C2_ALERT":
                attack_techniques_set.add("T1071.001")
            elif label == "SMB_LATERAL_ALERT":
                attack_techniques_set.add("T1021.002")

    # Auth: admin login
    for evt in events["auth"]:
        label = evt.get("metadata", {}).get("synthetic_label", "")
        if label == "ATTACK_ADMIN_LOGIN":
            attack_event_ids_set.add(evt["event_id"])
            attack_entities_set.add(("host", "SRV-DB-01"))
            attack_techniques_set.add("T1078")  # Valid Accounts

    # Convert to lists
    attack_event_ids = sorted(attack_event_ids_set)
    attack_entities = [{"type": t, "value": v} for t, v in sorted(attack_entities_set)]
    attack_techniques = sorted(attack_techniques_set)

    # Decoy event IDs (deduplicated, filter empty strings)
    decoy_event_ids_set: set[str] = set()
    for evt in events["firewall"]:
        if evt.get("parsed", {}).get("synthetic_label") == "DECOY_BACKUP":
            decoy_event_ids_set.add(evt["parsed"]["event_id"])
    for evt in events["ids"]:
        if evt.get("metadata", {}).get("synthetic_label") == "DECOY_BACKUP_ALERT":
            evt_id = evt.get("event_id", "")
            if evt_id:
                decoy_event_ids_set.add(evt_id)
    for evt in events["auth"]:
        if evt.get("metadata", {}).get("synthetic_label") == "DECOY_BACKUP_LOGIN":
            decoy_event_ids_set.add(evt["event_id"])
    decoy_event_ids = sorted(decoy_event_ids_set)

    # Calculate noise ratio
    total_events = sum(len(events[source]) for source in events)
    noise_events = sum(
        1
        for source in events
        for evt in events[source]
        if evt.get("metadata", {}).get("synthetic_label") == "NOISE"
    )
    noise_ratio = noise_events / total_events if total_events > 0 else 0

    return {
        "$schema": "ground_truth_v1",
        "synthetic": True,
        "generated_at": iso_timestamp(datetime.now(UTC)),
        "scenario": {
            "name": "Phishing to Data Exfiltration",
            "description": (
                "Phishing email to bob with malicious attachment -> "
                "bob opens it on WS-014 -> powershell spawned -> "
                "outbound C2 connection to public IP -> "
                "SMB lateral movement to SRV-DB-01 -> "
                "new admin login on SRV-DB-01 -> "
                "large outbound transfer"
            ),
            "base_date": iso_timestamp(BASE_DATE),
            "attack_start": iso_timestamp(ATTACK_START),
            "attack_end": iso_timestamp(DATA_TRANSFER + timedelta(hours=1)),
        },
        "principals": {
            name: {
                "email": data["email"],
                "normal_ip": data["normal_ip"],
                "normal_host": data["normal_host"],
                "department": data["department"],
            }
            for name, data in PRINCIPALS.items()
        },
        "attack_path": {
            "event_ids": attack_event_ids,
            "entities": attack_entities,
            "attack_techniques": attack_techniques,
            "timeline": [
                {
                    "timestamp": iso_timestamp(ATTACK_START),
                    "event": "Phishing email received",
                    "technique": "T1566.001",
                },
                {
                    "timestamp": iso_timestamp(ATTACHMENT_OPEN),
                    "event": "Malicious attachment executed",
                    "technique": "T1204.002",
                },
                {
                    "timestamp": iso_timestamp(POWERSHELL_SPAWN),
                    "event": "PowerShell spawned from PDF reader",
                    "technique": "T1059.001",
                },
                {
                    "timestamp": iso_timestamp(C2_CONNECTION),
                    "event": "C2 connection established",
                    "technique": "T1071.001",
                },
                {
                    "timestamp": iso_timestamp(SMB_LATERAL),
                    "event": "SMB lateral movement to DB server",
                    "technique": "T1021.002",
                },
                {
                    "timestamp": iso_timestamp(ADMIN_LOGIN),
                    "event": "Admin login on SRV-DB-01",
                    "technique": "T1078",
                },
                {
                    "timestamp": iso_timestamp(DATA_TRANSFER),
                    "event": "Large data exfiltration",
                    "technique": "T1041",
                },
            ],
        },
        "decoy_events": {
            "event_ids": decoy_event_ids,
            "description": "Legitimate admin backup job that appears suspicious (bulk transfer)",
        },
        "statistics": {
            "total_events": total_events,
            "noise_events": noise_events,
            "noise_ratio": round(noise_ratio, 4),
            "attack_events": len(attack_event_ids),
            "decoy_events": len(decoy_event_ids),
            "baseline_days": 3,
        },
        "source_files": {
            "email_gateway": "email_gateway.json",
            "endpoint_edr": "endpoint_edr.json",
            "firewall": "firewall.syslog",
            "ids_suricata": "ids_suricata.json",
            "auth_ad": "auth_ad.json",
        },
    }


def write_output_files(
    events: dict[str, list[dict[str, Any]]], ground_truth: dict[str, Any]
) -> None:
    """Write all output files."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Email gateway (JSON)
    email_data = {
        "$schema": "email_gateway_v1",
        "synthetic": True,
        "source": "email_gateway",
        "events": events["email"],
    }
    email_content = json.dumps(email_data, indent=2)
    (OUTPUT_DIR / "email_gateway.json").write_text(email_content)
    print(
        f"  email_gateway.json: {len(events['email'])} events, {compute_sha256(email_content)[:16]}..."
    )

    # Endpoint/EDR (JSON)
    endpoint_data = {
        "$schema": "endpoint_edr_v1",
        "synthetic": True,
        "source": "endpoint_edr",
        "events": events["endpoint"],
    }
    endpoint_content = json.dumps(endpoint_data, indent=2)
    (OUTPUT_DIR / "endpoint_edr.json").write_text(endpoint_content)
    print(
        f"  endpoint_edr.json: {len(events['endpoint'])} events, {compute_sha256(endpoint_content)[:16]}..."
    )

    # Firewall (CEF syslog format)
    firewall_lines = []
    for evt in events["firewall"]:
        firewall_lines.append(evt["raw"])
    firewall_content = "\n".join(firewall_lines) + "\n"
    (OUTPUT_DIR / "firewall.syslog").write_text(firewall_content)
    print(
        f"  firewall.syslog: {len(events['firewall'])} events, {compute_sha256(firewall_content)[:16]}..."
    )

    # IDS/Suricata (EVE JSON - one JSON object per line)
    ids_lines = []
    for evt in events["ids"]:
        ids_lines.append(json.dumps(evt))
    ids_content = "\n".join(ids_lines) + "\n"
    (OUTPUT_DIR / "ids_suricata.json").write_text(ids_content)
    print(
        f"  ids_suricata.json: {len(events['ids'])} events, {compute_sha256(ids_content)[:16]}..."
    )

    # Auth/AD (JSON)
    auth_data = {
        "$schema": "auth_ad_v1",
        "synthetic": True,
        "source": "active_directory",
        "events": events["auth"],
    }
    auth_content = json.dumps(auth_data, indent=2)
    (OUTPUT_DIR / "auth_ad.json").write_text(auth_content)
    print(
        f"  auth_ad.json: {len(events['auth'])} events, {compute_sha256(auth_content)[:16]}..."
    )

    # Ground truth
    gt_content = json.dumps(ground_truth, indent=2)
    (OUTPUT_DIR / "ground_truth.json").write_text(gt_content)
    print(f"  ground_truth.json: {compute_sha256(gt_content)[:16]}...")


def main() -> None:
    """Main entry point."""
    print("=" * 70)
    print("SYNTHETIC BREACH SCENARIO DATA GENERATOR")
    print("=" * 70)
    print()
    print("Story: Phishing -> Attachment -> PowerShell -> C2 -> SMB -> Exfil")
    print(f"Base date: {iso_timestamp(BASE_DATE)}")
    print(f"Output directory: {OUTPUT_DIR}")
    print()

    print("Generating events...")
    events = generate_all_events()

    print()
    print("Event counts by source:")
    for source, evts in events.items():
        print(f"  {source}: {len(evts)} events")

    print()
    print("Generating ground truth...")
    ground_truth = generate_ground_truth(events)

    print()
    print("Writing output files:")
    write_output_files(events, ground_truth)

    print()
    print("=" * 70)
    print("GROUND TRUTH SUMMARY")
    print("=" * 70)
    print(json.dumps(ground_truth, indent=2))
    print()
    print("=" * 70)
    print("GENERATION COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()
