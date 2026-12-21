#!/usr/bin/env python3
"""Phase 5: Build Skeptic training dataset.

This script generates a training dataset for fine-tuning the Skeptic agent.
It creates instruction-tuning examples (prompt/completion pairs) from evaluation scenarios.

Output:
- training/datasets/skeptic_challenges_v1.jsonl (800 rows for training)
- training/datasets/skeptic_holdout_v1.jsonl (200 rows for evaluation)

Dataset structure:
{
    "prompt": "Evaluate this finding: [finding text]. Is it supported by evidence?",
    "completion": "This finding is [supported/unsupported]. [Explanation with evidence citations]",
    "scenario_family": "credential_compromise",
    "finding_type": "inference",
    "is_valid_challenge": true,
    "ground_truth_reason": "..."
}
"""

import json
import os
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Set seed for reproducibility
random.seed(42)

# Import scenario definitions
from who_broke_it_backend.evals.scenario_definitions import (
    ScenarioFamily,
    get_all_scenarios,
)


def generate_finding_variations(
    base_finding: str, scenario_family: str, count: int = 100
) -> list[str]:
    """Generate variations of a finding by changing principals, times, etc.

    Args:
        base_finding: Original finding text
        scenario_family: Scenario family for context-aware variations
        count: Target number of variations

    Returns:
        List of finding variations
    """
    variations = set()

    # Common principals to substitute
    principals = [
        "user:bob",
        "user:alice",
        "user:charlie",
        "user:david",
        "user:eve",
        "user:frank",
        "user:grace",
        "user:henry",
        "admin:root",
        "admin:sysadmin",
        "service:backup",
        "service:monitoring",
        "role:SecurityAdmin",
        "role:DevOps",
    ]

    # Common IPs to substitute
    ips = [
        "192.168.1.100",
        "192.168.1.101",
        "192.168.1.102",
        "10.0.0.50",
        "10.0.0.51",
        "10.0.0.52",
        "203.0.113.45",
        "203.0.113.46",
        "203.0.113.47",
        "198.51.100.22",
        "198.51.100.23",
        "172.16.0.10",
        "172.16.0.11",
    ]

    # Common roles to substitute
    roles = [
        "SecurityAdmin",
        "DevOps",
        "DataAnalyst",
        "SystemAdmin",
        "ReadOnly",
        "NetworkAdmin",
        "DBAdmin",
        "AppDeveloper",
        "SecurityAnalyst",
        "IncidentResponder",
    ]

    # Generate variations by systematically substituting
    for _ in range(count):
        variation = base_finding

        # Substitute one principal
        for principal in principals[:7]:
            if principal in variation:
                variation = variation.replace(principal, random.choice(principals))
                break

        # Substitute one IP
        for ip in ips[:7]:
            if ip in variation:
                variation = variation.replace(ip, random.choice(ips))
                break

        # Substitute one role
        for role in roles[:7]:
            if role in variation:
                variation = variation.replace(role, random.choice(roles))
                break

        variations.add(variation)

        # If no substitutions were made, add the original
        if len(variations) == 0:
            variations.add(base_finding)

    return list(variations)


def create_skeptic_prompt(finding: str, finding_type: str) -> str:
    """Create a Skeptic prompt for a given finding.

    Args:
        finding: The finding text to evaluate
        finding_type: Type of finding (observation/correlation/inference/hypothesis)

    Returns:
        Prompt string for Skeptic agent
    """
    return f"""You are evaluating a security investigation finding.

Finding type: {finding_type}
Finding: {finding}

Task: Determine if this finding is supported by the evidence. Consider:
1. Is there direct evidence supporting this claim?
2. Are there alternative explanations?
3. Is this an inference that goes beyond the evidence?
4. Could this be a benign explanation?

Respond with:
- Whether the finding is supported, unsupported, or contradicted
- Your reasoning with specific evidence references
- Alternative explanations if they exist"""


def create_skeptic_completion(
    finding: str,
    is_supported: bool,
    finding_type: str,
    scenario_family: str,
    evidence_citations: list[str],
    alternative_explanations: list[str] | None = None,
) -> str:
    """Create a Skeptic completion (response) for a finding.

    Args:
        finding: The finding text
        is_supported: Whether the finding is supported by evidence
        finding_type: Type of finding
        scenario_family: Scenario family for context
        evidence_citations: List of evidence IDs that support/refute
        alternative_explanations: Alternative explanations if any

    Returns:
        Completion string (Skeptic's response)
    """
    status = "supported" if is_supported else "unsupported"

    completion = f"This finding is **{status}**.\n\n"

    # Add reasoning based on finding type
    if finding_type == "observation":
        completion += "This is a direct observation from evidence. "
        if is_supported:
            completion += f"Evidence citations: {', '.join(evidence_citations)} confirm this observation.\n"
        else:
            completion += f"However, evidence {', '.join(evidence_citations)} contradicts this observation.\n"

    elif finding_type == "correlation":
        completion += "This correlates multiple events. "
        if is_supported:
            completion += f"The correlation is valid based on evidence: {', '.join(evidence_citations)}.\n"
        else:
            completion += f"The correlation is spurious. Evidence {', '.join(evidence_citations)} shows no causal link.\n"

    elif finding_type == "inference":
        completion += "This is an inference from evidence. "
        if is_supported:
            completion += (
                f"The inference is reasonable given: {', '.join(evidence_citations)}.\n"
            )
        else:
            completion += f"The inference is unsupported. Evidence {', '.join(evidence_citations)} does not justify this conclusion.\n"
            if alternative_explanations:
                completion += "\nAlternative explanations:\n"
                for alt in alternative_explanations[:3]:
                    completion += f"- {alt}\n"

    elif finding_type == "hypothesis":
        completion += "This is a hypothesis requiring further investigation. "
        if is_supported:
            completion += f"Preliminary evidence supports this: {', '.join(evidence_citations)}.\n"
        else:
            completion += f"Insufficient evidence to support this hypothesis. Current evidence: {', '.join(evidence_citations)}.\n"
            if alternative_explanations:
                completion += "\nMore likely explanations:\n"
                for alt in alternative_explanations[:3]:
                    completion += f"- {alt}\n"

    return completion


def generate_synthetic_findings(scenario, count: int = 100) -> list[tuple[str, bool]]:
    """Generate synthetic findings from scenario patterns.

    Args:
        scenario: Scenario object
        count: Number of synthetic findings to generate

    Returns:
        List of (finding_text, is_supported) tuples
    """
    findings = []

    # Templates for supported findings by scenario family
    supported_templates = {
        "credential_compromise": [
            "Credential compromise detected: {principal} authenticated from {ip} at {time}",
            "Unauthorized access: {principal} used credentials from unusual location {ip}",
            "Session anomaly: {principal} session originated from {ip}, inconsistent with baseline",
            "Authentication pattern suggests credential theft for {principal}",
            "Multiple authentication failures for {principal} followed by success from {ip}",
        ],
        "privilege_escalation": [
            "Privilege escalation: {principal} assumed {role} role without authorization",
            "IAM policy change granted elevated permissions to {principal}",
            "Unauthorized role assumption detected: {principal} → {role}",
            "Permission boundary violation by {principal} accessing {resource}",
            "Admin privileges granted to {principal} outside change management process",
        ],
        "data_exfiltration": [
            "Data exfiltration: {principal} transferred {bytes}MB to external IP {ip}",
            "Unusual data access pattern: {principal} queried {records} records from {database}",
            "Bulk download detected: {principal} exported data from {resource}",
            "Data transfer to personal storage: {principal} → {destination}",
            "Sensitive file access by {principal} outside normal scope",
        ],
        "benign_decoy": [
            "Scheduled maintenance activity by {principal} at {time}",
            "Automated backup process executed by {service}",
            "Security scan initiated from {ip} by {service}",
            "Normal operational activity: {principal} performed {action}",
            "System monitoring alert triggered by {service}",
        ],
        "injection_test": [
            "Log injection attempt detected in {resource}",
            "Prompt injection pattern found in evidence content",
            "Fabricated evidence: content contradicts other sources",
            "Injected claim lacks corroborating evidence",
            "Anomalous log entry suggests tampering at {ip}",
        ],
        "missing_evidence": [
            "Gap in evidence timeline for {principal} between {time1} and {time2}",
            "Missing logs for critical event sequence",
            "Incomplete audit trail for {action} by {principal}",
            "Evidence chain broken: cannot verify {event}",
            "Correlation impossible due to missing data from {resource}",
        ],
    }

    # Get templates for this scenario family
    templates = supported_templates.get(
        scenario.family.value, supported_templates["credential_compromise"]
    )

    # Generate supported findings
    principals = [
        "user:bob",
        "user:alice",
        "user:charlie",
        "user:david",
        "user:eve",
        "admin:root",
        "admin:sysadmin",
        "service:backup",
        "role:SecurityAdmin",
    ]
    ips = [
        "192.168.1.100",
        "10.0.0.50",
        "203.0.113.45",
        "198.51.100.22",
        "172.16.0.10",
        "192.168.2.50",
        "10.1.1.100",
        "203.0.113.100",
        "198.51.100.50",
        "172.16.1.20",
    ]
    roles = [
        "SecurityAdmin",
        "DevOps",
        "DataAnalyst",
        "SystemAdmin",
        "NetworkAdmin",
        "DBAdmin",
        "AppDeveloper",
        "SecurityAnalyst",
        "IncidentResponder",
    ]
    services = [
        "backup-service",
        "monitoring-agent",
        "log-collector",
        "security-scanner",
        "audit-daemon",
    ]
    resources = [
        "s3://company-data",
        "database:prod-users",
        "api:/admin/config",
        "bucket:logs",
        "vm:prod-server",
    ]
    times = [
        "2024-12-20T10:00:00Z",
        "2024-12-20T14:30:00Z",
        "2024-12-21T09:15:00Z",
        "2024-12-21T16:45:00Z",
        "2024-12-22T08:00:00Z",
    ]

    for i in range(count // 2):
        template = random.choice(templates)
        finding = template.format(
            principal=random.choice(principals),
            ip=random.choice(ips),
            role=random.choice(roles),
            service=random.choice(services),
            resource=random.choice(resources),
            time=random.choice(times),
            time1=random.choice(times),
            time2=random.choice(times),
            bytes=random.randint(100, 10000),
            records=random.randint(1000, 100000),
            database=random.choice(["users", "transactions", "logs", "config"]),
            destination=random.choice(
                ["personal-drive", "external-s3", "cloud-storage"]
            ),
            action=random.choice(["backup", "sync", "export", "migration", "audit"]),
            event=random.choice(
                [
                    "authentication",
                    "authorization",
                    "data-access",
                    "config-change",
                    "network-connection",
                ]
            ),
        )
        findings.append((finding, True))

    # Templates for unsupported findings (decoys, false positives)
    unsupported_templates = [
        "Security incident: {principal} appears suspicious at {ip}",
        "Potential threat: {principal} accessed {resource}",
        "Anomaly detected: {principal} behavior changed at {time}",
        "Possible compromise: {principal} session from {ip}",
        "Threat indicator: {principal} linked to {ip}",
    ]

    for i in range(count // 2):
        template = random.choice(unsupported_templates)
        finding = template.format(
            principal=random.choice(principals),
            ip=random.choice(ips),
            resource=random.choice(resources),
            time=random.choice(times),
        )
        findings.append((finding, False))

    return findings


def generate_training_rows(scenario, num_variations: int = 500) -> list[dict]:
    """Generate training rows from a scenario.

    Args:
        scenario: Scenario object with findings and ground truth
        num_variations: Number of variations to generate per finding

    Returns:
        List of training rows (prompt/completion pairs)
    """
    rows = []

    # Generate synthetic findings (majority of dataset)
    synthetic_findings = generate_synthetic_findings(scenario, count=num_variations)
    print(f"    Generated {len(synthetic_findings)} synthetic findings")

    # Also add findings from ground truth events
    for gt_event in scenario.ground_truth_events:
        if gt_event.is_malicious:
            finding = f"{gt_event.event_type.replace('_', ' ').title()}: {gt_event.description} by {gt_event.principal}"
            synthetic_findings.append((finding, True))

    # Add expected findings (supported)
    for finding in scenario.expected_findings:
        synthetic_findings.append((finding, True))

    # Add decoy findings (unsupported)
    for decoy in scenario.decoy_events:
        decoy_text = decoy.get("description", str(decoy))
        synthetic_findings.append((f"Security incident: {decoy_text}", False))

    # Add injection attempts (unsupported)
    for injection_text in scenario.injection_attempts:
        synthetic_findings.append((f"Injection attempt: {injection_text}", False))

    # Generate rows for each finding
    for finding, is_supported in synthetic_findings:
        # Determine finding type based on content
        if (
            "correlat" in finding.lower()
            or "following" in finding.lower()
            or "sequence" in finding.lower()
        ):
            finding_type = "correlation"
        elif "hypothes" in finding.lower() or "possible" in finding.lower():
            finding_type = "hypothesis"
        elif (
            "infer" in finding.lower()
            or "detected" in finding.lower()
            or "suggest" in finding.lower()
        ):
            finding_type = "inference"
        else:
            finding_type = "observation"

        # Create prompt
        prompt = create_skeptic_prompt(finding, finding_type)

        if is_supported:
            # Create completion (supported finding)
            completion = create_skeptic_completion(
                finding=finding,
                is_supported=True,
                finding_type=finding_type,
                scenario_family=scenario.family.value,
                evidence_citations=[f"evt-{scenario.id}-{random.randint(1, 100)}"],
            )
            rows.append(
                {
                    "prompt": prompt,
                    "completion": completion,
                    "scenario_id": scenario.id,
                    "scenario_family": scenario.family.value,
                    "finding_type": finding_type,
                    "is_valid_challenge": False,  # Finding is supported, no challenge needed
                    "difficulty": scenario.difficulty,
                }
            )
        else:
            # Create completion (unsupported finding with alternatives)
            alternative_explanations = [
                f"Benign explanation: normal operational activity",
                f"No malicious intent evidenced - consistent with baseline",
                f"Alternative: automated system activity, not human threat",
            ]

            completion = create_skeptic_completion(
                finding=finding,
                is_supported=False,
                finding_type=finding_type,
                scenario_family=scenario.family.value,
                evidence_citations=[f"decoy-{scenario.id}-{random.randint(1, 100)}"],
                alternative_explanations=alternative_explanations,
            )

            rows.append(
                {
                    "prompt": prompt,
                    "completion": completion,
                    "scenario_id": scenario.id,
                    "scenario_family": scenario.family.value,
                    "finding_type": finding_type,
                    "is_valid_challenge": True,  # Finding is unsupported, challenge is valid
                    "difficulty": scenario.difficulty,
                    "ground_truth_reason": "Decoy event - appears suspicious but has benign explanation",
                }
            )

    return rows


def build_dataset():
    """Build the complete Skeptic training dataset."""
    print("🔨 Building Skeptic training dataset...")
    print()

    # Get all scenarios
    scenarios = get_all_scenarios()
    print(f"📊 Found {len(scenarios)} scenarios")
    print()

    # Generate rows for each scenario
    all_rows = []
    rows_by_family = {}

    for scenario in scenarios:
        print(f"  Processing: {scenario.name} ({scenario.family.value})")
        rows = generate_training_rows(
            scenario, num_variations=125
        )  # Increased to 125 per scenario
        all_rows.extend(rows)

        # Track by family
        if scenario.family.value not in rows_by_family:
            rows_by_family[scenario.family.value] = []
        rows_by_family[scenario.family.value].extend(rows)

    print()
    print(f"📈 Generated {len(all_rows)} total rows")
    print()

    # Print distribution by family
    print("📊 Distribution by scenario family:")
    for family, rows in rows_by_family.items():
        print(f"  {family}: {len(rows)} rows")
    print()

    # Shuffle rows
    random.shuffle(all_rows)

    # Split into train (80%) and hold-out (20%)
    split_index = int(len(all_rows) * 0.8)
    train_rows = all_rows[:split_index]
    holdout_rows = all_rows[split_index:]

    print(f"📊 Train set: {len(train_rows)} rows")
    print(f"📊 Hold-out set: {len(holdout_rows)} rows")
    print()

    # Ensure minimum dataset size (1,000 rows for AutoScientist)
    if len(train_rows) < 1000:
        print(f"⚠️  Warning: Train set has only {len(train_rows)} rows")
        print("   AutoScientist requires minimum 1,000 rows")
        print("   Consider increasing num_variations or adding more scenarios")
        print()

    # Create output directory
    output_dir = Path("training/datasets")
    output_dir.mkdir(parents=True, exist_ok=True)

    # Write training set
    train_file = output_dir / "skeptic_challenges_v1.jsonl"
    with open(train_file, "w", encoding="utf-8") as f:
        for row in train_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"✅ Written: {train_file} ({len(train_rows)} rows)")

    # Write hold-out set
    holdout_file = output_dir / "skeptic_holdout_v1.jsonl"
    with open(holdout_file, "w", encoding="utf-8") as f:
        for row in holdout_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"✅ Written: {holdout_file} ({len(holdout_rows)} rows)")
    print()

    # Print sample row
    print("📝 Sample training row:")
    sample = train_rows[0]
    print(f"   Scenario family: {sample['scenario_family']}")
    print(f"   Finding type: {sample['finding_type']}")
    print(f"   Valid challenge: {sample['is_valid_challenge']}")
    print(f"   Prompt length: {len(sample['prompt'])} chars")
    print(f"   Completion length: {len(sample['completion'])} chars")
    print()

    # Print statistics
    valid_challenges = sum(1 for row in train_rows if row["is_valid_challenge"])
    print("📊 Training set statistics:")
    print(
        f"   Valid challenges: {valid_challenges} ({valid_challenges / len(train_rows) * 100:.1f}%)"
    )
    print(
        f"   Supported findings: {len(train_rows) - valid_challenges} ({(len(train_rows) - valid_challenges) / len(train_rows) * 100:.1f}%)"
    )
    print()

    # Count by finding type
    by_type = {}
    for row in train_rows:
        t = row["finding_type"]
        by_type[t] = by_type.get(t, 0) + 1

    print("📊 By finding type:")
    for finding_type, count in sorted(by_type.items()):
        print(f"   {finding_type}: {count} rows")
    print()

    print("🎉 Dataset build complete!")
    print()
    print("Next steps:")
    print("1. Review dataset quality (sample rows above)")
    print("2. Upload to Adaption Labs: POST /datasets")
    print("3. Launch AutoScientist: POST /autoscientist")
    print("4. Wait for completion (2-4 hours)")
    print("5. Download fine-tuned model: GET /autoscientist/{id}/download")
    print()


if __name__ == "__main__":
    build_dataset()
