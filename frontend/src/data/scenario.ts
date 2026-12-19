export type InvestigationStatus =
  "Draft" | "Queued" | "Running" | "Completed" | "Needs review" | "Failed";
export type Source = "AWS CloudTrail" | "GitHub" | "Okta";
export type Classification = "Observation" | "Inference" | "Hypothesis";
export type ReviewStatus =
  "Needs review" | "Accepted" | "Rejected" | "Further investigation requested";
export interface Investigation {
  id: string;
  title: string;
  status: InvestigationStatus;
  created: string;
  updated: string;
  sources: Source[];
  findings: number;
  prompt: string;
}
export interface Evidence {
  id: string;
  source: Source;
  timestamp: string;
  eventType: string;
  actor: string;
  entity: string;
  severity: "High" | "Medium" | "Low";
  description: string;
  sourceEventId: string;
  fields: Record<string, string>;
}
export interface Finding {
  id: string;
  title: string;
  classification: Classification;
  confidence: "High" | "Medium" | "Low" | "Unresolved";
  description: string;
  supporting: string[];
  contradictory: string[];
  missing: string[];
}
export interface Connector {
  id: string;
  name: Source;
  category: string;
  description: string;
  status:
    | "Connected"
    | "Not connected"
    | "Connecting"
    | "Connection error"
    | "Permission insufficient"
    | "Syncing";
  lastSync: string;
  permission: string;
}
export const examplePrompt =
  "Our production AWS environment experienced suspicious activity over the last 30 days. Investigate unusual logins, privilege escalation and unexpected infrastructure changes. Identify the likely sequence of events and show the evidence supporting your findings.";
export const summary =
  "Unusual authentication activity was followed by an AWS role assumption, an IAM policy modification and infrastructure changes. A subsequent GitHub workflow change was also observed. The sequence warrants further review; attribution and causation remain unconfirmed.";
export const investigations: Investigation[] = [
  {
    id: "INV-0248",
    title: "Suspicious AWS IAM activity",
    status: "Completed",
    created: "2026-11-19T09:42:00Z",
    updated: "2026-11-19T10:18:00Z",
    sources: ["AWS CloudTrail", "GitHub", "Okta"],
    findings: 3,
    prompt: examplePrompt,
  },
  {
    id: "INV-0247",
    title: "Unusual GitHub workflow modification",
    status: "Running",
    created: "2026-11-19T08:15:00Z",
    updated: "2026-11-19T10:12:00Z",
    sources: ["GitHub", "AWS CloudTrail"],
    findings: 3,
    prompt: "Review an unexpected workflow change in the production repository.",
  },
  {
    id: "INV-0246",
    title: "Potential compromised identity",
    status: "Needs review",
    created: "2026-11-18T14:30:00Z",
    updated: "2026-11-18T15:42:00Z",
    sources: ["Okta", "AWS CloudTrail"],
    findings: 3,
    prompt: "Review unusual authentication for alex.chen@example.com.",
  },
  {
    id: "INV-0245",
    title: "Production infrastructure change review",
    status: "Completed",
    created: "2026-11-17T11:00:00Z",
    updated: "2026-11-17T11:35:00Z",
    sources: ["AWS CloudTrail"],
    findings: 3,
    prompt: "Review production infrastructure changes.",
  },
];
export const evidence: Evidence[] = [
  {
    id: "E-002",
    source: "Okta",
    timestamp: "2026-11-18T22:10:04Z",
    eventType: "Authentication success",
    actor: "alex.chen@example.com",
    entity: "production-sso",
    severity: "Medium",
    description:
      "Successful authentication from an IP address not present in the supplied baseline.",
    sourceEventId: "demo-okta-event-001",
    fields: {
      eventType: "user.session.start",
      actor: "alex.chen@example.com",
      clientIp: "203.0.113.42",
      outcome: "SUCCESS",
      target: "production-sso",
    },
  },
  {
    id: "E-001",
    source: "AWS CloudTrail",
    timestamp: "2026-11-18T22:14:22Z",
    eventType: "AssumeRole",
    actor: "prod-admin/session-482",
    entity: "arn:aws:iam::123456789012:role/prod-admin",
    severity: "Medium",
    description: "The production administrator role was assumed from the same observed IP address.",
    sourceEventId: "demo-cloudtrail-event-001",
    fields: {
      eventSource: "sts.amazonaws.com",
      eventName: "AssumeRole",
      roleArn: "arn:aws:iam::123456789012:role/prod-admin",
      roleSessionName: "session-482",
      sourceIPAddress: "203.0.113.42",
    },
  },
  {
    id: "E-003",
    source: "AWS CloudTrail",
    timestamp: "2026-11-18T22:17:11Z",
    eventType: "IAM policy modification",
    actor: "prod-admin/session-482",
    entity: "ProductionDeployPolicy",
    severity: "High",
    description: "An inline policy was modified to include additional IAM permissions.",
    sourceEventId: "demo-cloudtrail-event-002",
    fields: {
      eventSource: "iam.amazonaws.com",
      eventName: "PutRolePolicy",
      roleName: "production-deploy",
      policyName: "ProductionDeployPolicy",
      userIdentity: "prod-admin/session-482",
      sourceIPAddress: "203.0.113.42",
    },
  },
  {
    id: "E-004",
    source: "AWS CloudTrail",
    timestamp: "2026-11-18T22:23:45Z",
    eventType: "Infrastructure change",
    actor: "prod-admin/session-482",
    entity: "sg-0demo123",
    severity: "High",
    description:
      "A production security group ingress rule was updated. Approval context is not available.",
    sourceEventId: "demo-cloudtrail-event-003",
    fields: {
      eventSource: "ec2.amazonaws.com",
      eventName: "AuthorizeSecurityGroupIngress",
      groupId: "sg-0demo123",
      userIdentity: "prod-admin/session-482",
      sourceIPAddress: "203.0.113.42",
    },
  },
  {
    id: "E-005",
    source: "GitHub",
    timestamp: "2026-11-18T22:30:09Z",
    eventType: "Workflow modification",
    actor: "achen-dev",
    entity: "acme/production/.github/workflows/deploy.yml",
    severity: "Medium",
    description:
      "The production deployment workflow was modified. Its connection to preceding AWS activity remains unconfirmed.",
    sourceEventId: "demo-github-event-001",
    fields: {
      action: "repo.push",
      actor: "achen-dev",
      repository: "acme/production",
      ref: "refs/heads/main",
      path: ".github/workflows/deploy.yml",
    },
  },
];
export const findings: Finding[] = [
  {
    id: "F-001",
    title: "IAM permissions were modified",
    classification: "Observation",
    confidence: "High",
    description:
      "CloudTrail records a PutRolePolicy event affecting ProductionDeployPolicy, performed by prod-admin/session-482 at 22:17:11 UTC.",
    supporting: ["E-003"],
    contradictory: [],
    missing: [],
  },
  {
    id: "F-002",
    title: "AWS events share an assumed-role session",
    classification: "Inference",
    confidence: "Medium",
    description:
      "The role assumption, policy modification and security group change reference the same assumed-role session. This links the recorded AWS activity, but does not conclusively establish the original human identity.",
    supporting: ["E-001", "E-003", "E-004"],
    contradictory: [],
    missing: ["Original identity mapping for the role session."],
  },
  {
    id: "F-003",
    title: "Potential privilege escalation",
    classification: "Hypothesis",
    confidence: "Low",
    description:
      "An IAM policy modification occurred shortly after an unusual role assumption event. The sequence may indicate privilege escalation, but the identity and authorisation context require further verification.",
    supporting: ["E-001", "E-003"],
    contradictory: [],
    missing: ["Additional identity context.", "Confirmation of expected administrative activity."],
  },
];
export const connectors: Connector[] = [
  {
    id: "aws",
    name: "AWS CloudTrail",
    category: "Cloud infrastructure",
    description:
      "Retrieve AWS audit events to investigate API activity, authentication, role assumptions and infrastructure changes.",
    status: "Connected",
    lastSync: "Nov 19, 10:15 UTC",
    permission: "Read-only · cloudtrail:LookupEvents",
  },
  {
    id: "github",
    name: "GitHub",
    category: "Development and CI/CD",
    description:
      "Retrieve repository activity, commits, pull requests and workflow information to investigate suspicious code and deployment changes.",
    status: "Connected",
    lastSync: "Nov 19, 10:12 UTC",
    permission: "Read-only · repository metadata and audit events",
  },
  {
    id: "okta",
    name: "Okta",
    category: "Identity and access management",
    description:
      "Retrieve identity events to investigate authentication, MFA activity and account changes.",
    status: "Not connected",
    lastSync: "Never",
    permission: "Read-only · okta.logs.read",
  },
];
export const scenarioStats = { events: 1284, evidence: 5, entities: 8, findings: 3, gaps: 2 };
export const activities = [
  "Investigation created",
  "Sources queried",
  "Events normalised",
  "Timeline reconstructed",
  "Hypotheses generated",
  "Evidence validated against supplied records",
  "Skeptic review completed",
];
export const dateLabel = (date: string) =>
  new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" }).format(
    new Date(date),
  );
export const timeLabel = (date: string) => date.slice(11, 19);
