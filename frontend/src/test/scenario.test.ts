import { describe, it, expect } from "vitest";
import { evidence, findings, scenarioStats, investigations } from "@/data/scenario";
import { mockApi, reportMarkdown } from "@/services/api";
describe("Evidence-first demonstration rules", () => {
  it("findings cite existing immutable evidence references", () => {
    for (const f of findings)
      for (const id of f.supporting) expect(evidence.some((e) => e.id === id)).toBe(true);
  });
  it("uses the required authentication to workflow sequence", () => {
    expect(evidence.map((e) => e.eventType)).toEqual([
      "Authentication success",
      "AssumeRole",
      "IAM policy modification",
      "Infrastructure change",
      "Workflow modification",
    ]);
    expect(evidence.map((e) => e.timestamp)).toEqual(
      [...evidence].sort((a, b) => a.timestamp.localeCompare(b.timestamp)).map((e) => e.timestamp),
    );
  });
  it("preserves observation, inference and hypothesis with categorical confidence", () => {
    expect(findings.map((f) => f.classification)).toEqual([
      "Observation",
      "Inference",
      "Hypothesis",
    ]);
    expect(findings.map((f) => f.confidence)).toEqual(["High", "Medium", "Low"]);
    expect(findings[2]?.supporting).toEqual(["E-001", "E-003"]);
  });
  it("keeps counts consistent for the complete demo case", () => {
    expect(scenarioStats.evidence).toBe(evidence.length);
    expect(scenarioStats.findings).toBe(findings.length);
    expect(investigations[0]?.findings).toBe(3);
  });
  it("human review does not modify source evidence or AI classification", async () => {
    const before = JSON.stringify({ evidence, findings });
    expect(await mockApi.findings.review("F-003", "Rejected")).toEqual({
      id: "F-003",
      status: "Rejected",
      by: "Human reviewer",
    });
    expect(JSON.stringify({ evidence, findings })).toBe(before);
  });
  it("export carries human reviewer decisions separately from classification", () => {
    const item = investigations[0];
    if (!item) throw new Error("Missing fixture");
    expect(reportMarkdown(item, { "INV-0248:F-003": "Rejected" })).toContain(
      "Human review: Rejected",
    );
    expect(reportMarkdown(item, { "INV-0248:F-003": "Rejected" })).toContain(
      "## Hypothesis: Potential privilege escalation",
    );
  });
  it("export retains uncertainty and evidence gaps rather than confirming root cause", () => {
    const item = investigations[0];
    if (!item) throw new Error("Missing fixture");
    const report = reportMarkdown(item);
    expect(report).toContain("Attribution and causation remain unconfirmed.");
    expect(report).toContain("not cryptographically verified");
    expect(report).toContain("E-003");
  });
});
