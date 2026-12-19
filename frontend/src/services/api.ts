import {
  evidence,
  findings,
  investigations,
  connectors,
  type Investigation,
  type ReviewStatus,
  type Source,
} from "@/data/scenario";
export const API_BASE_URL = import.meta.env["VITE_API_BASE_URL"] ?? "";
// Configure a real adapter after backend authentication and tenant authorization exist.
export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  if (!API_BASE_URL) throw new Error("The live API is not configured.");
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    credentials: "include",
    headers: { "Content-Type": "application/json", ...init?.headers },
  });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}
export interface Message {
  role: "user" | "assistant";
  text: string;
  citations?: string[];
}
export interface Profile {
  name: string;
  email: string;
}
export const mockApi = {
  auth: {
    login: async (profile: Profile) => profile,
    register: async (profile: Profile) => profile,
    logout: async () => undefined,
    currentUser: async () => null,
  },
  investigations: {
    list: async () => investigations,
    retrieve: async (id: string) => investigations.find((i) => i.id === id),
    create: async (prompt: string, id: string): Promise<Investigation> => ({
      id,
      title: prompt.length > 65 ? `${prompt.slice(0, 62)}…` : prompt,
      status: "Completed",
      created: new Date().toISOString(),
      updated: new Date().toISOString(),
      sources: ["AWS CloudTrail", "GitHub", "Okta"] as Source[],
      findings: 3,
      prompt,
    }),
    update: async (item: Investigation) => item,
    start: async (id: string) => ({ id, status: "Completed" as const }),
    status: async (id: string) => investigations.find((i) => i.id === id)?.status,
  },
  evidence: {
    list: async () => evidence,
    retrieve: async (id: string) => evidence.find((e) => e.id === id),
    search: async (query: string) =>
      evidence.filter((e) =>
        `${e.id} ${e.actor} ${e.eventType}`.toLowerCase().includes(query.toLowerCase()),
      ),
  },
  findings: {
    list: async () => findings,
    retrieve: async (id: string) => findings.find((f) => f.id === id),
    review: async (id: string, status: ReviewStatus) => ({ id, status, by: "Human reviewer" }),
    requestFurther: async (id: string) => ({
      id,
      status: "Further investigation requested" as const,
    }),
  },
  connectors: {
    list: async () => connectors,
    initiate: async (id: string) => ({ id, status: "Connected" as const }),
    status: async (id: string) => connectors.find((c) => c.id === id)?.status,
    disconnect: async (id: string) => ({ id, status: "Not connected" as const }),
  },
  conversation: {
    history: async (): Promise<Message[]> => [],
    send: async (text: string): Promise<Message> => ({
      role: "assistant",
      text: /missing|alternative/i.test(text)
        ? "An authorised administrator performing a planned change remains an alternative explanation. The supplied records lack change approvals and the original identity mapping. These gaps prevent a confirmed attribution or root cause."
        : "The available evidence associates the AWS events with prod-admin/session-482. However, the original human identity behind that role assumption has not been conclusively established. Temporal proximity alone does not establish causation.",
      citations: ["E-001", "E-003"],
    }),
  },
  reports: {
    list: async () => investigations.filter((i) => i.status === "Completed"),
    retrieve: async (id: string) => investigations.find((i) => i.id === id),
  },
};
export function reportMarkdown(
  item: Investigation,
  reviews: Record<string, ReviewStatus> = {},
): string {
  return `# Who Broke It — ${item.title}\n\n**Synthetic demonstration report** · ${item.id}\n\n## Executive summary\nUnusual authentication was followed by a role assumption and IAM policy modification. Attribution and causation remain unconfirmed.\n\n## Incident scope\nProduction environment; 18 November 2026, 22:10–22:31 UTC.\n\n## Data sources examined\nAWS CloudTrail, GitHub, and a synthetic Okta evidence fixture. No live data was retrieved.\n\n## Reconstructed timeline\n${evidence.map((e) => `- ${e.timestamp} — ${e.eventType} — ${e.actor} [${e.id}]`).join("\n")}\n\n${findings.map((f) => `## ${f.classification}: ${f.title}\n${f.description}\nConfidence: ${f.confidence}\nHuman review: ${reviews[`${item.id}:${f.id}`] ?? "Needs review"}\nEvidence: ${f.supporting.join(", ")}\nMissing: ${f.missing.join("; ") || "None for this observation"}\n`).join("\n")}\n## Contradictory evidence\nNone identified in the supplied demonstration records; this is not proof that none exists.\n\n## Evidence gaps and limitations\nOriginal human identity and approval context are missing. Source records are synthetic, not cryptographically verified.\n\n## Recommended next steps\n1. Validate the original identity behind the role session.\n2. Confirm expected administrator activity and change approval.\n3. Review the workflow change independently.\n`;
}
export function downloadMarkdown(item: Investigation, reviews: Record<string, ReviewStatus> = {}) {
  const url = URL.createObjectURL(
    new Blob([reportMarkdown(item, reviews)], { type: "text/markdown" }),
  );
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${item.id}-report.md`;
  anchor.click();
  URL.revokeObjectURL(url);
}
