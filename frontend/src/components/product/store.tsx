import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { createCase, getCases, sendChatMessage, getEvidence, uploadEvidence } from "@/lib/api";
import type { Case, Finding } from "@/lib/api";

export interface AuthProfile {
  id: string;
  name: string;
  email: string;
}

export interface Investigation {
  id: string;
  title: string;
  status: string;
  created_at: string;
  evidence_count?: number;
}

export interface Connector {
  id: string;
  name: string;
  status: "Connected" | "Disconnected" | "Syncing";
  lastSync: string;
}

export type ReviewStatus = "accepted" | "rejected" | "needs_investigation";

export interface Message {
  role: "user" | "assistant" | "system";
  text: string;
  citations?: string[];
}

interface Store {
  ready: boolean;
  profile: AuthProfile | null;
  investigations: Investigation[];
  create: (title: string) => Promise<Investigation>;
  rename: (id: string, title: string) => void;
  remove: (id: string) => Promise<void>;
  connectors: Connector[];
  setConnector: (id: string, status: Connector["status"]) => void;
  reviews: Record<string, ReviewStatus>;
  review: (caseId: string, findingId: string, status: ReviewStatus) => void;
  comments: Record<string, string[]>;
  comment: (key: string, text: string) => void;
  conversations: Record<string, Message[]>;
  message: (id: string, text: string) => Promise<void>;
  workspace: string;
  setWorkspace: (value: string) => void;
  refresh: (id?: string) => Promise<void>;
  uploadFile: (caseId: string, file: File) => Promise<void>;
  evidence: Record<string, any[]>;
  findings: Record<string, Finding[]>;
}

const StoreContext = createContext<Store | null>(null);

const DEMO_CONNECTORS: Connector[] = [
  { id: "aws", name: "AWS CloudTrail", status: "Connected", lastSync: "Synced just now" },
  { id: "github", name: "GitHub Audit Logs", status: "Connected", lastSync: "Synced just now" },
  { id: "okta", name: "Okta System Logs", status: "Disconnected", lastSync: "Never" },
];

export function ProductProvider({ children }: { children: ReactNode }) {
  // Start ready=true for SSR, then update on client if needed
  const [ready, setReady] = useState(true);
  const [items, setItems] = useState<Investigation[]>([]);
  const [sources, setSources] = useState<Connector[]>(DEMO_CONNECTORS);
  const [reviews, setReviews] = useState<Record<string, ReviewStatus>>({});
  const [comments, setComments] = useState<Record<string, string[]>>({});
  const [conversations, setConversations] = useState<Record<string, Message[]>>({});
  const [workspace, setWorkspace] = useState("Who Broke It");
  const [evidence, setEvidence] = useState<Record<string, any[]>>({});
  const [findings, setFindings] = useState<Record<string, Finding[]>>({});

  // Mock profile (no auth)
  const profile: AuthProfile = {
    id: "user:demo",
    name: "Demo Analyst",
    email: "",
  };

  // Load cases on mount (no auth required)
  useEffect(() => {
    loadCases();
    // ready is already true, no need to set it again
  }, []);

  async function loadCases() {
    try {
      const cases = await getCases();
      setItems(cases.map(c => ({
        id: String(c.id),
        title: c.title,
        status: c.status,
        created_at: c.created_at,
        evidence_count: 0,
      })));
    } catch (err) {
      console.error("Failed to load cases:", err);
      // Use mock data if backend unavailable
      setItems([
        { id: "1", title: "Suspicious login activity", status: "open", created_at: new Date().toISOString(), evidence_count: 5 },
        { id: "2", title: "Data exfiltration attempt", status: "investigating", created_at: new Date().toISOString(), evidence_count: 12 },
      ]);
    }
  }

  async function create(title: string) {
    try {
      const c = await createCase(title);
      const newItem: Investigation = {
        id: String(c.id),
        title: c.title,
        status: c.status,
        created_at: c.created_at,
        evidence_count: 0,
      };
      setItems((prev) => [newItem, ...prev]);
      return newItem;
    } catch (err) {
      console.error("Failed to create case:", err);
      // Mock creation
      const newItem: Investigation = {
        id: String(Date.now()),
        title,
        status: "open",
        created_at: new Date().toISOString(),
        evidence_count: 0,
      };
      setItems((prev) => [newItem, ...prev]);
      return newItem;
    }
  }

  async function remove(id: string) {
    setItems((prev) => prev.filter((i) => i.id !== id));
  }

  async function message(id: string, text: string) {
    setConversations((prev) => ({
      ...prev,
      [id]: [...(prev[id] ?? []), { role: "user", text }],
    }));

    try {
      const response = await sendChatMessage(id, text);
      setConversations((prev) => ({
        ...prev,
        [id]: [
          ...(prev[id] ?? []),
          {
            role: "assistant",
            text: response.response,
            citations: response.citations,
          },
        ],
      }));
    } catch (err: any) {
      setConversations((prev) => ({
        ...prev,
        [id]: [
          ...(prev[id] ?? []),
          { role: "assistant", text: `Error: ${err.message}` },
        ],
      }));
    }
  }

  async function refresh(id?: string) {
    if (id) {
      try {
        const ev = await getEvidence(id);
        setEvidence((prev) => ({ ...prev, [id]: ev }));
      } catch (err) {
        console.error("Failed to refresh evidence:", err);
      }
    }
    await loadCases();
  }

  async function uploadFile(caseId: string, file: File) {
    try {
      await uploadEvidence(caseId, file);
      await refresh(caseId);
    } catch (err: any) {
      console.error("Failed to upload file:", err);
      throw err;
    }
  }

  return (
    <StoreContext.Provider
      value={{
        ready,
        profile,
        investigations: items,
        create,
        rename: (id, title) =>
          setItems((prev) => prev.map((i) => (i.id === id ? { ...i, title } : i))),
        remove,
        connectors: sources,
        setConnector: (id, status) =>
          setSources((prev) =>
            prev.map((c) =>
              c.id === id
                ? {
                    ...c,
                    status,
                    lastSync: status === "Connected" ? "Synced just now" : c.lastSync,
                  }
                : c,
            ),
          ),
        reviews,
        review: (caseId, findingId, status) =>
          setReviews((prev) => ({ ...prev, [`${caseId}:${findingId}`]: status })),
        comments,
        comment: (key, text) =>
          setComments((prev) => ({ ...prev, [key]: [...(prev[key] ?? []), text] })),
        conversations,
        message,
        workspace,
        setWorkspace,
        refresh,
        uploadFile,
        evidence,
        findings,
      }}
    >
      {children}
    </StoreContext.Provider>
  );
}

export function useProduct() {
  const context = useContext(StoreContext);
  if (!context) throw new Error("ProductProvider is required");
  return context;
}
