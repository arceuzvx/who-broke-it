import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import {
  createCase,
  getCases,
  sendChatMessage,
  getEvidence,
  uploadEvidence,
  login as apiLogin,
  register as apiRegister,
  logout as apiLogout,
} from "@/lib/api";
import type { Case, Finding, EvidenceUploadResponse } from "@/lib/api";

export interface AuthProfile {
  id: string;
  name: string;
  email: string;
}

export interface Investigation {
  id: string;
  title: string;
  status: string;
  created: string;
  updated: string;
  sources: never[];
  findings: number;
  prompt: string;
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

export interface Store {
  ready: boolean;
  loadError: string | null;
  profile: AuthProfile | null;
  login: (user_id: string, password: string) => Promise<void>;
  signup: (user_id: string, password: string) => Promise<void>;
  logout: () => void;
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
  /** Session-local UI note (role "system"); never sent to the backend. */
  notify: (id: string, text: string) => void;
  workspace: string;
  setWorkspace: (value: string) => void;
  refresh: (id?: string) => Promise<void>;
  uploadFile: (caseId: string, file: File) => Promise<EvidenceUploadResponse>;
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
  const [authUserId, setAuthUserId] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [items, setItems] = useState<Investigation[]>([]);
  const [sources, setSources] = useState<Connector[]>(DEMO_CONNECTORS);
  const [reviews, setReviews] = useState<Record<string, ReviewStatus>>({});
  const [comments, setComments] = useState<Record<string, string[]>>({});
  const [conversations, setConversations] = useState<Record<string, Message[]>>({});
  const [workspace, setWorkspace] = useState("Who Broke It");
  const [evidence, setEvidence] = useState<Record<string, any[]>>({});
  const [findings, setFindings] = useState<Record<string, Finding[]>>({});

  // Profile from the authenticated user (JWT via lib/api)
  const profile: AuthProfile | null = authUserId
    ? { id: authUserId, name: authUserId, email: `${authUserId}@whobrokeit.local` }
    : null;

  async function login(user_id: string, password: string) {
    await apiLogin(user_id, password);
    setAuthUserId(user_id);
    await loadCases();
  }

  async function signup(user_id: string, password: string) {
    await apiRegister(user_id, password);
    setAuthUserId(user_id);
    await loadCases();
  }

  function logout() {
    apiLogout();
    setAuthUserId(null);
  }

  // Load cases on mount (no auth required)
  useEffect(() => {
    loadCases();
    // ready is already true, no need to set it again
  }, []);

  async function loadCases() {
    try {
      const cases = await getCases();
      setItems(
        cases.map(c => ({
          id: String(c.id),
          title: c.title,
          status:
            c.status === "open"
              ? ("Queued" as const)
              : c.status === "complete"
                ? ("Completed" as const)
                : ("Running" as const),
          created: c.created_at,
          updated: c.created_at,
          sources: [] as never[],
          findings: 0,
          prompt: c.description ?? "",
          created_at: c.created_at,

        })),
      );
    } catch (err: any) {
      // Never show synthetic data as if it were real cases — surface the error.
      console.error("Failed to load cases:", err);
      setItems([]);
      setLoadError(
        err?.message
          ? `Backend unreachable: ${err.message}`
          : "Backend unreachable — cases could not be loaded.",
      );
    }
  }

  async function create(title: string) {
    try {
      const c = await createCase(title);
      const newItem: Investigation = {
        id: String(c.id),
        title: c.title,
        status: "Queued",
        created: c.created_at,
        updated: c.created_at,
        sources: [],
        findings: 0,
        prompt: c.description ?? "",
        created_at: c.created_at,
        evidence_count: 0,
      };
      setItems((prev) => [newItem, ...prev]);
      return newItem;
    } catch (err: any) {
      console.error("Failed to create case:", err);
      throw new Error(
        err?.message
          ? `Could not create case: ${err.message}`
          : "Could not create case — is the backend running?",
      );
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
            ...(response.citations ? { citations: response.citations } : {}),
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

  /**
   * Session-local system note in the transcript (case opened, evidence
   * uploaded, run finished…). UI state only — never posted to the backend,
   * whose persisted history only knows user/assistant messages.
   */
  function notify(id: string, text: string) {
    setConversations((prev) => ({
      ...prev,
      [id]: [...(prev[id] ?? []), { role: "system", text }],
    }));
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

  async function uploadFile(caseId: string, file: File): Promise<EvidenceUploadResponse> {
    try {
      const response = await uploadEvidence(caseId, file);
      await refresh(caseId);
      return response;
    } catch (err: any) {
      console.error("Failed to upload file:", err);
      throw err;
    }
  }

  return (
    <StoreContext.Provider
      value={{
        ready,
        loadError,
        profile,
        login,
        signup,
        logout,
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
        notify,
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
