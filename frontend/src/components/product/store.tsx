import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import {
  investigations,
  connectors,
  type Investigation,
  type Connector,
  type ReviewStatus,
} from "@/data/scenario";
import { mockApi, type Message } from "@/services/api";
import { createClient } from "@/lib/supabase/client";
import type { AuthChangeEvent, Session } from "@supabase/supabase-js";

export interface AuthProfile {
  id: string;
  name: string;
  email: string;
}

interface Store {
  ready: boolean;
  profile: AuthProfile | null;
  logout: () => Promise<void>;
  investigations: Investigation[];
  create: (prompt: string) => Promise<Investigation>;
  rename: (id: string, title: string) => void;
  remove: (id: string) => void;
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
}
const StoreContext = createContext<Store | null>(null);
export function ProductProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [profile, setProfile] = useState<AuthProfile | null>(null);
  const [items, setItems] = useState(investigations);
  const [sources, setSources] = useState(connectors);
  const [reviews, setReviews] = useState<Record<string, ReviewStatus>>({});
  const [comments, setComments] = useState<Record<string, string[]>>({});
  const [conversations, setConversations] = useState<Record<string, Message[]>>({});
  const [workspace, setWorkspace] = useState("Acme Security");

  useEffect(() => {
    const supabase = createClient();

    // Check initial session
    supabase.auth.getSession().then(({ data }: { data: { session: Session | null } }) => {
      const session = data?.session;
      if (session?.user) {
        const user = session.user;
        setProfile({
          id: user.id,
          name:
            (user.user_metadata?.["full_name"] as string) ?? user.email?.split("@")[0] ?? "Analyst",
          email: user.email ?? "",
        });
      }
      setReady(true);
    });

    // Listen for auth state changes
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event: AuthChangeEvent, session: Session | null) => {
      if (session?.user) {
        const user = session.user;
        setProfile({
          id: user.id,
          name:
            (user.user_metadata?.["full_name"] as string) ?? user.email?.split("@")[0] ?? "Analyst",
          email: user.email ?? "",
        });
      } else {
        setProfile(null);
      }
    });

    return () => {
      subscription.unsubscribe();
    };
  }, []);

  async function logout() {
    const supabase = createClient();
    await supabase.auth.signOut();
    setProfile(null);
  }

  async function create(prompt: string) {
    const item = await mockApi.investigations.create(
      prompt,
      `INV-${Date.now().toString().slice(-6)}`,
    );
    setItems((prev) => [item, ...prev]);
    return item;
  }
  async function message(id: string, text: string) {
    setConversations((prev) => ({ ...prev, [id]: [...(prev[id] ?? []), { role: "user", text }] }));
    const reply = await mockApi.conversation.send(text);
    setConversations((prev) => ({ ...prev, [id]: [...(prev[id] ?? []), reply] }));
  }
  return (
    <StoreContext.Provider
      value={{
        ready,
        profile,
        logout,
        investigations: items,
        create,
        rename: (id, title) =>
          setItems((prev) => prev.map((i) => (i.id === id ? { ...i, title } : i))),
        remove: (id) => setItems((prev) => prev.filter((i) => i.id !== id)),
        connectors: sources,
        setConnector: (id, status) =>
          setSources((prev) =>
            prev.map((c) =>
              c.id === id
                ? {
                    ...c,
                    status,
                    lastSync: status === "Connected" ? "Demo sync just now" : c.lastSync,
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
