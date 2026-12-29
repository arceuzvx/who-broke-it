import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  AlertTriangle,
  ArrowLeft,
  Cable,
  Check,
  CircleDot,
  Cloud,
  Copy,
  FileSearch,
  FileText,
  FlaskConical,
  Github,
  MoreHorizontal,
  Pencil,
  PanelRight,
  PanelRightClose,
  Send,
  Skull,
  Sparkles,
  Upload,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { AttackPathPanel } from "./attack-path";
import { MarkdownLite } from "./markdown-lite";
import { useProduct, type Message } from "./store";
import { Status, Modal, Confirm } from "./common";
import {
  evidence as mockEvidence,
  findings as mockFindings,
  dateLabel,
  type Evidence,
} from "@/data/scenario";
import { getCaseFindings } from "@/lib/api";
import { toast } from "sonner";

/**
 * Minimal shape the evidence inspector renders. Real uploaded evidence records
 * and the demo fixture both satisfy it, so no casting is required.
 */
interface InspectableEvidence {
  id: string;
  eventType: string;
  timestamp: string;
  source: string;
  actor: string;
  entity: string;
  sourceEventId: string;
  fields: Record<string, unknown>;
}

export function EvidenceInspector({
  item,
  pool,
  onClose,
}: {
  item: InspectableEvidence | null;
  pool?: InspectableEvidence[];
  onClose: () => void;
}) {
  useEffect(() => {
    if (!item) return;
    const listener = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", listener);
    return () => document.removeEventListener("keydown", listener);
  }, [item, onClose]);
  if (!item) return null;
  const sha256 = typeof item.fields["sha256"] === "string" ? String(item.fields["sha256"]) : undefined;
  const relatedPool = pool ?? mockEvidence;
  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <section
        className="evidence-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Evidence ${item.id}`}
      >
        <div className="drawer-heading">
          <span className="eyebrow">
            <FileSearch size={14} />
            Evidence inspector
          </span>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close evidence"
            onClick={onClose}
            autoFocus
          >
            <X />
          </Button>
        </div>
        <h2 className="text-xl font-medium">
          {item.id} <span className="text-muted-foreground text-sm">/ {item.eventType}</span>
        </h2>
        <div className="flex items-center gap-3 mt-4">
          <span className="demo-label">{sha256 ? "Uploaded file" : "Synthetic evidence"}</span>
          <span className="status">Immutable record</span>
        </div>
        <dl className="evidence-fields">
          <dt>Original source</dt>
          <dd>{item.source}</dd>
          <dt>Source event ID</dt>
          <dd className="font-mono text-[10px]">{item.sourceEventId}</dd>
          <dt>Original timestamp</dt>
          <dd>{item.timestamp}</dd>
          <dt>Normalised UTC</dt>
          <dd>{item.timestamp}</dd>
          <dt>Actor</dt>
          <dd>{item.actor}</dd>
          <dt>Relevant entity</dt>
          <dd>{item.entity}</dd>
          <dt>SHA-256 hash</dt>
          <dd className="font-mono text-[10px]">{sha256 || "Not available — synthetic record"}</dd>
        </dl>
        <Button
          size="sm"
          variant="outline"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(item.id);
              toast.success(`Copied ${item.id}`);
            } catch {
              toast.error("Clipboard access unavailable");
            }
          }}
        >
          <Copy />
          Copy evidence reference
        </Button>
        <h3 className="panel-heading mt-8">Parsed event fields</h3>
        <dl className="evidence-fields">
          {Object.entries(item.fields).map(([key, value]) => (
            <div className="contents" key={key}>
              <dt className="font-mono text-[10px]">{key}</dt>
              <dd>{String(value)}</dd>
            </div>
          ))}
        </dl>
        <h3 className="panel-heading mt-8">Original raw evidence excerpt</h3>
        <pre className="raw-evidence">
          {JSON.stringify(
            { eventId: item.sourceEventId, eventTime: item.timestamp, ...item.fields },
            null,
            2,
          )}
        </pre>
        <h3 className="panel-heading mt-8">Related events</h3>
        <div className="body-copy">
          {relatedPool
            .filter(
              (e) =>
                e.id !== item.id &&
                (e.actor === item.actor ||
                  (e.fields["sourceIPAddress"] === item.fields["sourceIPAddress"] &&
                    item.fields["sourceIPAddress"])),
            )
            .map((e) => (
              <p key={e.id}>
                {e.id} · {e.eventType}
              </p>
            ))}
          <p className="text-subtle mt-3">
            Relationships are based on shared recorded fields, not confirmed causation.
          </p>
        </div>
        <h3 className="panel-heading mt-8">Referenced by findings</h3>
        {mockFindings
          .filter((f) => f.supporting.includes(item.id))
          .map((f) => (
            <p className="body-copy mb-2" key={f.id}>
              {f.id} · {f.title}
            </p>
          ))}
        {!mockFindings.some((f) => f.supporting.includes(item.id)) && (
          <p className="body-copy">No finding directly references this record.</p>
        )}
      </section>
    </>
  );
}

type UploadUi = {
  status: "idle" | "busy" | "success" | "error";
  name?: string;
  sha256?: string;
  error?: string;
};

const IDLE_UPLOAD: UploadUi = { status: "idle" };

/**
 * Cases already greeted with a system line in this browser session, so the
 * "transcript opened" note appears once per case, not on every remount.
 */
const greetedCases = new Set<string>();

function ConnectorIcon({ name }: { name: string }) {
  const Icon = name.startsWith("AWS") ? Cloud : name.startsWith("GitHub") ? Github : CircleDot;
  const kind = name.startsWith("AWS") ? "aws" : name.startsWith("GitHub") ? "github" : "okta";
  return (
    <span className={`source-icon chat-connector-icon ${kind}`}>
      <Icon size={15} />
    </span>
  );
}

/**
 * Builds a small synthetic AWS CloudTrail export: failed console logins, a
 * successful login from a documentation-prefix IP, a role assumption and reads
 * from a sensitive S3 bucket. Values are realistic but fake.
 */
function buildSyntheticCloudTrail(): string {
  const accountId = "123456789";
  const actorIp = "203.0.113.77";
  const region = "us-east-1";
  const userAgent =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
  const base = Date.UTC(2026, 11, 27, 2, 4, 0);
  const at = (offsetSeconds: number) =>
    new Date(base + offsetSeconds * 1000).toISOString().replace(".000Z", "Z");
  const eventId = () =>
    typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID()
      : `synthetic-${Date.now()}-${Math.floor(Math.random() * 1e9)}`;

  const identity = {
    type: "IAMUser",
    principalId: "AIDAXK2EXAMPLE7QZ",
    arn: `arn:aws:iam::${accountId}:user/bob`,
    accountId,
    userName: "bob",
  };

  const event = (
    eventName: string,
    eventSource: string,
    eventType: string,
    offsetSeconds: number,
    extra: Record<string, unknown>,
  ) => ({
    eventVersion: "1.08",
    userIdentity: identity,
    eventTime: at(offsetSeconds),
    eventSource,
    eventName,
    awsRegion: region,
    sourceIPAddress: actorIp,
    userAgent,
    eventID: eventId(),
    eventType,
    recipientAccountId: accountId,
    ...extra,
  });

  const records = [
    event("ConsoleLogin", "signin.amazonaws.com", "AwsConsoleSignIn", 251, {
      responseElements: { ConsoleLogin: "Failure" },
    }),
    event("ConsoleLogin", "signin.amazonaws.com", "AwsConsoleSignIn", 407, {
      responseElements: { ConsoleLogin: "Failure" },
    }),
    event("ConsoleLogin", "signin.amazonaws.com", "AwsConsoleSignIn", 823, {
      responseElements: { ConsoleLogin: "Success" },
      additionalEventData: { MFAUsed: "No", MobileVersion: "No" },
    }),
    event("AssumeRole", "sts.amazonaws.com", "AwsApiCall", 1046, {
      requestParameters: {
        roleArn: `arn:aws:iam::${accountId}:role/FinanceReportingAdmin`,
        roleSessionName: "bob-console-20261227",
      },
    }),
    event("ListBuckets", "s3.amazonaws.com", "AwsApiCall", 1327, {}),
    event("GetObject", "s3.amazonaws.com", "AwsApiCall", 1548, {
      requestParameters: {
        bucketName: "acme-financials-2026",
        key: "board/Q4-2026-revenue.pdf",
      },
      resources: [
        {
          type: "AWS::S3::Object",
          ARN: "arn:aws:s3:::acme-financials-2026/board/Q4-2026-revenue.pdf",
        },
      ],
    }),
    event("GetObject", "s3.amazonaws.com", "AwsApiCall", 2201, {
      requestParameters: {
        bucketName: "acme-financials-2026",
        key: "board/payroll-2026-export.csv",
      },
      resources: [
        {
          type: "AWS::S3::Object",
          ARN: "arn:aws:s3:::acme-financials-2026/board/payroll-2026-export.csv",
        },
      ],
    }),
  ];

  return JSON.stringify({ Records: records }, null, 2);
}

export function WorkspacePage({ id }: { id: string }) {
  const p = useProduct();
  const navigate = useNavigate();
  const item = p.investigations.find((i) => i.id === id);

  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [railOpen, setRailOpen] = useState(true);
  const [graphOpen, setGraphOpen] = useState(false);
  const [rename, setRename] = useState(false);
  const [title, setTitle] = useState("");
  const [more, setMore] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [selected, setSelected] = useState<InspectableEvidence | null>(null);
  const [uploadState, setUploadState] = useState<UploadUi>(IDLE_UPLOAD);
  const [syntheticState, setSyntheticState] = useState<UploadUi>(IDLE_UPLOAD);
  // Target case for the synthetic-data generator: defaults to this case,
  // switchable so fixtures can be pointed at any investigation.
  const [syntheticTarget, setSyntheticTarget] = useState<string | "current">("current");
  const [findingsNote, setFindingsNote] = useState<string | null>(null);

  const scrollRef = useRef<HTMLDivElement>(null);
  const composeRef = useRef<HTMLTextAreaElement>(null);

  const messages: Message[] = p.conversations[id] ?? [];

  // Real uploaded evidence mapped into the inspector shape; demo fixture appended
  // so citation chips from the demo scenario still open.
  const realEvidence = p.evidence[id] ?? [];
  const allEvidence: InspectableEvidence[] = [
    ...realEvidence.map((e): InspectableEvidence => {
      const record = e as Record<string, unknown>;
      return {
        id: String(record["source_id"] ?? record["id"] ?? "unknown"),
        eventType: String(record["source_type"] ?? "Uploaded file"),
        timestamp: String(record["ingested_at"] ?? ""),
        source: "File upload",
        actor: "uploaded file",
        entity: "—",
        sourceEventId: String(record["source_id"] ?? record["id"] ?? "unknown"),
        fields: { sha256: String(record["sha256"] ?? "") },
      };
    }),
    ...mockEvidence,
  ];

  // Verifier findings summary, shown as a quiet line in the empty chat state.
  useEffect(() => {
    let cancelled = false;
    setFindingsNote(null);
    getCaseFindings(id)
      .then((res) => {
        if (cancelled || !res.findings.length) return;
        const verified = res.findings.filter(
          (f) => (f.status ?? f.verdict ?? "") === "verified",
        ).length;
        setFindingsNote(
          `${res.findings.length} verifier finding${res.findings.length === 1 ? "" : "s"} · ${verified} verified`,
        );
      })
      .catch(() => {
        if (!cancelled) setFindingsNote(null);
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  // Keep the newest message in view.
  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages.length, sending, id]);

  // Session-local system note: this case's transcript was opened / switched to.
  useEffect(() => {
    if (!item || greetedCases.has(id)) return;
    greetedCases.add(id);
    p.notify(id, `Case #${id} · ${item.title} — transcript opened (notes below are session-local)`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, item]);

  if (!item)
    return (
      <>
        <div className="empty-state">
          <FileSearch size={27} />
          <h3>Investigation unavailable</h3>
          <p>This record may have been removed from the session.</p>
        </div>
        <Button asChild variant="outline">
          <Link to="/app/investigations">
            <ArrowLeft />
            All investigations
          </Link>
        </Button>
      </>
    );

  function autoGrow() {
    const el = composeRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 170)}px`;
  }

  async function send() {
    const text = draft.trim();
    if (!text || sending) return;
    setDraft("");
    if (composeRef.current) composeRef.current.style.height = "";
    setSending(true);
    p.notify(id, "Investigation run started — agents are working through the evidence");
    try {
      await p.message(id, text);
      // The reply is in; report the verifier outcome of this run, if any.
      try {
        const res = await getCaseFindings(id);
        const counts = { verified: 0, unsupported: 0, contradicted: 0 };
        for (const f of res.findings) {
          const status = String(f.status ?? f.verdict ?? "").toLowerCase();
          if (status === "verified") counts.verified++;
          else if (status === "unsupported") counts.unsupported++;
          else if (status === "contradicted") counts.contradicted++;
        }
        p.notify(
          id,
          res.findings.length
            ? `Investigation run complete · ${res.findings.length} finding${res.findings.length === 1 ? "" : "s"} — ${counts.verified} verified · ${counts.unsupported} unsupported · ${counts.contradicted} contradicted`
            : "Investigation run complete · no verifier findings yet",
        );
      } catch {
        p.notify(id, "Investigation run complete");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not send the message");
    } finally {
      setSending(false);
      composeRef.current?.focus();
    }
  }

  async function runUpload(
    file: File,
    setState: Dispatch<SetStateAction<UploadUi>>,
    targetCaseId?: string,
  ) {
    setState({ status: "busy", name: file.name });
    try {
      const result = await p.uploadFile(targetCaseId ?? id, file);
      setState({ status: "success", name: file.name, sha256: result?.sha256 });
      toast.success("Evidence uploaded and normalised");
      const sha = result?.sha256 ? `${result.sha256.slice(0, 12)}…` : "SHA-256 unavailable";
      p.notify(targetCaseId ?? id, `Evidence uploaded: ${file.name} · sha256 ${sha}`);
    } catch (err) {
      const messageText = err instanceof Error ? err.message : "Upload failed";
      setState({ status: "error", name: file.name, error: messageText });
      toast.error(`Upload failed: ${messageText}`);
    }
  }

  function generateSynthetic() {
    const json = buildSyntheticCloudTrail();
    const file = new File([json], "synthetic_cloudtrail.json", { type: "application/json" });
    // The select's "current" sentinel is UI state, not a case id — resolve it
    // to this case before uploading.
    void runUpload(file, setSyntheticState, syntheticTarget === "current" ? id : syntheticTarget);
  }

  const initials = (p.profile?.name ?? "You")
    .split(" ")
    .map((s) => s[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  const openCitation = (eid: string) => {
    const match = allEvidence.find((e) => e.id === eid);
    if (match) setSelected(match);
  };

  const citationChip = (eid: string) => {
    const known = allEvidence.some((e) => e.id === eid);
    return known ? (
      <Button
        key={eid}
        className="citation h-6 px-2"
        size="sm"
        variant="ghost"
        onClick={() => openCitation(eid)}
      >
        {eid}
      </Button>
    ) : (
      <span key={eid} className="citation chat-citation-plain">
        {eid}
      </span>
    );
  };

  const suggestions = [
    "What happened in this case?",
    "What evidence is still missing?",
    "Are there alternative explanations?",
  ];

  return (
    <>
      <div className="chat-workspace">
        <section className="chat-main" aria-label="Investigation conversation">
          <header className="chat-header">
            <Link to="/app/investigations" className="chat-back">
              <ArrowLeft size={13} />
              <span>All investigations</span>
            </Link>
            <div className="chat-title">
              <h1>{item.title}</h1>
              <p className="chat-meta">
                <span className="font-mono">Case #{item.id}</span>
                <span>Created {dateLabel(item.created)}</span>
                <Status value={item.status} />
                <span className="demo-label">Synthetic scenario</span>
              </p>
            </div>
            <div className="chat-header-actions">
              <Button
                variant={graphOpen ? "default" : "outline"}
                size="sm"
                aria-pressed={graphOpen}
                aria-label="Show attack path"
                title="Show attack path"
                onClick={() => {
                  const next = !graphOpen;
                  setGraphOpen(next);
                  // The panel refetches correlations on mount, so opening is a refresh.
                  if (next) p.notify(id, "Attack path panel opened — correlations refreshed");
                }}
              >
                <Skull />
                Attack path
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setTitle(item.title);
                  setRename(true);
                }}
              >
                <Pencil />
                Rename
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => navigate({ to: "/app/reports", search: { id: item.id } })}
              >
                <FileText />
                Export report
              </Button>
              <Button
                variant="ghost"
                size="icon"
                aria-label="More investigation options"
                onClick={() => setMore(true)}
              >
                <MoreHorizontal />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                aria-label={railOpen ? "Hide chat options" : "Show chat options"}
                title={railOpen ? "Hide chat options" : "Show chat options"}
                onClick={() => setRailOpen(!railOpen)}
              >
                {railOpen ? <PanelRightClose /> : <PanelRight />}
              </Button>
            </div>
          </header>

          <div className="chat-scroll" ref={scrollRef} role="log" aria-live="polite">
            {messages.length === 0 && !sending && (
              <div className="chat-empty">
                <span className="chat-empty-icon">
                  <Sparkles size={18} />
                </span>
                <h2>Investigate this case</h2>
                <p>
                  Ask about the uploaded evidence. Answers cite recorded events — claims are
                  marked verified or unsupported by the verifier, never assumed.
                </p>
                {findingsNote && <p className="chat-empty-note">{findingsNote}</p>}
                <div className="chat-suggestions">
                  {suggestions.map((text) => (
                    <Button
                      key={text}
                      variant="outline"
                      size="sm"
                      className="h-auto justify-start whitespace-normal py-2 text-left text-[11px] text-muted-foreground"
                      onClick={() => {
                        setDraft(text);
                        composeRef.current?.focus();
                      }}
                    >
                      {text}
                    </Button>
                  ))}
                </div>
              </div>
            )}
            {messages.map((m, i) =>
              m.role === "system" ? (
                <div className="chat-sysline" key={i}>
                  {m.text}
                </div>
              ) : (
                <div className={`chat-row ${m.role}`} key={i}>
                  {m.role === "assistant" ? (
                    <span className="chat-avatar" aria-hidden="true">
                      <Sparkles size={13} />
                    </span>
                  ) : null}
                  <div className={`chat-bubble ${m.role}`}>
                    <MarkdownLite text={m.text} />
                    {m.role === "assistant" && m.citations && m.citations.length > 0 && (
                      <div className="chat-citations">{m.citations.map(citationChip)}</div>
                    )}
                  </div>
                  {m.role === "user" ? (
                    <span className="chat-avatar user" aria-hidden="true">
                      {initials}
                    </span>
                  ) : null}
                </div>
              ),
            )}
            {sending && (
              <div className="chat-row assistant">
                <span className="chat-avatar" aria-hidden="true">
                  <Sparkles size={13} />
                </span>
                <div className="chat-bubble assistant chat-thinking" aria-label="Assistant is thinking">
                  <span />
                  <span />
                  <span />
                </div>
              </div>
            )}
          </div>

          <form
            className="chat-compose"
            onSubmit={(e) => {
              e.preventDefault();
              void send();
            }}
          >
            <div className="chat-compose-row">
              <textarea
                ref={composeRef}
                rows={1}
                aria-label="Message the investigation assistant"
                placeholder={sending ? "Waiting for the reply…" : "Ask about this investigation…"}
                value={draft}
                disabled={sending}
                onChange={(e) => {
                  setDraft(e.target.value);
                  autoGrow();
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    void send();
                    return;
                  }
                  // Discord/Slack-style formatting: Ctrl/Cmd+B, I, U wrap the
                  // selection (or insert a placeholder) with markdown-lite
                  // notation right where the caret is.
                  const mod = e.ctrlKey || e.metaKey;
                  if (mod && ["b", "i", "u"].includes(e.key.toLowerCase())) {
                    e.preventDefault();
                    const el = e.currentTarget;
                    const markers: Record<string, [string, string]> = {
                      b: ["**", "**"],
                      i: ["*", "*"],
                      u: ["__", "__"],
                    };
                    const entry = markers[e.key.toLowerCase()];
                    if (!entry) return;
                    const [open, close] = entry;
                    const start = el.selectionStart ?? 0;
                    const end = el.selectionEnd ?? 0;
                    const selectedText = draft.slice(start, end);
                    const inner = selectedText || "text";
                    const nextDraft =
                      draft.slice(0, start) +
                      open +
                      inner +
                      close +
                      draft.slice(end);
                    setDraft(nextDraft);
                    requestAnimationFrame(() => {
                      el.focus();
                      const caret = start + open.length;
                      el.setSelectionRange(
                        selectedText ? caret : caret,
                        selectedText ? caret + inner.length : caret + inner.length,
                      );
                    });
                  }
                }}
              />
              <Button
                type="submit"
                size="icon"
                aria-label="Send message"
                disabled={!draft.trim() || sending}
              >
                <Send size={15} />
              </Button>
            </div>
            <div className="chat-compose-foot">
              <span>
                <b>**bold**</b> · <em>*italic*</em> · <u>__underline__</u> ·{" "}
                <s>~~strike~~</s> · <code>`code`</code> · Ctrl+B/I/U
              </span>
              <span>Enter to send · Shift+Enter for a new line</span>
            </div>
          </form>
        </section>

        {graphOpen && (
          <aside className="chat-graph" aria-label="Attack path visualisation">
            <AttackPathPanel caseId={id} />
          </aside>
        )}
        {railOpen && !graphOpen && (
          <aside className="chat-rail" aria-label="Chat options">
            <div className="chat-rail-heading">
              <Cable size={14} />
              Chat options
            </div>

            <div className="chat-card">
              <div className="chat-card-head">
                <Upload size={14} />
                Upload evidence
              </div>
              <p className="chat-card-copy">
                JSON, log, CSV or text. Files are hashed (SHA-256), stored immutably, then
                normalised into events.
              </p>
              <label>
                <input
                  type="file"
                  accept=".json,.log,.csv,.txt"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    e.target.value = "";
                    if (file) void runUpload(file, setUploadState);
                  }}
                />
                <Button variant="outline" size="sm" disabled={uploadState.status === "busy"}>
                  {uploadState.status === "busy" ? "Uploading…" : "Choose file"}
                </Button>
              </label>
              {uploadState.status === "success" && (
                <div className="chat-upload-result success">
                  <Check size={12} />
                  <span>
                    {uploadState.name ?? "File"} uploaded · normalised into events
                    <code className="chat-sha">{uploadState.sha256 ?? "SHA-256 unavailable"}</code>
                  </span>
                </div>
              )}
              {uploadState.status === "error" && (
                <div className="chat-upload-result error">
                  <AlertTriangle size={12} />
                  <span className="chat-upload-error">
                    {uploadState.name ?? "File"} failed: {uploadState.error ?? "Upload failed"}
                  </span>
                </div>
              )}
            </div>

            <div className="chat-card">
              <div className="chat-card-head">
                <Cable size={14} />
                Connectors
              </div>
              <div>
                {p.connectors.map((c) => (
                  <div className="chat-connector" key={c.id}>
                    <div className="flex items-center gap-8">
                      <ConnectorIcon name={c.name} />
                      <div>
                        <p>{c.name}</p>
                        <small>{c.lastSync}</small>
                      </div>
                    </div>
                    <Status value={c.status} />
                  </div>
                ))}
              </div>
              <p className="chat-card-copy">Display only. Connections are managed in Connectors.</p>
            </div>

            <div className="chat-card">
              <div className="chat-card-head">
                <FlaskConical size={14} />
                Synthetic data for testing
              </div>
              <p className="chat-card-copy">
                Builds a small AWS CloudTrail fixture client-side — failed logins, a successful
                login from a new IP, a role assumption, then reads from a sensitive S3 bucket —
                and uploads it to this case.
              </p>
              <label className="chat-card-field">
                <span className="chat-card-field-label">Target case</span>
                <select
                  className="chat-card-select"
                  value={syntheticTarget}
                  onChange={(e) => setSyntheticTarget(e.target.value)}
                  aria-label="Target case for synthetic test data"
                >
                  <option value="current">This case (#{id})</option>
                  {p.investigations
                    .filter((i) => i.id !== id)
                    .map((i) => (
                      <option key={i.id} value={i.id}>
                        {i.title} (#{i.id})
                      </option>
                    ))}
                </select>
              </label>
              <Button size="sm" onClick={generateSynthetic} disabled={syntheticState.status === "busy"}>
                {syntheticState.status === "busy" ? "Generating…" : "Generate synthetic test data"}
              </Button>
              <p className="chat-card-note">
                <AlertTriangle size={11} />
                Synthetic test data only — clearly labelled, never real customer evidence.
              </p>
              {syntheticState.status === "success" && (
                <div className="chat-upload-result success">
                  <Check size={12} />
                  <span>
                    {syntheticState.name ?? "File"} uploaded · normalised into events
                    <code className="chat-sha">{syntheticState.sha256 ?? "SHA-256 unavailable"}</code>
                  </span>
                </div>
              )}
              {syntheticState.status === "error" && (
                <div className="chat-upload-result error">
                  <AlertTriangle size={12} />
                  <span className="chat-upload-error">
                    Upload failed: {syntheticState.error ?? "unknown error"}
                  </span>
                </div>
              )}
            </div>
          </aside>
        )}
      </div>

      <EvidenceInspector item={selected} pool={allEvidence} onClose={() => setSelected(null)} />
      <Modal open={rename} onClose={() => setRename(false)} title="Rename investigation">
        <input
          aria-label="Investigation title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <Button
          disabled={!title.trim()}
          onClick={() => {
            p.rename(id, title.trim());
            setRename(false);
            toast.success("Investigation renamed");
          }}
        >
          Save name
        </Button>
      </Modal>
      <Modal open={more} onClose={() => setMore(false)} title="Investigation options">
        <Button variant="ghost" onClick={() => setRailOpen(!railOpen)}>
          <PanelRight />
          {railOpen ? "Hide chat options" : "Show chat options"}
        </Button>
        <Button
          variant="destructive"
          onClick={() => {
            setMore(false);
            setDeleting(true);
          }}
        >
          <X />
          Delete investigation
        </Button>
      </Modal>
      <Confirm
        open={deleting}
        onClose={() => setDeleting(false)}
        title="Delete investigation?"
        description="Remove this investigation from the session? Source evidence remains immutable."
        onConfirm={() => {
          p.remove(id);
          navigate({ to: "/app/investigations" });
          toast.success("Investigation deleted");
        }}
      />
    </>
  );
}
