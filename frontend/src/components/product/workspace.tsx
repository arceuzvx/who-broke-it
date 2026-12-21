import { useEffect, useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  ArrowLeft,
  ArrowRight,
  FileText,
  Pencil,
  MoreHorizontal,
  Clock,
  FileSearch,
  Sparkles,
  Check,
  X,
  Copy,
  ShieldCheck,
  Send,
  MessageSquare,
  AlertTriangle,
  GitMerge,
  Search,
  ChevronRight,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { useProduct } from "./store";
import {
  PageHeading,
  Status,
  SourcePills,
  SourceIcon,
  SearchField,
  Empty,
  Modal,
  Confirm,
} from "./common";
import {
  evidence as mockEvidence,
  findings as mockFindings,
  summary,
  scenarioStats,
  activities,
  timeLabel,
  dateLabel,
  type Evidence,
  type Finding,
} from "@/data/scenario";
import { toast } from "sonner";
export function EvidenceInspector({
  item,
  onClose,
}: {
  item: Evidence | null;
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
          <span className="demo-label">{(item.fields as any)?.sha256 ? "Uploaded file" : "Synthetic evidence"}</span>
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
          <dd className="font-mono text-[10px]">
            {(item.fields as any)?.sha256 || "Not available — synthetic record"}
          </dd>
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
              <dd>{value}</dd>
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
          {evidence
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
        {findings
          .filter((f) => f.supporting.includes(item.id))
          .map((f) => (
            <p className="body-copy mb-2" key={f.id}>
              {f.id} · {f.title}
            </p>
          ))}
        {!findings.some((f) => f.supporting.includes(item.id)) && (
          <p className="body-copy">No finding directly references this record.</p>
        )}
      </section>
    </>
  );
}
export function WorkspacePage({ id }: { id: string }) {
  const p = useProduct();
  const navigate = useNavigate();
  const item = p.investigations.find((i) => i.id === id);
  const [tab, setTab] = useState("Overview");
  const [selected, setSelected] = useState<Evidence | null>(null);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("All sources");
  const [severity, setSeverity] = useState("All severities");
  const [actor, setActor] = useState("All actors");
  const [eventType, setEventType] = useState("All event types");
  const [range, setRange] = useState("Full incident");
  const [rename, setRename] = useState(false);
  const [title, setTitle] = useState("");
  const [more, setMore] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [conversation, setConversation] = useState(true);
  const [followup, setFollowup] = useState("");
  const [sending, setSending] = useState(false);
  const [detail, setDetail] = useState<Finding | null>(null);
  const [comment, setComment] = useState("");
  const [uploading, setUploading] = useState(false);
  
  // Use real evidence from store, fallback to mock
  const realEvidence = p.evidence[id] || [];
  const displayEvidence = realEvidence.length > 0 ? realEvidence.map((e: any) => ({
    id: e.source_id,
    eventType: e.source_type,
    timestamp: e.ingested_at,
    actor: "system",
    entity: "unknown",
    source: "File upload",
    severity: "info" as const,
    sourceEventId: e.source_id,
    fields: { sha256: e.sha256 },
  })) : mockEvidence;
  
  const filtered = displayEvidence.filter(
    (e) =>
      `${e.id} ${e.actor} ${e.eventType} ${e.entity}`.toLowerCase().includes(query.toLowerCase()) &&
      (source === "All sources" || source === e.source) &&
      (severity === "All severities" || severity === e.severity) &&
      (actor === "All actors" || actor === e.actor) &&
      (eventType === "All event types" || eventType === e.eventType) &&
      (range === "Full incident" || e.timestamp >= "2026-11-18T22:17:00Z"),
  );
  if (!item)
    return (
      <>
        <PageHeading
          title="Investigation unavailable"
          description="This record may have been removed from the demonstration session."
        />
        <Button asChild variant="outline">
          <Link to="/app/investigations">
            <ArrowLeft />
            All investigations
          </Link>
        </Button>
      </>
    );
  const messages = p.conversations[id] ?? [];
  async function send() {
    if (!followup.trim()) return;
    const text = followup.trim();
    setFollowup("");
    setSending(true);
    try {
      await p.message(id, text);
    } catch {
      toast.error("Demonstration reply unavailable");
    } finally {
      setSending(false);
    }
  }
  const cite = (eid: string) => (
    <Button
      key={eid}
      className="citation h-6 px-2"
      size="sm"
      variant="ghost"
      onClick={() => setSelected(evidence.find((e) => e.id === eid) ?? null)}
    >
      {eid}
    </Button>
  );
  function review(f: Finding, status: "Accepted" | "Rejected" | "Further investigation requested") {
    p.review(id, f.id, status);
    toast.success(`Human review: ${status.toLowerCase()}`);
  }
  return (
    <>
      <Link
        to="/app/investigations"
        className="inline-flex items-center gap-2 text-subtle text-[10px] mb-5"
      >
        <ArrowLeft size={12} />
        All investigations
      </Link>
      <PageHeading title={item.title}>
        <Button
          variant="outline"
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
        <label>
          <input
            type="file"
            accept=".json,.log,.txt"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (file) {
                setUploading(true);
                try {
                  await p.uploadFile(id, file);
                  toast.success("Evidence uploaded");
                  await p.refresh(id);
                } catch (err: any) {
                  toast.error(`Upload failed: ${err.message}`);
                } finally {
                  setUploading(false);
                }
              }
              e.target.value = "";
            }}
          />
          <Button variant="outline" size="sm" disabled={uploading}>
            <FileSearch />
            {uploading ? "Uploading..." : "Upload evidence"}
          </Button>
        </label>
        <Button
          variant="ghost"
          size="icon"
          aria-label="More investigation options"
          onClick={() => setMore(true)}
        >
          <MoreHorizontal />
        </Button>
      </PageHeading>
      <div className="investigation-meta -mt-4">
        <span className="font-mono">{item.id}</span>
        <span>
          {dateLabel(item.created)}, 2026 · {item.created.slice(11, 16)} UTC
        </span>
        <Status value={item.status} />
        <SourcePills sources={item.sources} />
        <span className="demo-label">Synthetic scenario</span>
      </div>
      <div className="flex justify-between items-center gap-3">
        <div className="tab-bar flex-1">
          {[
            { name: "Overview", Icon: ScanSearchPlaceholder },
            { name: "Timeline", Icon: Clock },
            { name: "Evidence", Icon: FileSearch },
            { name: "Findings", Icon: Sparkles },
          ].map(({ name, Icon }) => (
            <Button
              variant="ghost"
              role="tab"
              aria-selected={tab === name}
              key={name}
              onClick={() => {
                setTab(name);
                setQuery("");
              }}
            >
              <Icon size={14} />
              {name}
              {name === "Evidence" && (
                <span className="tab-count">{realEvidence.length || 5}</span>
              )}
            </Button>
          ))}
        </div>
        <Button
          variant="ghost"
          size="icon"
          title={conversation ? "Hide conversation" : "Show conversation"}
          onClick={() => setConversation(!conversation)}
        >
          <MessageSquare />
        </Button>
      </div>
      <div className={conversation ? "workspace-columns" : ""}>
        <div className="min-w-0">
          {tab === "Overview" ? (
            <>
              <div className="summary-panel">
                <div className="panel-heading">
                  <FileSearch size={15} className="text-primary" />
                  Incident summary
                </div>
                <p className="body-copy">{summary}</p>
                <div className="flex gap-2 mt-4">{["E-001", "E-003", "E-004"].map(cite)}</div>
              </div>
              <div className="stats-row">
                {[
                  { value: scenarioStats.events.toLocaleString(), label: "Events analysed" },
                  { value: 5, label: "Evidence records" },
                  { value: 8, label: "Entities identified" },
                  { value: 3, label: "Findings generated" },
                  { value: 2, label: "Evidence gaps" },
                ].map((s) => (
                  <div key={s.label}>
                    <p className="stat-value">{s.value}</p>
                    <p className="stat-label">{s.label}</p>
                  </div>
                ))}
              </div>
              <div className="section-bar mt-6">
                <h2>Investigation sources</h2>
                <span className="text-subtle text-[9px]">Supplied demonstration dataset</span>
              </div>
              {(["AWS CloudTrail", "GitHub", "Okta"] as const).map((s) => (
                <div key={s} className="setting-row">
                  <div className="flex items-center gap-12">
                    <SourceIcon source={s} />
                    <div>
                      <p className="text-xs">{s}</p>
                      <small>
                        {s === "Okta"
                          ? "Synthetic fixture · not a live connection"
                          : "Demo retrieval complete"}
                      </small>
                    </div>
                  </div>
                  <span className="text-xs text-muted-foreground">
                    {s === "AWS CloudTrail" ? "1,040" : s === "GitHub" ? "96" : "148"} events
                  </span>
                </div>
              ))}
              <div className="section-bar">
                <h2>Investigation activity</h2>
                <span className="text-subtle text-[9px]">Demonstration sequence</span>
              </div>
              {activities.map((a, i) => (
                <div className="activity-item" key={a}>
                  <Check size={13} />
                  {a}
                  <time>10:{String(12 + i).padStart(2, "0")} UTC</time>
                </div>
              ))}
            </>
          ) : tab === "Timeline" || tab === "Evidence" ? (
            <>
              <div className="filters">
                <SearchField
                  value={query}
                  onChange={setQuery}
                  placeholder={tab === "Timeline" ? "Search events…" : "Search evidence…"}
                />
                <select
                  aria-label="Source filter"
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                >
                  {["All sources", "AWS CloudTrail", "GitHub", "Okta"].map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
                <select
                  aria-label="Severity filter"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                >
                  {["All severities", "High", "Medium", "Low"].map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </div>
              {tab === "Timeline" && (
                <>
                  <div className="filters">
                    <select
                      aria-label="Time range"
                      value={range}
                      onChange={(e) => setRange(e.target.value)}
                    >
                      <option>Full incident</option>
                      <option>After 22:17 UTC</option>
                    </select>
                    <select
                      aria-label="Actor filter"
                      value={actor}
                      onChange={(e) => setActor(e.target.value)}
                    >
                      {["All actors", ...new Set(evidence.map((e) => e.actor))].map((v) => (
                        <option key={v}>{v}</option>
                      ))}
                    </select>
                    <select
                      aria-label="Event type filter"
                      value={eventType}
                      onChange={(e) => setEventType(e.target.value)}
                    >
                      {["All event types", ...new Set(evidence.map((e) => e.eventType))].map(
                        (v) => (
                          <option key={v}>{v}</option>
                        ),
                      )}
                    </select>
                  </div>
                  <div className="notice flex gap-2 items-center mb-3">
                    <GitMerge size={14} className="shrink-0" />
                    Observed events · 18 Nov 2026, UTC. Temporal sequence does not establish
                    causation.
                  </div>
                </>
              )}
              {tab === "Timeline" ? (
                filtered.map((e) => (
                  <div className="timeline-item" key={e.id}>
                    <time className="timeline-time">{timeLabel(e.timestamp)}</time>
                    <div className="timeline-marker">
                      <Clock size={16} />
                    </div>
                    <div className="timeline-details">
                      <h3>
                        <Button
                          variant="link"
                          className="p-0 h-auto text-foreground text-xs"
                          onClick={() => setSelected(e)}
                        >
                          {e.eventType}
                        </Button>
                      </h3>
                      <p>{e.description}</p>
                      <small>
                        {e.actor} · {e.source} · {e.severity} relevance
                      </small>
                    </div>
                    <div>{cite(e.id)}</div>
                  </div>
                ))
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        {[
                          "Evidence ID",
                          "Source",
                          "Timestamp UTC",
                          "Event type",
                          "Actor",
                          "Related entity",
                          "Status",
                        ].map((s) => (
                          <th key={s}>{s}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {filtered.map((e) => (
                        <tr key={e.id}>
                          <td>{cite(e.id)}</td>
                          <td>{e.source}</td>
                          <td className="font-mono text-[10px]">{timeLabel(e.timestamp)}</td>
                          <td>
                            <Button
                              variant="link"
                              className="h-auto p-0 text-foreground text-[11px]"
                              onClick={() => setSelected(e)}
                            >
                              {e.eventType}
                            </Button>
                          </td>
                          <td>{e.actor}</td>
                          <td>{e.entity}</td>
                          <td>
                            <Status value="Supplied fixture" />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {!filtered.length && <Empty />}
              <p className="text-[10px] text-subtle mt-5">
                {filtered.length} of 5 records · Immutable synthetic evidence
              </p>
            </>
          ) : (
            <>
              {findings.map((f) => (
                <div className="finding" key={f.id}>
                  <div className="finding-top">
                    <span className={`classification ${f.classification.toLowerCase()}`}>
                      {f.classification} <span className="text-subtle ml-2 font-mono">{f.id}</span>
                    </span>
                    <Status value={p.reviews[`${id}:${f.id}`] ?? "Needs review"} />
                  </div>
                  <h3>
                    <Button
                      variant="ghost"
                      className="p-0 h-auto text-sm whitespace-normal text-left"
                      onClick={() => setDetail(f)}
                    >
                      {f.title}
                    </Button>
                  </h3>
                  <p className="body-copy">{f.description}</p>
                  <div className="finding-meta">
                    <span>
                      Confidence:{" "}
                      <strong className="font-medium text-foreground">{f.confidence}</strong>
                    </span>
                    <span>Supporting evidence</span>
                    <div className="flex gap-1 -mt-1">{f.supporting.map(cite)}</div>
                  </div>
                  <p className="text-[10px] text-subtle mt-4">
                    Contradictory evidence: None identified in supplied records
                  </p>
                  {f.missing.length > 0 && (
                    <p className="text-[10px] text-muted-foreground mt-3 leading-relaxed">
                      Missing: {f.missing.join(" ")}
                    </p>
                  )}
                  <div className="finding-actions">
                    <Button size="sm" variant="outline" onClick={() => review(f, "Accepted")}>
                      <Check />
                      Accept
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => review(f, "Rejected")}>
                      <X />
                      Reject
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => review(f, "Further investigation requested")}
                    >
                      <Search />
                      Investigate further
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setDetail(f)}>
                      <MessageSquare />
                      Comment
                    </Button>
                  </div>
                  {p.reviews[`${id}:${f.id}`] && (
                    <p className="text-subtle text-[10px] mt-3">
                      Human reviewer decision · AI classification and source evidence unchanged
                    </p>
                  )}
                </div>
              ))}
            </>
          )}
        </div>
        {conversation && (
          <aside className="workspace-conversation">
            <div className="conversation-heading">
              <Sparkles size={14} className="text-primary" />
              Investigation conversation<span className="demo-label ml-auto">Demo</span>
            </div>
            <div className="conversation-messages">
              <div className="conversation-message">
                <div className="message-author">
                  <span className="brand-symbol size-5">
                    <Sparkles size={13} />
                  </span>
                  Who Broke It
                </div>
                I reconstructed the supplied incident timeline and identified three findings. The
                original human identity and administrative approval context remain unresolved.
                <div className="flex gap-1 mt-3">{["E-001", "E-003"].map(cite)}</div>
                <div className="text-[9px] text-subtle mt-4 flex items-center gap-1">
                  <Check size={10} />
                  Synthetic record correlation complete
                </div>
              </div>
              {messages.map((m, i) => (
                <div className="conversation-message" key={i}>
                  <div className="message-author">
                    {m.role === "user" ? p.profile?.name : "Who Broke It"}
                  </div>
                  {m.text}
                  {m.citations && <div className="flex gap-1 mt-3">{m.citations.map(cite)}</div>}
                </div>
              ))}
              {sending && <p className="text-subtle text-[10px]">Reviewing supplied evidence…</p>}
              {messages.length === 0 && (
                <div className="space-y-2">
                  {["Are there alternative explanations?", "What evidence is still missing?"].map(
                    (text) => (
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full h-auto py-2 whitespace-normal text-left justify-start text-[10px] text-muted-foreground"
                        onClick={() => setFollowup(text)}
                        key={text}
                      >
                        {text}
                        <ChevronRight size={11} />
                      </Button>
                    ),
                  )}
                </div>
              )}
            </div>
            <form
              className="conversation-compose"
              onSubmit={(e) => {
                e.preventDefault();
                send();
              }}
            >
              <textarea
                aria-label="Ask a follow-up question"
                placeholder="Ask about this investigation…"
                value={followup}
                onChange={(e) => setFollowup(e.target.value)}
              />
              <div className="flex justify-between items-center mt-2">
                <span className="text-[9px] text-subtle">Citations, not assumptions</span>
                <Button
                  size="icon"
                  type="submit"
                  aria-label="Send follow-up"
                  disabled={!followup.trim() || sending}
                >
                  <Send size={14} />
                </Button>
              </div>
            </form>
          </aside>
        )}
      </div>
      <EvidenceInspector item={selected} onClose={() => setSelected(null)} />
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
        <Button
          variant="outline"
          onClick={() => {
            setConversation(!conversation);
            setMore(false);
          }}
        >
          <MessageSquare />
          Toggle conversation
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
        description="Remove this investigation from the demonstration session? Source evidence remains immutable."
        onConfirm={() => {
          p.remove(id);
          navigate({ to: "/app/investigations" });
          toast.success("Investigation deleted");
        }}
      />
      <Modal
        open={detail !== null}
        onClose={() => setDetail(null)}
        title={detail?.title ?? "Finding details"}
        description={
          detail
            ? `${detail.id} · ${detail.classification} · ${detail.confidence} confidence`
            : "Review supporting evidence and add a human reviewer comment."
        }
      >
        {detail && (
          <>
            <p className="body-copy">{detail.description}</p>
            <div className="flex gap-2">{detail.supporting.map(cite)}</div>
            <p className="body-copy">
              Missing evidence:{" "}
              {detail.missing.join(" ") || "None required to establish this observation."}
            </p>
            <div className="space-y-2">
              {(p.comments[`${id}:${detail.id}`] ?? []).map((c, i) => (
                <div className="notice" key={i}>
                  <span className="text-foreground">Human reviewer:</span> {c}
                </div>
              ))}
            </div>
            <textarea
              aria-label="Reviewer comment"
              placeholder="Add a reviewer comment…"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
            />
            <Button
              disabled={!comment.trim()}
              onClick={() => {
                p.comment(`${id}:${detail.id}`, comment.trim());
                setComment("");
                toast.success("Reviewer comment added");
              }}
            >
              <MessageSquare />
              Add comment
            </Button>
          </>
        )}
      </Modal>
    </>
  );
}
function ScanSearchPlaceholder({ size = 14 }: { size?: number }) {
  return <ShieldCheck size={size} />;
}
