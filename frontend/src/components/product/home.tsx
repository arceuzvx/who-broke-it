import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  ArrowRight,
  Plus,
  Sparkles,
  ScanSearch,
  Sun,
  X,
  ChevronRight,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { useProduct } from "./store";
import {
  PageHeading,
  SourceIcon,
  Status,
  SourcePills,
  Empty,
  SearchField,
  Modal,
  Confirm,
} from "./common";
import { dateLabel, examplePrompt, type Investigation } from "@/data/scenario";
import { toast } from "sonner";
export function InvestigationTable({
  items,
  actions = false,
}: {
  items: Investigation[];
  actions?: boolean;
}) {
  const product = useProduct();
  const [deleting, setDeleting] = useState<string | null>(null);
  return (
    <>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Investigation</th>
              <th>Status</th>
              <th>Created</th>
              <th>Sources</th>
              {actions && <th>Findings</th>}
              <th>Last updated</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.id}>
                <td>
                  <Link to="/app/investigations/$id" params={{ id: i.id }} className="table-title">
                    <ScanSearch size={15} />
                    <span>
                      {i.title}
                      <span className="table-subtitle">{i.id}</span>
                    </span>
                  </Link>
                </td>
                <td>
                  <Status value={i.status} />
                </td>
                <td>{dateLabel(i.created)}, 2026</td>
                <td>
                  <SourcePills sources={i.sources} />
                </td>
                {actions && <td>{i.findings}</td>}
                <td>
                  {dateLabel(i.updated)} · {i.updated.slice(11, 16)} UTC
                </td>
                <td>
                  {actions ? (
                    <Button
                      variant="ghost"
                      size="icon"
                      title={`Delete ${i.title}`}
                      onClick={() => setDeleting(i.id)}
                    >
                      <X size={13} />
                    </Button>
                  ) : (
                    <Button variant="ghost" size="icon" asChild>
                      <Link
                        to="/app/investigations/$id"
                        params={{ id: i.id }}
                        aria-label={`Open ${i.title}`}
                      >
                        <ChevronRight size={13} />
                      </Link>
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!items.length && <Empty />}
      </div>
      <Confirm
        open={deleting !== null}
        onClose={() => setDeleting(null)}
        title="Delete investigation?"
        description="This removes the investigation from this demonstration session. Original source evidence is not modified."
        onConfirm={() => {
          if (deleting) product.remove(deleting);
          toast.success("Demonstration investigation deleted");
        }}
      />
    </>
  );
}
export function HomePage() {
  const product = useProduct();
  const navigate = useNavigate();
  const [prompt, setPrompt] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function start() {
    if (!prompt.trim()) {
      setError("Describe the incident before starting.");
      return;
    }
    setBusy(true);
    try {
      const item = await product.create(prompt.trim());
      await navigate({ to: "/app/investigations/$id", params: { id: item.id } });
      toast.success("Demonstration investigation created");
    } catch {
      setError("Unable to create the investigation. Please try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="launchpad">
      <div className="greeting">
        <Sun size={15} />
        Good evening, {product.profile?.name.split(" ")[0]}.
      </div>
      <h1 className="launch-title">What happened? Let’s find out.</h1>
      <p className="text-muted-foreground text-xs leading-relaxed">
        Investigate an incident. Ask a question. Follow the evidence.
      </p>
      <div className="prompt-box">
        <textarea
          aria-label="Investigation prompt"
          placeholder="Describe the incident you want to investigate…"
          value={prompt}
          onChange={(e) => {
            setPrompt(e.target.value);
            setError("");
          }}
        />
        <div className="prompt-footer">
          <span className="prompt-meta">
            <ShieldCheck size={13} />
            Read-only sources <span className="text-subtle">· Synthetic data</span>
          </span>
          <div className="flex gap-2">
            <Button
              variant="ghost"
              size="icon"
              title="Clear prompt"
              disabled={!prompt}
              onClick={() => setPrompt("")}
            >
              <X size={14} />
            </Button>
            <Button disabled={busy} onClick={start}>
              <Sparkles size={14} />
              {busy ? "Investigating…" : "Start investigation"}
              <ArrowRight size={14} />
            </Button>
          </div>
        </div>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-xs mt-3">
          {error}
        </p>
      )}
      <div className="prompt-suggestions">
        {[
          "Suspicious AWS activity",
          "Unusual authentication",
          "Potentially compromised account",
          "Suspicious deployment changes",
        ].map((p, i) => (
          <Button
            key={p}
            variant="outline"
            size="sm"
            onClick={() =>
              setPrompt(
                i === 0
                  ? examplePrompt
                  : `Investigate ${p.toLowerCase()} in the production environment. Show supporting evidence and alternative explanations.`,
              )
            }
          >
            <ScanSearch size={11} />
            {p}
          </Button>
        ))}
      </div>
      <div className="section-bar">
        <h2>
          Connected sources <span className="text-subtle text-[10px] ml-2">Demo environment</span>
        </h2>
        <Link to="/app/connectors">
          Manage connectors <ArrowRight size={12} />
        </Link>
      </div>
      <div className="source-grid">
        {product.connectors.map((c) => (
          <div className="source-card" key={c.id}>
            <div className="source-card-head">
              <SourceIcon source={c.name} />
              <div>
                <h3>{c.name}</h3>
                <small>{c.category}</small>
              </div>
            </div>
            <div className="source-card-footer">
              <Status value={c.status} />
              <span>
                {c.status === "Connected"
                  ? `Demo sync · ${c.lastSync.split(", ")[1]}`
                  : "No live connection"}
              </span>
            </div>
          </div>
        ))}
      </div>
      <div className="section-bar">
        <h2>Recent investigations</h2>
        <Link to="/app/investigations">
          View all investigations <ArrowRight size={12} />
        </Link>
      </div>
      <InvestigationTable items={product.investigations.slice(0, 4)} />
      <div className="table-footer">
        <span>Showing your latest investigations</span>
        <span>All records are synthetic</span>
      </div>
      <div className="notice mt-7 flex items-start gap-3">
        <ShieldCheck size={17} className="text-subtle shrink-0 mt-0.5" />
        <span>
          Evidence, not assumptions. Observations, inferences and hypotheses remain distinct
          throughout every investigation.
        </span>
      </div>
    </div>
  );
}
export function InvestigationsPage() {
  const p = useProduct();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("All");
  const [date, setDate] = useState("All dates");
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const [prompt, setPrompt] = useState("");
  const [busy, setBusy] = useState(false);
  const filtered = p.investigations.filter(
    (i) =>
      i.title.toLowerCase().includes(query.toLowerCase()) &&
      (status === "All" || i.status === status) &&
      (date === "All dates" || i.created.startsWith("2026-11-19")),
  );
  const count = Math.max(1, Math.ceil(filtered.length / 8));
  async function create() {
    if (!prompt.trim()) return;
    setBusy(true);
    try {
      const i = await p.create(prompt.trim());
      setCreating(false);
      await navigate({ to: "/app/investigations/$id", params: { id: i.id } });
    } catch {
      toast.error("Could not create the demonstration investigation");
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageHeading
        title="Investigations"
        description="Review and manage your security investigations."
      >
        <Button onClick={() => setCreating(true)}>
          <Plus />
          New investigation
        </Button>
      </PageHeading>
      <div className="tab-bar">
        {["All", "Running", "Completed", "Needs review", "Failed"].map((s) => (
          <Button
            variant="ghost"
            role="tab"
            aria-selected={s === status}
            key={s}
            onClick={() => {
              setStatus(s);
              setPage(1);
            }}
          >
            {s}
            <span className="tab-count">
              {p.investigations.filter((i) => s === "All" || i.status === s).length}
            </span>
          </Button>
        ))}
      </div>
      <div className="filters">
        <SearchField
          value={query}
          onChange={(v) => {
            setQuery(v);
            setPage(1);
          }}
        />
        <select
          aria-label="Date filter"
          value={date}
          onChange={(e) => {
            setDate(e.target.value);
            setPage(1);
          }}
        >
          <option>All dates</option>
          <option>November 19</option>
        </select>
        <select
          aria-label="Status filter"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(1);
          }}
        >
          {["All", "Draft", "Queued", "Running", "Completed", "Needs review", "Failed"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      </div>
      <InvestigationTable items={filtered.slice((page - 1) * 8, page * 8)} actions />
      <div className="table-footer">
        <span>{filtered.length} investigations · Synthetic data</span>
        <div className="flex items-center gap-3">
          <Button
            variant="outline"
            size="sm"
            disabled={page === 1}
            onClick={() => setPage((v) => v - 1)}
          >
            Previous
          </Button>
          {page} / {count}
          <Button
            variant="outline"
            size="sm"
            disabled={page >= count}
            onClick={() => setPage((v) => v + 1)}
          >
            Next
          </Button>
        </div>
      </div>
      <Modal
        open={creating}
        onClose={() => setCreating(false)}
        title="New investigation"
        description="Describe an incident to run the complete synthetic scenario."
      >
        <textarea
          rows={5}
          aria-label="New investigation prompt"
          placeholder="Describe the incident…"
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
        />
        <Button disabled={!prompt.trim() || busy} onClick={create}>
          <Sparkles />
          {busy ? "Creating…" : "Start demonstration investigation"}
        </Button>
      </Modal>
    </>
  );
}
