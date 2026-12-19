import { useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Download, FileText, ArrowLeft, ArrowRight, Printer, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useProduct } from "./store";
import { PageHeading, Status, Empty, SearchField } from "./common";
import { evidence, findings, summary, dateLabel } from "@/data/scenario";
import { downloadMarkdown } from "@/services/api";
export function ReportsPage({ selectedId }: { selectedId?: string | undefined }) {
  const p = useProduct();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const item = p.investigations.find((i) => i.id === selectedId);
  const items = p.investigations.filter(
    (i) => i.status === "Completed" && i.title.toLowerCase().includes(query.toLowerCase()),
  );
  if (item)
    return (
      <>
        <PageHeading
          title="Investigation report"
          description={`${item.id} · Synthetic demonstration report`}
        >
          <Button variant="outline" onClick={() => downloadMarkdown(item, p.reviews)}>
            <Download />
            Markdown
          </Button>
          <Button onClick={() => window.print()}>
            <Printer />
            PDF / Print
          </Button>
        </PageHeading>
        <div className="report-actions flex gap-5 mb-8">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate({ to: "/app/reports", search: {} })}
          >
            <ArrowLeft />
            All reports
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate({ to: "/app/investigations/$id", params: { id: item.id } })}
          >
            Open investigation <ArrowRight />
          </Button>
        </div>
        <article className="report-preview">
          <span className="eyebrow">Who Broke It / Investigation report</span>
          <h1 className="text-2xl font-medium mt-4 mb-3">{item.title}</h1>
          <p>
            {item.id} · Created {dateLabel(item.updated)}, 2026 · Synthetic demonstration
          </p>
          <div className="notice mt-7">
            No live sources were queried. Findings relate only to supplied synthetic records.
            Attribution and root cause remain unconfirmed.
          </div>
          <h2>Executive summary</h2>
          <p>{summary}</p>
          <h2>Incident scope</h2>
          <p>
            Production environment · November 18, 2026 · 22:10–22:31 UTC. Investigation prompt:{" "}
            {item.prompt}
          </p>
          <h2>Data sources examined</h2>
          <p>
            AWS CloudTrail, GitHub and a supplied Okta synthetic fixture. The demo connector state
            does not represent live source access.
          </p>
          <h2>Reconstructed timeline</h2>
          <div className="table-wrap mt-4">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time UTC</th>
                  <th>Observed event</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {evidence.map((e) => (
                  <tr key={e.id}>
                    <td className="font-mono">{e.timestamp.slice(11, 19)}</td>
                    <td>{e.eventType}</td>
                    <td className="text-primary">{e.id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {findings.map((f) => (
            <section key={f.id}>
              <h2>{f.classification}s</h2>
              <span className={`classification ${f.classification.toLowerCase()}`}>
                {f.id} · {f.confidence} confidence
              </span>
              <h3 className="text-sm mt-3 mb-2">{f.title}</h3>
              <p>{f.description}</p>
              <p className="mt-2">Supporting evidence: {f.supporting.join(", ")}</p>
              {p.reviews[`${item.id}:${f.id}`] && (
                <p>Human review: {p.reviews[`${item.id}:${f.id}`]}</p>
              )}
            </section>
          ))}
          <h2>Contradictory evidence</h2>
          <p>
            None identified in the supplied records. This does not establish that no contradictory
            evidence exists.
          </p>
          <h2>Evidence gaps and limitations</h2>
          <ul>
            <li>Original human identity behind the AWS session is unconfirmed.</li>
            <li>Approval and expected administrator activity context is missing.</li>
            <li>GitHub activity is temporally adjacent, not causally linked.</li>
            <li>Synthetic evidence is not cryptographically verified.</li>
          </ul>
          <h2>Recommended next steps</h2>
          <ol>
            <li>Validate identity mapping and associated MFA context.</li>
            <li>Confirm change approvals with the infrastructure team.</li>
            <li>Review the workflow modification independently.</li>
          </ol>
        </article>
      </>
    );
  return (
    <>
      <PageHeading
        title="Reports"
        description="Evidence-backed investigation reports, ready for review."
      />
      <div className="filters">
        <SearchField value={query} onChange={setQuery} placeholder="Search reports…" />
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Investigation</th>
              <th>Created</th>
              <th>Status</th>
              <th>Findings</th>
              <th>Export</th>
            </tr>
          </thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.id}>
                <td>
                  <Button
                    variant="ghost"
                    className="p-0 h-auto text-[11px]"
                    onClick={() => navigate({ to: "/app/reports", search: { id: i.id } })}
                  >
                    <FileText size={14} />
                    {i.title}
                  </Button>
                  <span className="table-subtitle">{i.id} · Synthetic report</span>
                </td>
                <td>{dateLabel(i.updated)}, 2026</td>
                <td>
                  <Status value="Needs review" />
                </td>
                <td>{i.findings} demo findings</td>
                <td>
                  <div className="flex gap-1">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => downloadMarkdown(i, p.reviews)}
                    >
                      <Download />
                      MD
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => navigate({ to: "/app/reports", search: { id: i.id } })}
                    >
                      Preview <ArrowRight />
                    </Button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!items.length && <Empty title="No reports found" />}
      </div>
      <p className="text-subtle text-[10px] mt-4">
        Exports include explicit limitations and consistent evidence references.
      </p>
    </>
  );
}
