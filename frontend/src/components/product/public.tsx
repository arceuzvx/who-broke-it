import previewAsset from "@/assets/investigation-preview.png.asset.json";
import { Link } from "@tanstack/react-router";
import {
  ArrowRight,
  ShieldCheck,
  Cable,
  ScanSearch,
  GitMerge,
  FileCheck2,
  Check,
  Home,
  Clock,
  FileSearch,
  Sparkles,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand, SourceIcon, Status } from "./common";
import { evidence, findings } from "@/data/scenario";
import type { ReactNode } from "react";
export function PublicLayout({ children }: { children: ReactNode }) {
  return (
    <>
      <header className="public-nav">
        <Link to="/" aria-label="Who Broke It home">
          <Brand />
        </Link>
        <nav className="public-links">
          <Link to="/product">Product</Link>
          <Link to="/integrations">Integrations</Link>
          <Link to="/security">Security</Link>
          <Link to="/documentation">
            Documentation <span className="text-subtle">↗</span>
          </Link>
        </nav>
        <div className="public-nav-actions">
          <Button variant="ghost" asChild>
            <Link to="/login">Log in</Link>
          </Button>
          <Button size="sm" asChild>
            <Link to="/signup">
              Get started <ArrowRight size={13} />
            </Link>
          </Button>
        </div>
      </header>
      {children}
      <footer className="footer">
        <div>
          <Brand />
          <p className="mt-4">© 2026 Who Broke It. Evidence over assumptions.</p>
        </div>
        <div className="footer-links">
          <Link to="/product">Product</Link>
          <Link to="/integrations">Integrations</Link>
          <Link to="/security">Security</Link>
          <Link to="/documentation">Documentation</Link>
          <Link to="/contact">Contact</Link>
          <Link to="/privacy">Privacy</Link>
          <Link to="/terms">Terms</Link>
        </div>
      </footer>
    </>
  );
}
export function ProductPreview() {
  return (
    <div className="product-preview">
      <div className="preview-chrome">
        <i />
        <i />
        <i />
        <span>Who Broke It / Investigations / INV-0248 · Synthetic preview</span>
      </div>
      <img
        className="preview-screenshot"
        src={previewAsset.url}
        alt="Synthetic Who Broke It investigation workspace showing five chronological evidence records and three classified findings"
        width={1078}
        height={520}
      />
      <div className="preview-inner">
        <aside className="preview-side">
          <Brand />
          <div className="preview-nav">
            <Home size={12} />
            Home
          </div>
          <div className="preview-nav active">
            <ScanSearch size={12} />
            Investigations
          </div>
          <div className="preview-nav">
            <Cable size={12} />
            Connectors
          </div>
          <div className="preview-nav">
            <FileSearch size={12} />
            Reports
          </div>
        </aside>
        <div className="preview-center">
          <div className="flex justify-between gap-3">
            <div>
              <h3 className="text-sm font-medium">Suspicious AWS IAM activity</h3>
              <p className="text-subtle text-[9px] mt-2">INV-0248 · Nov 19, 2026 · 3 sources</p>
            </div>
            <Status value="Completed" />
          </div>
          <div className="tab-bar mt-5 mb-1">
            <span className="text-[10px] pb-3 text-muted-foreground">Overview</span>
            <span className="text-[10px] pb-3 text-primary">Timeline</span>
            <span className="text-[10px] pb-3 text-muted-foreground">
              Evidence <span className="tab-count">5</span>
            </span>
            <span className="text-[10px] pb-3 text-muted-foreground">
              Findings <span className="tab-count">3</span>
            </span>
          </div>
          {evidence.map((e) => (
            <div className="preview-event" key={e.id}>
              <time>{e.timestamp.slice(11, 19)}</time>
              <Clock size={12} className="text-primary" />
              <div className="flex-1">
                <p>{e.eventType}</p>
                <span className="text-subtle text-[9px]">{e.actor}</span>
              </div>
              <span className="text-primary text-[9px] font-mono">{e.id}</span>
            </div>
          ))}
        </div>
        <aside className="preview-right">
          <div className="panel-heading">
            <Sparkles size={13} />
            Evidence-backed findings
          </div>
          {findings.map((f) => (
            <div className="py-4 border-b border-border" key={f.id}>
              <span className={`classification ${f.classification.toLowerCase()}`}>
                {f.classification}
              </span>
              <p className="text-[11px] mt-2">{f.title}</p>
              <div className="flex gap-2 mt-3">
                {f.supporting.map((id) => (
                  <span className="citation px-1" key={id}>
                    {id}
                  </span>
                ))}
              </div>
            </div>
          ))}
          <p className="text-[9px] text-subtle mt-4">Attribution remains unconfirmed.</p>
        </aside>
      </div>
    </div>
  );
}
export function Landing() {
  return (
    <PublicLayout>
      <main>
        <section className="landing-hero">
          <div className="eyebrow">
            <span className="inline-block size-1.5 rounded-full bg-primary" />
            Evidence-first security investigations
          </div>
          <h1 className="hero-title">
            Your infrastructure has the evidence.
            <br />
            <span>We connect the dots.</span>
          </h1>
          <p className="hero-description">
            Investigate security incidents across cloud infrastructure, identity systems and code
            repositories. Reconstruct timelines and uncover verifiable, evidence-backed findings.
          </p>
          <div className="hero-actions">
            <Button asChild size="lg">
              <Link to="/signup">
                Start investigating <ArrowRight size={15} />
              </Link>
            </Button>
            <Button asChild size="lg" variant="outline">
              <Link to="/product">Explore the product</Link>
            </Button>
          </div>
          <p className="hero-note">Read-only by design. Every finding backed by evidence.</p>
          <ProductPreview />
        </section>
        <section className="public-section">
          <div className="eyebrow">From question to clarity</div>
          <h2 className="section-heading">An investigation. Not another dashboard.</h2>
          <p className="section-copy">
            Follow the evidence across systems, without losing the context.
          </p>
          <div className="step-grid">
            {[
              {
                title: "Connect",
                Icon: Cable,
                text: "Connect your cloud, identity and development systems.",
              },
              {
                title: "Investigate",
                Icon: ScanSearch,
                text: "Describe the incident and define the scope of your investigation.",
              },
              {
                title: "Correlate",
                Icon: GitMerge,
                text: "Reconstruct event timelines and connect related evidence.",
              },
              {
                title: "Verify",
                Icon: FileCheck2,
                text: "Review findings, supporting records and alternative explanations.",
              },
            ].map(({ title, Icon, text }, i) => (
              <div key={title}>
                <div className="step-number">
                  0{i + 1} / {title.toUpperCase()}
                </div>
                <Icon size={24} className="text-primary" />
                <h3>{title}</h3>
                <p>{text}</p>
              </div>
            ))}
          </div>
        </section>
        <section className="integration-band">
          <div className="public-section">
            <div className="eyebrow">Your systems. One investigation.</div>
            <h2 className="section-heading">Evidence lives everywhere.</h2>
            <p className="section-copy">
              Bring cloud, code and identity activity into a single, traceable view.
            </p>
            <div className="integration-logos">
              {(["AWS CloudTrail", "GitHub", "Okta"] as const).map((s) => (
                <div className="integration-logo" key={s}>
                  <SourceIcon source={s} />
                  {s}
                </div>
              ))}
            </div>
            <p className="text-subtle text-xs mt-7">
              Available in the demonstration · Live integrations are not yet connected.
            </p>
          </div>
        </section>
        <section className="public-section">
          <div className="eyebrow">
            <ShieldCheck size={14} />
            Built for trust
          </div>
          <h2 className="section-heading">Investigate with confidence. Verify everything.</h2>
          <p className="section-copy">
            Read-only access, least-privilege permissions and traceable evidence provenance are
            foundational design principles. Production security controls will be enforced by the
            backend.
          </p>
          <div className="flex flex-wrap gap-6 mt-8 text-xs text-muted-foreground">
            {["Read-only by default", "Evidence provenance", "Controlled access"].map((s) => (
              <span className="flex items-center gap-2" key={s}>
                <Check size={14} className="text-success" />
                {s}
              </span>
            ))}
          </div>
          <Button asChild variant="link" className="p-0 mt-5">
            <Link to="/security">
              Our security approach <ArrowRight />
            </Link>
          </Button>
        </section>
      </main>
    </PublicLayout>
  );
}
export function PublicPage({ kind }: { kind: string }) {
  const content: Record<string, { eyebrow: string; title: string; description: string }> = {
    product: {
      eyebrow: "The investigation workspace",
      title: "Evidence first. Answers you can verify.",
      description:
        "A focused workspace for reconstructing incidents, inspecting source records and reviewing observations, inferences and hypotheses.",
    },
    integrations: {
      eyebrow: "Connected evidence",
      title: "Cloud. Identity. Code.",
      description:
        "Bring the context together with read-only integrations. These interfaces are available in demonstration mode; live retrieval requires the future backend.",
    },
    security: {
      eyebrow: "Security by design",
      title: "Trust is built on evidence.",
      description:
        "Our architecture is designed around least privilege, immutable source evidence and controlled access. These are design principles, not claims of completed certification.",
    },
    documentation: {
      eyebrow: "Documentation",
      title: "The investigation workflow",
      description:
        "Connect sources, define an incident scope, inspect the reconstructed timeline, review evidence and export findings.",
    },
    privacy: {
      eyebrow: "Privacy",
      title: "Your investigation data",
      description:
        "This prototype uses synthetic data. Do not submit sensitive customer evidence or production credentials. Production privacy terms will be provided before live data processing.",
    },
    terms: {
      eyebrow: "Terms",
      title: "Demonstration terms",
      description:
        "This frontend is a demonstration, not a live security service. Synthetic findings are not advice about your infrastructure. Production terms will be provided before general availability.",
    },
    contact: {
      eyebrow: "Contact",
      title: "Let’s talk investigations.",
      description:
        "Contact submission is not connected yet. Explore the demonstration workspace while the production service is in development.",
    },
  };
  const c = content[kind] ?? {
    eyebrow: "Who Broke It",
    title: "Evidence-first investigations",
    description: "Inspect evidence and review findings.",
  };
  return (
    <PublicLayout>
      <main className="public-section">
        <div className="eyebrow">{c.eyebrow}</div>
        <h1 className="section-heading">{c.title}</h1>
        <p className="section-copy">{c.description}</p>
        {kind === "product" ? (
          <>
            <ProductPreview />
            <div className="step-grid">
              {["Overview", "Timeline", "Evidence", "Findings"].map((s) => (
                <div key={s}>
                  <FileSearch className="text-primary" size={22} />
                  <h3>{s}</h3>
                  <p>Trace the synthetic incident back to its underlying records.</p>
                </div>
              ))}
            </div>
          </>
        ) : kind === "integrations" ? (
          <div className="source-grid mt-10">
            {(["AWS CloudTrail", "GitHub", "Okta"] as const).map((s) => (
              <div className="source-card" key={s}>
                <SourceIcon source={s} />
                <h3 className="mt-4">{s}</h3>
                <p className="body-copy mt-3">
                  Demonstration interface available. Live connection not configured.
                </p>
                <span className="demo-label mt-4">Demo available</span>
              </div>
            ))}
          </div>
        ) : kind === "security" ? (
          <div className="step-grid">
            {[
              "Read-only integrations",
              "Least-privilege permissions",
              "Evidence provenance",
              "Tenant isolation",
            ].map((s) => (
              <div key={s}>
                <ShieldCheck size={24} className="text-primary" />
                <h3>{s}</h3>
                <p>
                  Required production control. Backend enforcement and verification are pending.
                </p>
              </div>
            ))}
          </div>
        ) : kind === "documentation" ? (
          <div className="mt-10 space-y-7">
            {[
              "1. Connect your sources",
              "2. Describe the incident",
              "3. Inspect timeline and evidence",
              "4. Review and share findings",
            ].map((s) => (
              <div key={s}>
                <h2 className="text-base mb-2">{s}</h2>
                <p className="body-copy">
                  The demo uses a consistent synthetic scenario. Source references remain available
                  throughout the investigation.
                </p>
              </div>
            ))}
          </div>
        ) : null}
        <div className="hero-actions justify-start mt-10">
          <Button asChild>
            <Link to="/signup">
              Try the demonstration <ArrowRight />
            </Link>
          </Button>
        </div>
      </main>
    </PublicLayout>
  );
}
