import { Fingerprint, Cloud, Github, CircleDot, Search, Inbox } from "lucide-react";
import type { Source } from "@/data/scenario";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import type { ReactNode } from "react";
export function Brand() {
  return (
    <span className="brand">
      <span className="brand-symbol">
        <Fingerprint size={29} strokeWidth={1.65} />
      </span>
      Who Broke It<span className="text-primary">.</span>
    </span>
  );
}
export function SourceIcon({ source }: { source: Source }) {
  return (
    <span
      className={`source-icon ${source === "AWS CloudTrail" ? "aws" : source === "GitHub" ? "github" : "okta"}`}
    >
      {source === "AWS CloudTrail" ? (
        <Cloud size={20} />
      ) : source === "GitHub" ? (
        <Github size={19} />
      ) : (
        <CircleDot size={21} />
      )}
    </span>
  );
}
export function Status({ value }: { value: string }) {
  return <span className={`status ${value.toLowerCase().replaceAll(" ", "-")}`}>{value}</span>;
}
export function SourcePills({ sources }: { sources: Source[] }) {
  return (
    <div className="source-pills">
      {sources.map((s) => (
        <span key={s}>{s === "AWS CloudTrail" ? "AWS" : s}</span>
      ))}
    </div>
  );
}
export function SearchField({
  value,
  onChange,
  placeholder = "Search investigations…",
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <div className="filter-search">
      <Search size={14} />
      <input
        aria-label={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
      />
    </div>
  );
}
export function Empty({
  title = "No results found",
  description = "Try adjusting your search or filters.",
}: {
  title?: string;
  description?: string;
}) {
  return (
    <div className="empty-state">
      <Inbox size={27} />
      <h3>{title}</h3>
      <p>{description}</p>
    </div>
  );
}
export function Modal({
  open,
  onClose,
  title,
  description,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={(value) => {
        if (!value) onClose();
      }}
    >
      <DialogContent>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description ?? "Synthetic demonstration workspace."}</DialogDescription>
        {children}
      </DialogContent>
    </Dialog>
  );
}
export function Confirm({
  open,
  onClose,
  onConfirm,
  title,
  description,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  description: string;
}) {
  return (
    <Modal open={open} onClose={onClose} title={title} description={description}>
      <div className="flex justify-end gap-2 mt-3">
        <Button variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button
          variant="destructive"
          onClick={() => {
            onConfirm();
            onClose();
          }}
        >
          Confirm
        </Button>
      </div>
    </Modal>
  );
}
export function PageHeading({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-heading">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {children && <div className="flex gap-2 flex-wrap">{children}</div>}
    </div>
  );
}
export function pageHead(title: string, description: string) {
  return {
    meta: [
      { title: `${title} — Who Broke It` },
      { name: "description", content: description },
      { property: "og:title", content: `${title} — Who Broke It` },
      { property: "og:description", content: description },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  };
}
