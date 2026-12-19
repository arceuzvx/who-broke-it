import { useState } from "react";
import {
  Cable,
  ArrowRight,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Check,
  X,
  Cloud,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { useProduct } from "./store";
import { PageHeading, SourceIcon, Status, Modal, Confirm } from "./common";
import type { Connector } from "@/data/scenario";
import { mockApi } from "@/services/api";
import { toast } from "sonner";
export function ConnectorsPage() {
  const p = useProduct();
  const [selected, setSelected] = useState<Connector | null>(null);
  const [disconnect, setDisconnect] = useState<string | null>(null);
  const [repo, setRepo] = useState("acme/production");
  const [permission, setPermission] = useState(true);
  const [simulateError, setSimulateError] = useState(false);
  const [busy, setBusy] = useState(false);
  async function connect(c: Connector) {
    setBusy(true);
    p.setConnector(c.id, "Connecting");
    try {
      await mockApi.connectors.initiate(c.id);
      if (!permission) {
        p.setConnector(c.id, "Permission insufficient");
        toast.error("Simulated insufficient permissions");
      } else if (simulateError) {
        p.setConnector(c.id, "Connection error");
        toast.error("Simulated connection error");
      } else {
        p.setConnector(c.id, "Connected");
        toast.success("Demo connection simulated — no live access");
      }
      setSelected(null);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageHeading
        title="Connectors"
        description="Connect your infrastructure, identity and development systems."
      />
      <div className="notice mb-7 flex items-start gap-3">
        <ShieldCheck size={17} className="text-primary shrink-0 mt-0.5" />
        <span>
          Demonstration connections only. No OAuth requests, API tokens or live retrieval. Okta
          evidence in the sample investigation is a supplied synthetic fixture.
        </span>
      </div>
      <div className="source-grid">
        {p.connectors.map((c) => (
          <div className="source-card" key={c.id}>
            <div className="flex justify-between items-start">
              <SourceIcon source={c.name} />
              <Status value={c.status} />
            </div>
            <h3 className="mt-5 text-sm">{c.name === "Okta" ? "Okta System Log" : c.name}</h3>
            <small>{c.category}</small>
            <p className="body-copy mt-4 min-h-24">{c.description}</p>
            <div className="py-4 border-y border-border mt-5 text-[10px] text-subtle space-y-2">
              <p>Last demo sync: {c.lastSync}</p>
              <p>{c.permission}</p>
            </div>
            <Button
              className="w-full mt-4"
              variant={c.status === "Connected" ? "outline" : "default"}
              onClick={() => {
                setSelected(c);
                setPermission(true);
                setSimulateError(false);
              }}
            >
              {c.status === "Connected" ? <Settings2 /> : <Cable />}
              {c.status === "Connected" ? "Manage demo connection" : "Simulate connection"}
            </Button>
          </div>
        ))}
      </div>
      <div className="section-bar mt-10">
        <h2>Coming later</h2>
        <span className="text-[10px] text-subtle">Planned · not available</span>
      </div>
      <div className="flex gap-4 flex-wrap">
        {["Microsoft Entra ID", "Google Cloud Audit Logs", "Azure Activity Log"].map((s) => (
          <div className="notice flex gap-3 items-center" key={s}>
            <Cloud size={16} />
            {s}
            <span className="text-subtle text-[9px]">Planned</span>
          </div>
        ))}
      </div>
      <Modal
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? `${selected.name} demonstration connection` : "Manage connection"}
        description="This simulation does not connect to external systems or request credentials."
      >
        {selected && (
          <>
            <div className="notice">
              <ShieldCheck size={15} className="inline mr-2" />
              {selected.permission}
            </div>
            {selected.id === "github" && (
              <div className="form-field">
                <label htmlFor="repo">Repository selection</label>
                <select id="repo" value={repo} onChange={(e) => setRepo(e.target.value)}>
                  <option>acme/production</option>
                  <option>acme/platform</option>
                </select>
              </div>
            )}
            <label className="flex gap-3 items-center text-xs">
              <input
                type="checkbox"
                checked={permission}
                onChange={(e) => setPermission(e.target.checked)}
              />
              Simulate required read-only permissions
            </label>
            <label className="flex gap-3 items-center text-xs">
              <input
                type="checkbox"
                checked={simulateError}
                onChange={(e) => setSimulateError(e.target.checked)}
              />
              Simulate connection failure
            </label>
            <Button disabled={busy} onClick={() => connect(selected)}>
              <Cable />
              {busy
                ? "Simulating…"
                : selected.status === "Connected"
                  ? "Refresh demonstration connection"
                  : "Simulate connection"}
            </Button>
            {selected.status === "Connected" && (
              <Button
                variant="outline"
                onClick={async () => {
                  p.setConnector(selected.id, "Syncing");
                  await mockApi.connectors.status(selected.id);
                  p.setConnector(selected.id, "Connected");
                  setSelected(null);
                  toast.success("Synthetic sync completed");
                }}
              >
                <RefreshCw />
                Simulate sync
              </Button>
            )}
            <Button
              variant="destructive"
              onClick={() => {
                setDisconnect(selected.id);
                setSelected(null);
              }}
            >
              <X />
              Disconnect demo source
            </Button>
          </>
        )}
      </Modal>
      <Confirm
        open={disconnect !== null}
        onClose={() => setDisconnect(null)}
        title="Disconnect demonstration source?"
        description="Future synthetic investigations will show this source as disconnected. Existing immutable evidence remains available."
        onConfirm={() => {
          if (disconnect) p.setConnector(disconnect, "Not connected");
          toast.success("Demo source disconnected");
        }}
      />
    </>
  );
}
