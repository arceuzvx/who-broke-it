/**
 * Attack knowledge graph — entity-centric, not a flowchart.
 *
 * Each node is an ICON (lucide) representing the entity — principal,
 * workstation, server, IP, process, file — with the entity's NAME under it.
 * Hovering a node shows a one-line description ("Primary workstation of
 * principal bob") written by the LLM from the deterministic chain facts.
 * Hovering an edge shows the recorded action(s) that connect the pair
 * ("opened the attachment", "connected to external IP").
 *
 * Layout: deterministic force-directed placement (Fruchterman-Reingold
 * style, fixed seed) so the graph reads as an organic knowledge graph
 * while staying reproducible. Black canvas, yellow lines/icons.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  BaseEdge,
  Background,
  BackgroundVariant,
  Controls,
  EdgeLabelRenderer,
  getSmoothStepPath,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
  type Edge,
  type EdgeProps,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  AlertTriangle,
  Cpu,
  Database,
  FileWarning,
  Globe,
  HardDrive,
  KeyRound,
  Loader2,
  Mail,
  Monitor,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  Skull,
  User,
  Waypoints,
} from "lucide-react";
import { getAttackPath, type AttackPathResponse } from "@/lib/api";

/** Icon for an entity by its type and name. */
function iconFor(nodeType: string, name: string): { icon: typeof User; kind: string } {
  const t = nodeType.toLowerCase();
  const n = name.toLowerCase();
  if (t === "user" || t === "principal")
    return { icon: /attacker|malicious|unknown/.test(n) ? Skull : User, kind: "Principal" };
  if (t === "email") return { icon: Mail, kind: "Email" };
  if (t === "process") return { icon: Cpu, kind: "Process" };
  if (t === "file") return { icon: FileWarning, kind: "File" };
  if (t === "domain") return { icon: Globe, kind: "Domain" };
  if (t === "ip_address" || t === "ip") return { icon: Globe, kind: "IP" };
  if (t === "host") {
    if (/^ws-/i.test(n)) return { icon: Monitor, kind: "Workstation" };
    if (/^srv-/i.test(n)) return { icon: Server, kind: "Server" };
    return { icon: Server, kind: "Host" };
  }
  if (t.includes("database") || t.includes("db")) return { icon: Database, kind: "Database" };
  if (t.includes("network") || t.includes("lateral")) return { icon: Network, kind: "Network" };
  if (t.includes("transfer")) return { icon: HardDrive, kind: "Transfer" };
  if (t.includes("alert")) return { icon: ShieldAlert, kind: "Alert" };
  if (t.includes("auth")) return { icon: KeyRound, kind: "Auth" };
  return { icon: Waypoints, kind: "Entity" };
}

/** Deterministic force-directed layout (seeded, no randomness). */
function forceLayout(
  keys: string[],
  links: Array<[string, string]>,
  width = 1200,
  height = 900,
): Record<string, { x: number; y: number }> {
  const positions: Record<string, { x: number; y: number }> = {};
  const n = Math.max(keys.length, 1);
  keys.forEach((key, i) => {
    const angle = (2 * Math.PI * i) / n;
    positions[key] = {
      x: width / 2 + (width / 2.6) * Math.cos(angle),
      y: height / 2 + (height / 2.6) * Math.sin(angle),
    };
  });
  const repulsion = 46000;
  const springLength = 210;
  for (let iter = 0; iter < 260; iter++) {
    const fx: Record<string, number> = {};
    const fy: Record<string, number> = {};
    for (const key of keys) {
      fx[key] = 0;
      fy[key] = 0;
    }
    // Repulsion between every pair.
    for (let i = 0; i < keys.length; i++) {
      for (let j = i + 1; j < keys.length; j++) {
        const a = positions[keys[i]];
        const b = positions[keys[j]];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let dist = Math.hypot(dx, dy) || 0.01;
        if (dist > 500) continue;
        const force = repulsion / (dist * dist);
        dx /= dist;
        dy /= dist;
        fx[keys[i]] += dx * force;
        fy[keys[i]] += dy * force;
        fx[keys[j]] -= dx * force;
        fy[keys[j]] -= dy * force;
      }
    }
    // Spring attraction along links.
    for (const [s, t] of links) {
      const a = positions[s];
      const b = positions[t];
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 0.01;
      const force = (dist - springLength) * 0.02;
      fx[s] += (dx / dist) * force;
      fy[s] += (dy / dist) * force;
      fx[t] -= (dx / dist) * force;
      fy[t] -= (dy / dist) * force;
    }
    // Gentle pull to centre + integrate with cooling.
    const cooling = 1 - iter / 300;
    for (const key of keys) {
      const p = positions[key];
      p.x += Math.max(-18, Math.min(18, fx[key] * cooling));
      p.y += Math.max(-18, Math.min(18, fy[key] * cooling));
      p.x = Math.max(90, Math.min(width - 90, p.x));
      p.y = Math.max(80, Math.min(height - 80, p.y));
    }
  }
  return positions;
}

/** Entity node: icon badge + name; hover shows the LLM one-liner. */
function EntityNode({ data }: NodeProps) {
  const { icon: Icon, kind, name, description, hot } = data as {
    icon: typeof User;
    kind: string;
    name: string;
    description?: string;
    hot?: boolean;
  };
  return (
    <div className="ap2-node">
      <Handle type="target" position={Position.Top} className="ap-handle" isConnectable={false} />
      <Handle type="source" position={Position.Bottom} className="ap-handle" isConnectable={false} />
      <div
        className="ap2-badge"
        style={{
          borderColor: hot ? "var(--ap-node-border-hot)" : "var(--ap-node-border)",
          boxShadow: hot ? "0 0 12px oklch(0.8 0.16 100 / 0.35)" : undefined,
        }}
      >
        <Icon size={22} strokeWidth={1.6} style={{ color: "var(--ap-yellow)" }} />
      </div>
      <div className="ap2-name" title={name}>
        {name}
      </div>
      <div className="ap2-kind">{kind}</div>
      {description && <div className="ap2-tip">{description}</div>}
    </div>
  );
}

/** Edge styling by recorded severity and attack-window membership.
 *
 * Severity alone cannot separate the demo's routine edges from the attack
 * chain — every sequence rule in the demo set is high. The panel
 * therefore combines the recorded severity with the attack window (the
 * dense burst around the chain's last event): high-severity matches
 * INSIDE the window are the attack path; high-severity matches outside
 * it are earlier activity the correlation also tied in. Deterministic
 * on both inputs.
 */
function edgeStyleFor(
  severity: string | undefined,
  inAttackWindow: boolean,
): React.CSSProperties {
  const highish = severity === "critical" || severity === "high";
  if (highish && inAttackWindow) {
    // Attack path: bold yellow.
    return { stroke: "var(--ap-yellow)", strokeWidth: 2.4, opacity: 0.95 };
  }
  if (highish) {
    // Correlated but outside the attack window: muted steel.
    return { stroke: "#5d6b78", strokeWidth: 1.5, opacity: 0.7 };
  }
  if (severity === "medium") {
    return { stroke: "#b8a542", strokeWidth: 1.6, opacity: 0.8 };
  }
  return { stroke: "#5d6b78", strokeWidth: 1.3, opacity: 0.6 };
}

/** Edge: yellow arrow; hover reveals the recorded action(s). */
function ActionEdge({
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  style,
  data,
}: EdgeProps) {
  const [hover, setHover] = useState(false);
  const [path] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 16,
  });
  const actions = (data?.actions as string[] | undefined) ?? [];
  const midX = (sourceX + targetX) / 2;
  const midY = (sourceY + targetY) / 2;
  return (
    <g onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}>
      <BaseEdge path={path} markerEnd={markerEnd} style={style} />
      {/* wider invisible stroke so hovering the line is easy */}
      <path d={path} stroke="transparent" strokeWidth={16} fill="none" />
      {hover && actions.length > 0 && (
        <EdgeLabelRenderer>
          <div
            className="ap2-edge-tip"
            style={{
              transform: `translate(-50%, -50%) translate(${midX}px, ${midY}px)`,
            }}
          >
            {actions.map((action, i) => (
              <div key={i} className="ap2-edge-tip-line">
                {action}
              </div>
            ))}
          </div>
        </EdgeLabelRenderer>
      )}
    </g>
  );
}

const nodeTypes = { entity: EntityNode };
const edgeTypes = { action: ActionEdge };

export function AttackPathPanel({ caseId }: { caseId: string }) {
  const [data, setData] = useState<AttackPathResponse | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setState("loading");
    setError(null);
    try {
      const result = await getAttackPath(caseId);
      setData(result);
      setState("ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load attack path");
      setState("error");
    }
  }, [caseId]);

  useEffect(() => {
    void load();
  }, [load]);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const buildGraph = useCallback(
    (result: AttackPathResponse) => {
      const graph = result.graph ?? { nodes: [], edges: [], entity_descriptions: {}, actions: {} };
      const gNodes = (graph.nodes ?? []) as Array<{ key: string; node_type: string; name: string }>;
      const gEdges = (graph.edges ?? []) as Array<{
        source: string;
        target: string;
        event_ids: number[];
        severity?: string;
      }>;
      const descriptions = (graph.entity_descriptions ?? {}) as Record<string, string>;
      const actionLabels = (graph.actions ?? {}) as Record<string, string>;
      const eventsById = new Map(
        result.path_events.map((e) => [e.event_id, e] as const),
      );

      const eventType = (eventId: number) =>
        eventsById.get(eventId)?.event_type ?? "";
      const eventTime = (eventId: number) => {
        const ts = eventsById.get(eventId)?.timestamp;
        return ts
          ? new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })
          : "?";
      };
      // Attack window: within 4h of the chain's last event.
      const lastTs = result.path_events.at(-1)?.timestamp;
      const lastTime = lastTs ? new Date(lastTs).getTime() : 0;
      const isHot = (eventId: number) => {
        const ts = eventsById.get(eventId)?.timestamp;
        if (!ts) return false;
        return lastTime - new Date(ts).getTime() <= 4 * 3600 * 1000;
      };

      // Deterministic force layout over the entity graph.
      const positions = forceLayout(
        gNodes.map((n) => n.key),
        gEdges.map((e) => [e.source, e.target] as [string, string]),
      );

      // Nodes on a high-severity edge glow; baseline participants stay calm.
      const hotByEntity = new Map<string, boolean>();
      for (const edge of gEdges) {
        const hot =
          edge.event_ids.some(isHot) ||
          edge.severity === "high" ||
          edge.severity === "critical";
        hotByEntity.set(edge.source, (hotByEntity.get(edge.source) ?? false) || hot);
        hotByEntity.set(edge.target, (hotByEntity.get(edge.target) ?? false) || hot);
      }

      const flowNodes: Node[] = gNodes.map((n) => {
        const { icon, kind } = iconFor(n.node_type, n.name);
        const pos = positions[n.key] ?? { x: 400, y: 300 };
        return {
          id: n.key,
          type: "entity",
          position: { x: pos.x - 48, y: pos.y - 48 },
          data: {
            icon,
            kind,
            name: n.name,
            description: descriptions[n.key],
            hot: hotByEntity.get(n.key) ?? false,
          },
          draggable: true,
        };
      });

      const flowEdges: Edge[] = gEdges.map((edge, i) => {
        const actions = edge.event_ids.map(
          (id) => actionLabels[String(id)] ?? `${eventType(id)} · ${eventTime(id)}`,
        );
        const inWindow = edge.event_ids.some(isHot);
        const style = edgeStyleFor(edge.severity, inWindow);
        return {
          id: `e-${i}`,
          source: edge.source,
          target: edge.target,
          type: "action",
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: style.stroke as string,
            width: 18,
            height: 18,
          },
          style,
          data: { actions },
        };
      });

      setNodes(flowNodes);
      setEdges(flowEdges);
    },
    [setEdges, setNodes],
  );

  useEffect(() => {
    if (state === "ready" && data) buildGraph(data);
  }, [state, data, buildGraph]);

  if (state === "loading") {
    return (
      <div className="ap-empty">
        <Loader2 className="spin" size={16} />
        Reconstructing the knowledge graph…
      </div>
    );
  }

  if (state === "error") {
    return (
      <div className="ap-empty">
        <AlertTriangle size={16} />
        {error}
        <button className="ap-retry" onClick={() => void load()}>
          <RefreshCw size={12} /> Retry
        </button>
      </div>
    );
  }

  const graph = data?.graph;
  const nodeCount = graph?.nodes?.length ?? 0;
  const edgeCount = graph?.edges?.length ?? 0;

  if (!nodeCount) {
    return (
      <div className="ap-empty">
        <Waypoints size={16} />
        No correlated entities yet — run an investigation, then this panel
        shows who acted on what.
        <button className="ap-retry" onClick={() => void load()}>
          <RefreshCw size={12} /> Refresh
        </button>
      </div>
    );
  }

  return (
    <div className="ap-wrap">
      <div className="ap-head">
        <span className="ap-title">
          <Skull size={13} style={{ color: "var(--ap-yellow)" }} />
          Attack graph · {nodeCount} entities
        </span>
        <span className="ap-sub">
          {data?.techniques?.length
            ? [...new Set(data.techniques.map((t) => t.technique_id))].join(" · ")
            : `${edgeCount} recorded links`}
        </span>
      </div>
      <div className="ap-canvas">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          fitView
          fitViewOptions={{ padding: 0.18, maxZoom: 1.15 }}
          minZoom={0.3}
          maxZoom={2}
          proOptions={{ hideAttribution: false }}
          panOnDrag
          zoomOnScroll
        >
          <Background variant={BackgroundVariant.Dots} gap={24} size={1} color="#26240f" />
          <Controls
            showInteractive={false}
            style={{ background: "#0b0b09", border: "1px solid #2a2813", borderRadius: 6 }}
          />
        </ReactFlow>
      </div>
      <p className="ap-legend">
        <span className="ap-legend-line" style={{ background: "var(--ap-yellow)" }} aria-hidden />
        Attack-window step (high severity)
        <span className="ap-legend-line" style={{ background: "#5d6b78" }} aria-hidden />
        Earlier / routine activity
        <span className="ap-legend-line ap-legend-line-dashed" aria-hidden />
        No direct correlation
      </p>
      <p className="ap-legend">
        Hover an icon for what it is · hover an arrow for the recorded action
        · drag to rearrange, scroll to zoom
      </p>
    </div>
  );
}
