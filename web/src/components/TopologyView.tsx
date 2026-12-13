import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Compass,
  ExternalLink,
  Filter,
  GitBranch,
  Globe,
  Laptop,
  Maximize2,
  MessageSquareText,
  Network,
  RefreshCw,
  RotateCcw,
  Router,
  Search,
  Server,
  Tag,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { api, formatBytes, protocolColor, stateBadgeClass } from '../api';
import { useI18n, type I18nKey } from '../i18n';
import type { SessionInfo, TopologyData, TopologyEdge, TopologyNode } from '../types';

type LayoutMode = 'force' | 'radial' | 'circle';
type MetricMode = 'bytes' | 'packets';

interface TopologyPreset {
  id: string;
  label?: string;
  labelKey?: I18nKey;
  titleKey: I18nKey;
  filterExpr: string;
  color: string;
}

const TOPOLOGY_PRESETS: TopologyPreset[] = [
  {
    id: 'http',
    label: 'HTTP',
    titleKey: 'topology.presetHttpTitle',
    filterExpr: 'http',
    color: protocolColor('HTTP'),
  },
  {
    id: 'http-error',
    labelKey: 'topology.presetHttpError',
    titleKey: 'topology.presetHttpErrorTitle',
    filterExpr: 'http && http.status >= 400',
    color: 'var(--rose)',
  },
  {
    id: 'web',
    labelKey: 'topology.presetWeb',
    titleKey: 'topology.presetWebTitle',
    filterExpr: 'http || tls',
    color: protocolColor('TLS'),
  },
  {
    id: 'dns',
    label: 'DNS',
    titleKey: 'topology.presetDnsTitle',
    filterExpr: 'dns',
    color: protocolColor('DNS'),
  },
  {
    id: 'ws',
    label: 'WS',
    titleKey: 'topology.presetWsTitle',
    filterExpr: 'ws',
    color: protocolColor('WS'),
  },
];

const PRESET_COVERED_PROTOS = new Set(['HTTP', 'DNS', 'WS']);

interface Point {
  x: number;
  y: number;
}

interface TopologyViewProps {
  sessions: SessionInfo[];
  refreshToken: number;
  initialFocusIp?: string | null;
  onApplyFilter: (expr: string) => void;
  onOpenSessionFlow: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
}

function nodeTotalTraffic(node: TopologyNode, metric: MetricMode): number {
  return metric === 'bytes' ? node.bytesIn + node.bytesOut : node.packetsIn + node.packetsOut;
}

function edgeTraffic(edge: TopologyEdge, metric: MetricMode): number {
  return metric === 'bytes' ? edge.bytes : edge.packets;
}

function nodeRadius(node: TopologyNode, maxTraffic: number, metric: MetricMode): number {
  const v = nodeTotalTraffic(node, metric);
  const ratio = maxTraffic > 0 ? Math.log1p(v) / Math.log1p(maxTraffic) : 0;
  return 17 + ratio * 13;
}

function edgeStrokeWidth(edge: TopologyEdge, maxTraffic: number, metric: MetricMode): number {
  const v = edgeTraffic(edge, metric);
  const ratio = maxTraffic > 0 ? Math.log1p(v) / Math.log1p(maxTraffic) : 0;
  return 1.5 + ratio * 4.2;
}

function scopeStrokeColor(scope: string): string {
  switch (scope) {
    case 'private':
      return 'var(--emerald)';
    case 'public':
      return 'var(--accent)';
    case 'loopback':
    case 'linklocal':
      return 'var(--violet)';
    case 'multicast':
      return 'var(--amber)';
    default:
      return 'var(--text-3)';
  }
}

function computeLayout(
  nodes: TopologyNode[],
  edges: TopologyEdge[],
  mode: LayoutMode,
  metric: MetricMode,
): Record<string, Point> {
  const positions: Record<string, Point> = {};
  const n = nodes.length;
  if (n === 0) return positions;
  if (n === 1) {
    positions[nodes[0].id] = { x: 0, y: 0 };
    return positions;
  }

  if (mode === 'circle') {
    const scopeOrder: Record<string, number> = {
      gateway: 0,
      private: 1,
      loopback: 2,
      linklocal: 3,
      multicast: 4,
      public: 5,
      other: 6,
    };
    const sorted = [...nodes].sort((a, b) => {
      const sa = scopeOrder[a.role === 'gateway' ? 'gateway' : a.scope] ?? 6;
      const sb = scopeOrder[b.role === 'gateway' ? 'gateway' : b.scope] ?? 6;
      if (sa !== sb) return sa - sb;
      return nodeTotalTraffic(b, metric) - nodeTotalTraffic(a, metric);
    });
    const radius = Math.max(150, n * 24);
    sorted.forEach((node, idx) => {
      const angle = (2 * Math.PI * idx) / n - Math.PI / 2;
      positions[node.id] = {
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
      };
    });
    return positions;
  }

  if (mode === 'radial') {
    // Place internal/private/loopback/local hosts on inner hub/ring, external/public on outer ring
    const inner: TopologyNode[] = [];
    const outer: TopologyNode[] = [];
    for (const node of nodes) {
      if (node.scope === 'private' || node.scope === 'loopback' || node.scope === 'linklocal') {
        inner.push(node);
      } else {
        outer.push(node);
      }
    }
    // If all nodes fall into one bucket, put highest-degree hub in center and rest in outer ring
    if (inner.length === 0 || outer.length === 0) {
      const byDegree = [...nodes].sort((a, b) => {
        if (b.degree !== a.degree) return b.degree - a.degree;
        return nodeTotalTraffic(b, metric) - nodeTotalTraffic(a, metric);
      });
      inner.length = 0;
      outer.length = 0;
      inner.push(byDegree[0]);
      outer.push(...byDegree.slice(1));
    } else {
      inner.sort((a, b) => {
        if (b.degree !== a.degree) return b.degree - a.degree;
        return nodeTotalTraffic(b, metric) - nodeTotalTraffic(a, metric);
      });
    }

    const innerAngles = new Map<string, number>();
    if (inner.length === 1) {
      positions[inner[0].id] = { x: 0, y: 0 };
      innerAngles.set(inner[0].id, 0);
    } else {
      const rInner = Math.max(105, inner.length * 26);
      inner.forEach((node, idx) => {
        const angle = (2 * Math.PI * idx) / inner.length - Math.PI / 2;
        positions[node.id] = {
          x: Math.cos(angle) * rInner,
          y: Math.sin(angle) * rInner,
        };
        innerAngles.set(node.id, angle);
      });
    }

    // Order outer nodes by average angle of their connected inner peers to minimize crossings
    const peerMap = new Map<string, string[]>();
    for (const e of edges) {
      if (!peerMap.has(e.source)) peerMap.set(e.source, []);
      if (!peerMap.has(e.target)) peerMap.set(e.target, []);
      peerMap.get(e.source)!.push(e.target);
      peerMap.get(e.target)!.push(e.source);
    }

    const outerWithAngle = outer.map((node, i) => {
      const peers = peerMap.get(node.id) || [];
      let sumSin = 0;
      let sumCos = 0;
      let count = 0;
      for (const pid of peers) {
        const ang = innerAngles.get(pid);
        if (ang !== undefined) {
          sumSin += Math.sin(ang);
          sumCos += Math.cos(ang);
          count++;
        }
      }
      const pref = count > 0 ? Math.atan2(sumSin / count, sumCos / count) : (i / Math.max(1, outer.length)) * 2 * Math.PI;
      return { node, pref };
    });
    outerWithAngle.sort((a, b) => a.pref - b.pref);

    const rOuter = Math.max(
      inner.length > 1 ? Math.max(105, inner.length * 26) + 175 : 210,
      outerWithAngle.length * 24,
    );
    outerWithAngle.forEach(({ node }, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, outerWithAngle.length) - Math.PI / 2;
      positions[node.id] = {
        x: Math.cos(angle) * rOuter,
        y: Math.sin(angle) * rOuter,
      };
    });
    return positions;
  }

  // Force-directed layout (deterministic Fruchterman-Reingold variant with collision avoidance)
  const idxById = new Map<string, number>();
  const xs = new Float64Array(n);
  const ys = new Float64Array(n);
  const dxs = new Float64Array(n);
  const dys = new Float64Array(n);

  const sorted = [...nodes].sort((a, b) => {
    if (b.degree !== a.degree) return b.degree - a.degree;
    return a.id.localeCompare(b.id);
  });

  // Deterministic initial placement: highest-degree node near center, others on golden-angle spiral
  const initSpread = Math.max(120, Math.sqrt(n) * 90);
  sorted.forEach((node, i) => {
    idxById.set(node.id, i);
    if (i === 0) {
      xs[i] = 0;
      ys[i] = 0;
    } else {
      const angle = i * 2.399963229728653; // golden angle
      const r = (Math.sqrt(i) / Math.sqrt(n)) * initSpread;
      xs[i] = Math.cos(angle) * r;
      ys[i] = Math.sin(angle) * r;
    }
  });

  const edgePairs: [number, number, number][] = [];
  for (const e of edges) {
    const s = idxById.get(e.source);
    const t = idxById.get(e.target);
    if (s !== undefined && t !== undefined && s !== t) {
      edgePairs.push([s, t, 1 + Math.log1p(edgeTraffic(e, metric)) * 0.08]);
    }
  }

  const idealLen = Math.max(145, Math.min(240, 125 + Math.sqrt(n) * 18));
  const repulsionK = idealLen * idealLen * 1.45;
  const iterations = n > 80 ? 130 : 180;
  let temp = idealLen * 1.6;
  const minDist = 84; // prevent label & circle overlap

  for (let iter = 0; iter < iterations; iter++) {
    dxs.fill(0);
    dys.fill(0);

    // Pairwise repulsion
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = xs[i] - xs[j];
        let dy = ys[i] - ys[j];
        let distSq = dx * dx + dy * dy;
        if (distSq < 1) {
          dx = ((i % 5) - 2) * 0.5 + 0.1;
          dy = ((j % 5) - 2) * 0.5 - 0.1;
          distSq = dx * dx + dy * dy;
        }
        const dist = Math.sqrt(distSq);
        let force = repulsionK / distSq;
        if (dist < minDist) {
          force += (minDist - dist) * 1.8;
        }
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        dxs[i] += fx;
        dys[i] += fy;
        dxs[j] -= fx;
        dys[j] -= fy;
      }
    }

    // Spring attraction along edges
    for (const [s, t, weight] of edgePairs) {
      const dx = xs[t] - xs[s];
      const dy = ys[t] - ys[s];
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const force = ((dist - idealLen) * 0.14) * Math.min(2.2, weight);
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      dxs[s] += fx;
      dys[s] += fy;
      dxs[t] -= fx;
      dys[t] -= fy;
    }

    // Gentle center gravity (slightly stronger for disconnected components)
    for (let i = 0; i < n; i++) {
      dxs[i] -= xs[i] * 0.035;
      dys[i] -= ys[i] * 0.035;
    }

    // Apply displacements capped by cooling temperature
    for (let i = 0; i < n; i++) {
      const disp = Math.sqrt(dxs[i] * dxs[i] + dys[i] * dys[i]);
      if (disp > 0) {
        const capped = Math.min(disp, temp);
        xs[i] += (dxs[i] / disp) * capped;
        ys[i] += (dys[i] / disp) * capped;
      }
    }
    temp *= 0.968;
  }

  // Re-center around centroid
  let cx = 0;
  let cy = 0;
  for (let i = 0; i < n; i++) {
    cx += xs[i];
    cy += ys[i];
  }
  cx /= n;
  cy /= n;
  sorted.forEach((node, i) => {
    positions[node.id] = { x: xs[i] - cx, y: ys[i] - cy };
  });
  return positions;
}

function renderRoleGlyph(role: string, color: string) {
  switch (role) {
    case 'dns':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <circle cx={0} cy={0} r={6.5} />
          <ellipse cx={0} cy={0} rx={3} ry={6.5} />
          <line x1={-6.5} y1={0} x2={6.5} y2={0} />
        </g>
      );
    case 'gateway':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-7} y={-2} width={14} height={6} rx={1.5} />
          <line x1={-3.5} y1={-2} x2={-5.5} y2={-6.5} />
          <line x1={3.5} y1={-2} x2={5.5} y2={-6.5} />
          <circle cx={-3.5} cy={1} r={0.8} fill={color} />
          <circle cx={0} cy={1} r={0.8} fill={color} />
          <circle cx={3.5} cy={1} r={0.8} fill={color} />
        </g>
      );
    case 'server':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-6.5} y={-6.5} width={13} height={5} rx={1.2} />
          <rect x={-6.5} y={1.5} width={13} height={5} rx={1.2} />
          <circle cx={-3.5} cy={-4} r={0.7} fill={color} />
          <circle cx={-3.5} cy={4} r={0.7} fill={color} />
        </g>
      );
    case 'client':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-6} y={-5.5} width={12} height={8} rx={1.2} />
          <line x1={-8} y1={5} x2={8} y2={5} />
        </g>
      );
    default:
      return (
        <g stroke={color} strokeWidth={1.6} fill="none">
          <circle cx={0} cy={0} r={4.5} />
          <circle cx={0} cy={0} r={1.4} fill={color} />
        </g>
      );
  }
}

function RoleIcon({ role, size = 14 }: { role: string; size?: number }) {
  switch (role) {
    case 'dns':
      return <Globe size={size} />;
    case 'gateway':
      return <Router size={size} />;
    case 'server':
      return <Server size={size} />;
    case 'client':
      return <Laptop size={size} />;
    default:
      return <Network size={size} />;
  }
}

export const TopologyView: React.FC<TopologyViewProps> = ({
  sessions,
  refreshToken,
  initialFocusIp,
  onApplyFilter,
  onOpenSessionFlow,
  onOpenFollowStream,
}) => {
  const { t } = useI18n();

  const [data, setData] = useState<TopologyData | null>(null);
  const [loading, setLoading] = useState(false);
  const [activePresetId, setActivePresetId] = useState<string>('');
  const [protocolFilter, setProtocolFilter] = useState('');
  const [anomalyOnly, setAnomalyOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [layoutMode, setLayoutMode] = useState<LayoutMode>('force');
  const [metricMode, setMetricMode] = useState<MetricMode>('bytes');
  const [showHostnames, setShowHostnames] = useState(true);
  const [layoutNonce, setLayoutNonce] = useState(0);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(initialFocusIp || null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);

  const [positions, setPositions] = useState<Record<string, Point>>({});
  const [viewport, setViewport] = useState<{ tx: number; ty: number; scale: number }>({
    tx: 0,
    ty: 0,
    scale: 1,
  });

  const canvasWrapRef = useRef<HTMLDivElement>(null);
  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>({ w: 800, h: 600 });
  const userMovedViewportRef = useRef(false);

  // Pointer drag state (pan canvas or drag node)
  const dragStateRef = useRef<
    | { kind: 'pan'; startClientX: number; startClientY: number; origTx: number; origTy: number; moved: boolean }
    | { kind: 'node'; nodeId: string; startClientX: number; startClientY: number; origX: number; origY: number; moved: boolean }
    | null
  >(null);
  const [isDragging, setIsDragging] = useState(false);

  // Observe canvas container dimensions
  useEffect(() => {
    const el = canvasWrapRef.current;
    if (!el) return;
    const update = () => {
      if (el.clientWidth > 0 && el.clientHeight > 0) {
        setCanvasSize({ w: el.clientWidth, h: el.clientHeight });
      }
    };
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const activePreset = useMemo(
    () => TOPOLOGY_PRESETS.find((p) => p.id === activePresetId) ?? null,
    [activePresetId],
  );

  // Fetch topology data from backend
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .getTopology({
        filter: activePreset?.filterExpr || undefined,
        protocol: activePreset ? undefined : protocolFilter || undefined,
        anomaly: anomalyOnly || undefined,
        maxNodes: 150,
      })
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setLoading(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activePreset, protocolFilter, anomalyOnly, refreshToken]);

  // Apply client-side search filter (matching nodes + their incident edges and immediate peers)
  const { visibleNodes, visibleEdges, matchedNodeIds } = useMemo(() => {
    const allNodes = data?.nodes || [];
    const allEdges = data?.edges || [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return {
        visibleNodes: allNodes,
        visibleEdges: allEdges,
        matchedNodeIds: new Set<string>(),
      };
    }

    const directMatches = new Set<string>();
    for (const node of allNodes) {
      const hay = [
        node.ip,
        node.label,
        ...(node.hostnames || []),
        node.role,
        node.scope,
        ...(node.protocols || []),
        ...(node.topPorts || []).map(String),
      ]
        .join(' ')
        .toLowerCase();
      if (hay.includes(q)) {
        directMatches.add(node.id);
      }
    }

    // Also include nodes on edges matching port/protocol/anomaly query
    const keptEdges: TopologyEdge[] = [];
    const includedNodes = new Set<string>(directMatches);
    for (const edge of allEdges) {
      const edgeHay = [
        edge.source,
        edge.target,
        edge.primaryProto,
        ...(edge.protocols || []),
        ...(edge.ports || []).map(String),
        ...(edge.anomalies || []),
      ]
        .join(' ')
        .toLowerCase();
      if (directMatches.has(edge.source) || directMatches.has(edge.target) || edgeHay.includes(q)) {
        keptEdges.push(edge);
        includedNodes.add(edge.source);
        includedNodes.add(edge.target);
      }
    }

    const keptNodes = allNodes.filter((n) => includedNodes.has(n.id));
    return {
      visibleNodes: keptNodes,
      visibleEdges: keptEdges,
      matchedNodeIds: directMatches,
    };
  }, [data, searchQuery]);

  // Clear invalid selection if node/edge disappeared after filter or capture reset
  useEffect(() => {
    if (selectedNodeId && !visibleNodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(null);
    }
    if (selectedEdgeId && !visibleEdges.some((e) => e.id === selectedEdgeId)) {
      setSelectedEdgeId(null);
    }
  }, [visibleNodes, visibleEdges, selectedNodeId, selectedEdgeId]);

  const fitPositionsToViewport = useCallback(
    (posMap: Record<string, Point>, nodesList: TopologyNode[], size: { w: number; h: number }) => {
      if (nodesList.length === 0) {
        setViewport({ tx: size.w / 2, ty: size.h / 2, scale: 1 });
        return;
      }
      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      let maxY = -Infinity;
      for (const n of nodesList) {
        const pt = posMap[n.id];
        if (!pt) continue;
        if (pt.x < minX) minX = pt.x;
        if (pt.x > maxX) maxX = pt.x;
        if (pt.y < minY) minY = pt.y;
        if (pt.y > maxY) maxY = pt.y;
      }
      if (!Number.isFinite(minX)) {
        setViewport({ tx: size.w / 2, ty: size.h / 2, scale: 1 });
        return;
      }
      const pad = 90;
      const bw = Math.max(120, maxX - minX + pad * 2);
      const bh = Math.max(120, maxY - minY + pad * 2);
      const scale = Math.max(0.28, Math.min(1.35, Math.min(size.w / bw, size.h / bh)));
      const cx = (minX + maxX) / 2;
      const cy = (minY + maxY) / 2;
      setViewport({
        tx: size.w / 2 - cx * scale,
        ty: size.h / 2 - cy * scale,
        scale,
      });
    },
    [],
  );

  // Recompute node layout when graph node set, layout mode, or explicit relayout changes
  const graphSignature = useMemo(
    () => `${visibleNodes.map((n) => n.id).join(',')}|${visibleEdges.length}|${layoutMode}|${layoutNonce}`,
    [visibleNodes, visibleEdges.length, layoutMode, layoutNonce],
  );

  useEffect(() => {
    const nextPos = computeLayout(visibleNodes, visibleEdges, layoutMode, metricMode);
    setPositions(nextPos);
    userMovedViewportRef.current = false;
    fitPositionsToViewport(nextPos, visibleNodes, canvasSize);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graphSignature]);

  // Re-fit smoothly on container resize until the user manually pans or zooms
  useEffect(() => {
    if (!userMovedViewportRef.current && visibleNodes.length > 0 && Object.keys(positions).length > 0) {
      fitPositionsToViewport(positions, visibleNodes, canvasSize);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canvasSize.w, canvasSize.h]);

  const handleFitView = () => {
    userMovedViewportRef.current = false;
    fitPositionsToViewport(positions, visibleNodes, canvasSize);
  };

  const handleZoomBy = (factor: number) => {
    userMovedViewportRef.current = true;
    setViewport((vp) => {
      const nextScale = Math.max(0.2, Math.min(3.2, vp.scale * factor));
      const cx = canvasSize.w / 2;
      const cy = canvasSize.h / 2;
      const wx = (cx - vp.tx) / vp.scale;
      const wy = (cy - vp.ty) / vp.scale;
      return {
        tx: cx - wx * nextScale,
        ty: cy - wy * nextScale,
        scale: nextScale,
      };
    });
  };

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    userMovedViewportRef.current = true;
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    setViewport((vp) => {
      const nextScale = Math.max(0.2, Math.min(3.2, vp.scale * factor));
      const wx = (mx - vp.tx) / vp.scale;
      const wy = (my - vp.ty) / vp.scale;
      return {
        tx: mx - wx * nextScale,
        ty: my - wy * nextScale,
        scale: nextScale,
      };
    });
  };

  const handleCanvasPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    dragStateRef.current = {
      kind: 'pan',
      startClientX: e.clientX,
      startClientY: e.clientY,
      origTx: viewport.tx,
      origTy: viewport.ty,
      moved: false,
    };
    setIsDragging(true);
  };

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, nodeId: string) => {
    e.stopPropagation();
    if (e.button !== 0) return;
    const pt = positions[nodeId] || { x: 0, y: 0 };
    dragStateRef.current = {
      kind: 'node',
      nodeId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: pt.x,
      origY: pt.y,
      moved: false,
    };
    setIsDragging(true);
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const ds = dragStateRef.current;
    if (!ds) return;
    const dx = e.clientX - ds.startClientX;
    const dy = e.clientY - ds.startClientY;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
      ds.moved = true;
    }
    if (ds.kind === 'pan') {
      if (ds.moved) userMovedViewportRef.current = true;
      setViewport((vp) => ({
        ...vp,
        tx: ds.origTx + dx,
        ty: ds.origTy + dy,
      }));
    } else if (ds.kind === 'node') {
      setPositions((prev) => ({
        ...prev,
        [ds.nodeId]: {
          x: ds.origX + dx / viewport.scale,
          y: ds.origY + dy / viewport.scale,
        },
      }));
    }
  };

  const handlePointerUp = () => {
    const ds = dragStateRef.current;
    dragStateRef.current = null;
    setIsDragging(false);
    if (!ds) return;
    if (!ds.moved) {
      if (ds.kind === 'node') {
        setSelectedNodeId(ds.nodeId);
        setSelectedEdgeId(null);
      } else if (ds.kind === 'pan') {
        setSelectedNodeId(null);
        setSelectedEdgeId(null);
      }
    }
  };

  // Scales & lookup maps
  const nodeMap = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    for (const n of visibleNodes) m.set(n.id, n);
    return m;
  }, [visibleNodes]);

  const maxNodeTraffic = useMemo(
    () => Math.max(1, ...visibleNodes.map((n) => nodeTotalTraffic(n, metricMode))),
    [visibleNodes, metricMode],
  );

  const maxEdgeTraffic = useMemo(
    () => Math.max(1, ...visibleEdges.map((e) => edgeTraffic(e, metricMode))),
    [visibleEdges, metricMode],
  );

  // Active focus neighborhood (hover takes priority over selection for highlighting)
  const focusNodeId = hoveredNodeId ?? selectedNodeId;
  const focusEdgeId = hoveredNodeId ? null : (hoveredEdgeId ?? selectedEdgeId);

  const { activeNodeIds, activeEdgeIds } = useMemo(() => {
    const nodesSet = new Set<string>();
    const edgesSet = new Set<string>();
    if (focusNodeId) {
      nodesSet.add(focusNodeId);
      for (const e of visibleEdges) {
        if (e.source === focusNodeId || e.target === focusNodeId) {
          edgesSet.add(e.id);
          nodesSet.add(e.source);
          nodesSet.add(e.target);
        }
      }
    } else if (focusEdgeId) {
      const ed = visibleEdges.find((e) => e.id === focusEdgeId);
      if (ed) {
        edgesSet.add(ed.id);
        nodesSet.add(ed.source);
        nodesSet.add(ed.target);
      }
    }
    return { activeNodeIds: nodesSet, activeEdgeIds: edgesSet };
  }, [focusNodeId, focusEdgeId, visibleEdges]);

  const hasFocus = Boolean(focusNodeId || focusEdgeId);

  const selectedNode = selectedNodeId ? nodeMap.get(selectedNodeId) ?? null : null;
  const selectedEdge = selectedEdgeId ? visibleEdges.find((e) => e.id === selectedEdgeId) ?? null : null;

  const sessionById = useMemo(() => {
    const m = new Map<number, SessionInfo>();
    for (const s of sessions) m.set(s.id, s);
    return m;
  }, [sessions]);

  const selectedNodePeers = useMemo(() => {
    if (!selectedNode) return [];
    return visibleEdges
      .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
      .map((e) => {
        const peerId = e.source === selectedNode.id ? e.target : e.source;
        return {
          edge: e,
          peer: nodeMap.get(peerId) || null,
          peerId,
        };
      })
      .sort((a, b) => edgeTraffic(b.edge, metricMode) - edgeTraffic(a.edge, metricMode));
  }, [selectedNode, visibleEdges, nodeMap, metricMode]);

  const selectedNodeSessions = useMemo(() => {
    if (!selectedNode) return [];
    return sessions
      .filter((s) => s.clientIp === selectedNode.ip || s.serverIp === selectedNode.ip)
      .slice(0, 20);
  }, [selectedNode, sessions]);

  const selectedEdgeSessions = useMemo(() => {
    if (!selectedEdge) return [];
    const out: SessionInfo[] = [];
    for (const sid of selectedEdge.sessionIds || []) {
      const s = sessionById.get(sid);
      if (s) out.push(s);
    }
    if (out.length === 0) {
      for (const s of sessions) {
        if (
          (s.clientIp === selectedEdge.source && s.serverIp === selectedEdge.target) ||
          (s.clientIp === selectedEdge.target && s.serverIp === selectedEdge.source)
        ) {
          out.push(s);
          if (out.length >= 20) break;
        }
      }
    }
    return out;
  }, [selectedEdge, sessionById, sessions]);

  const overviewStats = useMemo(() => {
    let privateCount = 0;
    let publicCount = 0;
    for (const n of visibleNodes) {
      if (n.scope === 'private') privateCount++;
      else if (n.scope === 'public') publicCount++;
    }
    const anomalousEdges = visibleEdges.filter((e) => e.anomalyCount > 0).slice(0, 8);
    const topNodes = [...visibleNodes]
      .sort((a, b) => nodeTotalTraffic(b, metricMode) - nodeTotalTraffic(a, metricMode))
      .slice(0, 8);
    return { privateCount, publicCount, anomalousEdges, topNodes };
  }, [visibleNodes, visibleEdges, metricMode]);

  const openTopologyInNewTab = () => {
    const hash = selectedNodeId ? `#topology/${encodeURIComponent(selectedNodeId)}` : '#topology';
    const url = `${window.location.origin}${window.location.pathname}${hash}`;
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const focusNodeOnCanvas = (nodeId: string) => {
    setSelectedNodeId(nodeId);
    setSelectedEdgeId(null);
    const pt = positions[nodeId];
    if (pt) {
      setViewport((vp) => ({
        ...vp,
        tx: canvasSize.w / 2 - pt.x * vp.scale,
        ty: canvasSize.h / 2 - pt.y * vp.scale,
      }));
    }
  };

  const roleLabel = (role: string): string => {
    const key = `topology.role.${role}` as I18nKey;
    return t(key);
  };

  const scopeLabel = (scope: string): string => {
    const key = `topology.scope.${scope}` as I18nKey;
    return t(key);
  };

  const applyScopedFilter = (baseExpr: string) => {
    const extra: string[] = [];
    if (activePreset?.filterExpr) {
      extra.push(
        activePreset.filterExpr.includes(' ')
          ? `(${activePreset.filterExpr})`
          : activePreset.filterExpr,
      );
    } else if (protocolFilter) {
      extra.push(protocolFilter.toLowerCase());
    }
    if (anomalyOnly) {
      extra.push('anomaly');
    }
    if (extra.length === 0) {
      onApplyFilter(baseExpr);
      return;
    }
    const wrappedBase = baseExpr.includes('||') ? `(${baseExpr})` : baseExpr;
    onApplyFilter(`${wrappedBase} && ${extra.join(' && ')}`);
  };

  const extraProtocols = useMemo(
    () => (data?.protocols || []).filter((p) => !PRESET_COVERED_PROTOS.has(p.toUpperCase())).slice(0, 6),
    [data?.protocols],
  );

  const hasAnyCapture = (data?.totalPackets ?? 0) > 0 || (data?.protocols?.length ?? 0) > 0;

  if (!loading && !hasAnyCapture && !activePresetId && !protocolFilter && !anomalyOnly) {
    return (
      <div className="empty-state">
        <Network size={30} color="var(--text-3)" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('topology.emptyTitle')}</div>
        <div style={{ fontSize: 12.5, maxWidth: 460 }}>{t('topology.emptyDesc')}</div>
      </div>
    );
  }

  return (
    <div className="topology-workspace">
      {/* Top Controls Toolbar */}
      <div className="topology-toolbar">
        <div className="topology-toolbar-group">
          <div className="topology-search-wrap">
            <Search size={13} color="var(--text-3)" />
            <input
              className="topology-search-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t('topology.searchPlaceholder')}
            />
            {searchQuery && (
              <button
                className="topology-search-clear"
                onClick={() => setSearchQuery('')}
                aria-label="Clear search"
              >
                <X size={12} />
              </button>
            )}
          </div>

          <div className="topology-proto-chips">
            <span style={{ fontSize: 11, color: 'var(--text-3)', marginRight: 2 }}>
              {t('topology.presetsLabel')}
            </span>
            <button
              className={`chip ${!activePresetId && protocolFilter === '' && !anomalyOnly ? 'active' : ''}`}
              onClick={() => {
                setActivePresetId('');
                setProtocolFilter('');
                setAnomalyOnly(false);
              }}
            >
              {t('topology.allProtocols')}
            </button>
            {TOPOLOGY_PRESETS.map((preset) => {
              const active = activePresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  className={`chip ${active ? 'active' : ''}`}
                  title={t(preset.titleKey)}
                  onClick={() => {
                    setProtocolFilter('');
                    setActivePresetId(active ? '' : preset.id);
                  }}
                  style={
                    active
                      ? {
                          borderColor: preset.color,
                          color: preset.color,
                          background: preset.color.startsWith('#') ? `${preset.color}22` : undefined,
                        }
                      : undefined
                  }
                >
                  <span
                    style={{
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      background: preset.color,
                      display: 'inline-block',
                    }}
                  />
                  {preset.labelKey ? t(preset.labelKey) : preset.label}
                </button>
              );
            })}
            {extraProtocols.map((proto) => {
              const active = !activePresetId && protocolFilter === proto;
              const col = protocolColor(proto);
              return (
                <button
                  key={proto}
                  className={`chip ${active ? 'active' : ''}`}
                  onClick={() => {
                    setActivePresetId('');
                    setProtocolFilter(active ? '' : proto);
                  }}
                  style={
                    active
                      ? { borderColor: col, color: col, background: `${col}22` }
                      : undefined
                  }
                >
                  <span
                    style={{
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      background: col,
                      display: 'inline-block',
                    }}
                  />
                  {proto}
                </button>
              );
            })}
            <button
              className={`chip chip-danger ${anomalyOnly ? 'active' : ''}`}
              onClick={() => setAnomalyOnly((v) => !v)}
            >
              <AlertTriangle size={11} />
              {t('topology.anomalyOnly')}
            </button>
          </div>
        </div>

        <div className="topology-toolbar-group">
          <div className="topology-segmented" role="group" aria-label="Layout mode">
            {(['force', 'radial', 'circle'] as LayoutMode[]).map((mode) => (
              <button
                key={mode}
                className={`topology-seg-btn ${layoutMode === mode ? 'active' : ''}`}
                onClick={() => setLayoutMode(mode)}
              >
                {mode === 'force'
                  ? t('topology.layoutForce')
                  : mode === 'radial'
                    ? t('topology.layoutRadial')
                    : t('topology.layoutCircle')}
              </button>
            ))}
          </div>

          <div className="topology-segmented" role="group" aria-label="Weight metric">
            <button
              className={`topology-seg-btn ${metricMode === 'bytes' ? 'active' : ''}`}
              onClick={() => setMetricMode('bytes')}
            >
              {t('topology.metricBytes')}
            </button>
            <button
              className={`topology-seg-btn ${metricMode === 'packets' ? 'active' : ''}`}
              onClick={() => setMetricMode('packets')}
            >
              {t('topology.metricPackets')}
            </button>
          </div>

          <button
            className={`btn btn-xs ${showHostnames ? 'active' : ''}`}
            onClick={() => setShowHostnames((v) => !v)}
            title={showHostnames ? t('topology.labelsHost') : t('topology.labelsIp')}
          >
            <Tag size={12} />
            {showHostnames ? t('topology.labelsHost') : t('topology.labelsIp')}
          </button>

          <button
            className="btn btn-xs"
            onClick={openTopologyInNewTab}
            title={t('topology.openNewTabTitle')}
          >
            <ExternalLink size={12} />
            {t('topology.openNewTab')}
          </button>
        </div>
      </div>

      {/* Main split: Graph Canvas + Right Inspector */}
      <div className="topology-body">
        <div
          className={`topology-canvas-wrap ${isDragging ? 'dragging' : ''}`}
          ref={canvasWrapRef}
        >
          {visibleNodes.length === 0 ? (
            <div className="empty-state">
              <Compass size={26} color="var(--text-3)" />
              <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--text-0)' }}>
                {t('topology.noMatchTitle')}
              </div>
              <div style={{ fontSize: 12 }}>{t('topology.noMatchDesc')}</div>
              <button
                className="btn"
                onClick={() => {
                  setActivePresetId('');
                  setProtocolFilter('');
                  setAnomalyOnly(false);
                  setSearchQuery('');
                }}
              >
                <RotateCcw size={13} />
                {t('topology.resetFilters')}
              </button>
            </div>
          ) : (
            <svg
              className="topology-svg"
              width="100%"
              height="100%"
              onWheel={handleWheel}
              onPointerDown={handleCanvasPointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
            >
              <g transform={`translate(${viewport.tx}, ${viewport.ty}) scale(${viewport.scale})`}>
                {/* Edges Layer */}
                <g className="topology-edges">
                  {visibleEdges.map((edge) => {
                    const p1 = positions[edge.source];
                    const p2 = positions[edge.target];
                    if (!p1 || !p2) return null;

                    const isSelected = selectedEdgeId === edge.id;
                    const isHovered = hoveredEdgeId === edge.id;
                    const isHighlighted = activeEdgeIds.has(edge.id);
                    const dimmed = hasFocus && !isHighlighted;
                    const strokeWidth = edgeStrokeWidth(edge, maxEdgeTraffic, metricMode);
                    const baseColor = edge.anomalyCount > 0 ? 'var(--rose)' : protocolColor(edge.primaryProto);

                    const dx = p2.x - p1.x;
                    const dy = p2.y - p1.y;
                    const len = Math.hypot(dx, dy) || 1;
                    const ux = dx / len;
                    const uy = dy / len;

                    const srcNode = nodeMap.get(edge.source);
                    const dstNode = nodeMap.get(edge.target);
                    const r1 = srcNode ? nodeRadius(srcNode, maxNodeTraffic, metricMode) : 20;
                    const r2 = dstNode ? nodeRadius(dstNode, maxNodeTraffic, metricMode) : 20;

                    const x1 = p1.x + ux * (r1 + 3);
                    const y1 = p1.y + uy * (r1 + 3);
                    const x2 = p2.x - ux * (r2 + 4);
                    const y2 = p2.y - uy * (r2 + 4);

                    const mx = (x1 + x2) / 2;
                    const my = (y1 + y2) / 2;
                    const angleDeg = (Math.atan2(dy, dx) * 180) / Math.PI;
                    const isBidi = edge.packetsS2T > 0 && edge.packetsT2S > 0;

                    return (
                      <g
                        key={edge.id}
                        className={`topology-edge ${isSelected ? 'selected' : ''} ${dimmed ? 'dimmed' : ''}`}
                        onMouseEnter={() => setHoveredEdgeId(edge.id)}
                        onMouseLeave={() => setHoveredEdgeId((cur) => (cur === edge.id ? null : cur))}
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedEdgeId(edge.id);
                          setSelectedNodeId(null);
                        }}
                      >
                        {/* Wide invisible hit target for easy clicking */}
                        <line
                          x1={x1}
                          y1={y1}
                          x2={x2}
                          y2={y2}
                          stroke="transparent"
                          strokeWidth={Math.max(14, strokeWidth + 10)}
                        />

                        {/* Glow halo when selected or anomalous */}
                        {(isSelected || isHovered || (edge.anomalyCount > 0 && !dimmed)) && (
                          <line
                            x1={x1}
                            y1={y1}
                            x2={x2}
                            y2={y2}
                            stroke={baseColor}
                            strokeWidth={strokeWidth + (isSelected ? 5 : 3.5)}
                            strokeOpacity={isSelected ? 0.28 : 0.16}
                            strokeLinecap="round"
                          />
                        )}

                        {/* Main edge line */}
                        <line
                          x1={x1}
                          y1={y1}
                          x2={x2}
                          y2={y2}
                          stroke={baseColor}
                          strokeWidth={isSelected || isHovered ? strokeWidth + 1 : strokeWidth}
                          strokeOpacity={dimmed ? 0.14 : isSelected || isHovered || isHighlighted ? 0.95 : 0.58}
                          strokeDasharray={
                            isSelected || isHovered
                              ? '8 4'
                              : edge.anomalyCount > 0
                                ? '6 4'
                                : undefined
                          }
                          className={isSelected || isHovered ? 'topology-edge-animated' : undefined}
                          strokeLinecap="round"
                        />

                        {/* Directional chevron at midpoint (Source -> Target) */}
                        {len > 65 && !dimmed && (
                          <g transform={`translate(${mx}, ${my}) rotate(${angleDeg})`}>
                            <path
                              d="M -4 -3.5 L 3.5 0 L -4 3.5"
                              fill="none"
                              stroke={baseColor}
                              strokeWidth={1.8}
                              strokeLinecap="round"
                              strokeLinejoin="round"
                              opacity={isSelected || isHovered ? 1 : 0.82}
                            />
                            {isBidi && (
                              <path
                                d="M -7 -2.5 L -12 0 L -7 2.5"
                                fill="none"
                                stroke={baseColor}
                                strokeWidth={1.4}
                                strokeLinecap="round"
                                strokeLinejoin="round"
                                opacity={0.65}
                              />
                            )}
                          </g>
                        )}

                        {/* Edge pill label when selected, hovered, or connected to focused node */}
                        {(isSelected || isHovered || (hasFocus && isHighlighted)) && len > 70 && (
                          <g transform={`translate(${mx}, ${my - 14})`} style={{ pointerEvents: 'none' }}>
                            <rect
                              x={-48}
                              y={-10}
                              width={96}
                              height={18}
                              rx={9}
                              fill="var(--bg-1)"
                              stroke={baseColor}
                              strokeWidth={1}
                              opacity={0.94}
                            />
                            <text
                              textAnchor="middle"
                              y={2.5}
                              fontSize={9.5}
                              fontFamily="var(--mono)"
                              fontWeight={600}
                              fill="var(--text-0)"
                            >
                              {edge.primaryProto} · {metricMode === 'bytes' ? formatBytes(edge.bytes) : `${edge.packets}p`}
                            </text>
                          </g>
                        )}
                      </g>
                    );
                  })}
                </g>

                {/* Nodes Layer */}
                <g className="topology-nodes">
                  {visibleNodes.map((node) => {
                    const pt = positions[node.id];
                    if (!pt) return null;

                    const r = nodeRadius(node, maxNodeTraffic, metricMode);
                    const isSelected = selectedNodeId === node.id;
                    const isHovered = hoveredNodeId === node.id;
                    const isHighlighted = activeNodeIds.has(node.id);
                    const isSearchMatch = matchedNodeIds.has(node.id);
                    const dimmed = hasFocus && !isHighlighted;
                    const ringColor = scopeStrokeColor(node.scope);
                    const displayPrimary =
                      showHostnames && node.hostnames && node.hostnames.length > 0
                        ? node.hostnames[0]
                        : node.ip;
                    const displaySub =
                      showHostnames && node.hostnames && node.hostnames.length > 0
                        ? node.ip
                        : '';
                    const shortPrimary =
                      displayPrimary.length > 26
                        ? `${displayPrimary.slice(0, 24)}…`
                        : displayPrimary;

                    return (
                      <g
                        key={node.id}
                        className={`topology-node ${isSelected ? 'selected' : ''} ${dimmed ? 'dimmed' : ''}`}
                        transform={`translate(${pt.x}, ${pt.y})`}
                        onPointerDown={(e) => handleNodePointerDown(e, node.id)}
                        onMouseEnter={() => setHoveredNodeId(node.id)}
                        onMouseLeave={() => setHoveredNodeId((cur) => (cur === node.id ? null : cur))}
                      >
                        {/* Outer focus / search halo */}
                        {(isSelected || isHovered || isSearchMatch) && (
                          <circle
                            r={r + 7}
                            fill={isSelected ? 'var(--accent-dim)' : 'transparent'}
                            stroke={isSearchMatch && !isSelected ? 'var(--amber)' : 'var(--accent)'}
                            strokeWidth={isSelected ? 2 : 1.5}
                            strokeDasharray={isSearchMatch && !isSelected ? '4 3' : undefined}
                            opacity={0.9}
                          />
                        )}

                        {/* Node body */}
                        <circle
                          r={r}
                          fill="var(--bg-1)"
                          stroke={node.anomalyCount > 0 ? 'var(--rose)' : ringColor}
                          strokeWidth={isSelected || isHovered ? 2.8 : 2}
                          strokeDasharray={node.scope === 'public' ? '4 2.5' : undefined}
                        />

                        {/* Inner subtle tint */}
                        <circle
                          r={Math.max(4, r - 3)}
                          fill={ringColor}
                          fillOpacity={isSelected || isHovered ? 0.16 : 0.09}
                        />

                        {/* Role icon glyph */}
                        {renderRoleGlyph(node.role, node.anomalyCount > 0 ? 'var(--rose)' : ringColor)}

                        {/* Anomaly indicator dot */}
                        {node.anomalyCount > 0 && (
                          <g transform={`translate(${r * 0.72}, ${-r * 0.72})`}>
                            <circle r={5.5} fill="var(--rose)" stroke="var(--bg-0)" strokeWidth={1.6} />
                            <text
                              textAnchor="middle"
                              y={3}
                              fontSize={8}
                              fontWeight={800}
                              fill="#fff"
                              style={{ pointerEvents: 'none' }}
                            >
                              !
                            </text>
                          </g>
                        )}

                        {/* Node label */}
                        <g transform={`translate(0, ${r + 14})`} style={{ pointerEvents: 'none' }}>
                          <text
                            textAnchor="middle"
                            fontSize={11}
                            fontWeight={isSelected || isHovered ? 700 : 600}
                            fontFamily="var(--mono)"
                            fill="var(--bg-0)"
                            stroke="var(--bg-0)"
                            strokeWidth={4}
                            strokeLinejoin="round"
                            opacity={0.88}
                          >
                            {shortPrimary}
                          </text>
                          <text
                            textAnchor="middle"
                            fontSize={11}
                            fontWeight={isSelected || isHovered ? 700 : 600}
                            fontFamily="var(--mono)"
                            fill={isSelected ? 'var(--accent)' : 'var(--text-0)'}
                          >
                            {shortPrimary}
                          </text>

                          {displaySub && (
                            <>
                              <text
                                textAnchor="middle"
                                y={12.5}
                                fontSize={9.5}
                                fontFamily="var(--mono)"
                                fill="var(--bg-0)"
                                stroke="var(--bg-0)"
                                strokeWidth={3.5}
                                strokeLinejoin="round"
                                opacity={0.85}
                              >
                                {displaySub}
                              </text>
                              <text
                                textAnchor="middle"
                                y={12.5}
                                fontSize={9.5}
                                fontFamily="var(--mono)"
                                fill="var(--text-2)"
                              >
                                {displaySub}
                              </text>
                            </>
                          )}
                        </g>
                      </g>
                    );
                  })}
                </g>
              </g>
            </svg>
          )}

          {/* Floating Top-Right Canvas Controls (Zoom / Fit / Re-layout) */}
          <div className="topology-canvas-controls">
            <button className="btn btn-icon" onClick={() => handleZoomBy(1.22)} title={t('topology.zoomIn')}>
              <ZoomIn size={14} />
            </button>
            <button className="btn btn-icon" onClick={() => handleZoomBy(0.82)} title={t('topology.zoomOut')}>
              <ZoomOut size={14} />
            </button>
            <button className="btn btn-icon" onClick={handleFitView} title={t('topology.fitView')}>
              <Maximize2 size={14} />
            </button>
            <button
              className="btn btn-icon"
              onClick={() => setLayoutNonce((n) => n + 1)}
              title={t('topology.relayout')}
            >
              <RefreshCw size={14} />
            </button>
          </div>

          {/* Floating Bottom-Left Legend & Stats */}
          <div className="topology-legend">
            <span className="mono" style={{ fontWeight: 600, color: 'var(--text-0)' }}>
              {t('topology.summaryCounts', {
                nodes: visibleNodes.length.toLocaleString(),
                edges: visibleEdges.length.toLocaleString(),
              })}
            </span>
            {data?.truncated && (
              <span className="badge badge-amber">
                {t('topology.truncatedHint', {
                  shown: data.nodes.length.toLocaleString(),
                  total: data.totalNodes.toLocaleString(),
                })}
              </span>
            )}
            <span className="topology-legend-sep" />
            <span className="topology-legend-item">
              <span className="topology-legend-dot" style={{ borderColor: 'var(--emerald)' }} />
              {t('topology.legendPrivate')}
            </span>
            <span className="topology-legend-item">
              <span
                className="topology-legend-dot"
                style={{ borderColor: 'var(--accent)', borderStyle: 'dashed' }}
              />
              {t('topology.legendPublic')}
            </span>
            <span className="topology-legend-item">
              <span className="topology-legend-dot" style={{ borderColor: 'var(--violet)' }} />
              {t('topology.legendSpecial')}
            </span>
            <span className="topology-legend-item">
              <span
                className="topology-legend-dot"
                style={{ borderColor: 'var(--rose)', background: 'var(--rose)' }}
              />
              {t('topology.legendAnomaly')}
            </span>
          </div>

          {/* Subtle bottom-right interaction hint */}
          <div className="topology-hint">{t('topology.hintDrag')}</div>
        </div>

        {/* Right-hand Context Inspector Drawer */}
        <aside className="topology-inspector">
          {selectedNode ? (
            <div className="topology-inspector-content">
              <div className="topology-inspector-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <span
                    className="topology-role-badge"
                    style={{ color: scopeStrokeColor(selectedNode.scope) }}
                  >
                    <RoleIcon role={selectedNode.role} size={15} />
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div className="topology-inspector-title mono" title={selectedNode.ip}>
                      {selectedNode.ip}
                    </div>
                    <div style={{ display: 'flex', gap: 5, marginTop: 3, flexWrap: 'wrap' }}>
                      <span className="badge badge-slate">{roleLabel(selectedNode.role)}</span>
                      <span
                        className={`badge ${
                          selectedNode.scope === 'private'
                            ? 'badge-emerald'
                            : selectedNode.scope === 'public'
                              ? 'badge-cyan'
                              : 'badge-violet'
                        }`}
                      >
                        {scopeLabel(selectedNode.scope)}
                      </span>
                      {selectedNode.anomalyCount > 0 && (
                        <span className="badge badge-red">
                          <AlertTriangle size={10} /> {selectedNode.anomalyCount}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <button
                  className="btn btn-xs"
                  onClick={() => setSelectedNodeId(null)}
                  aria-label="Close inspector"
                >
                  <X size={13} />
                </button>
              </div>

              {/* Filter Action Bar */}
              <div className="topology-action-row">
                <button
                  className="btn btn-primary btn-xs"
                  style={{ flex: 1, justifyContent: 'center' }}
                  onClick={() => applyScopedFilter(`ip == ${selectedNode.ip}`)}
                >
                  <Filter size={12} />
                  {t('topology.filterHostAll')}
                </button>
                <button
                  className="btn btn-xs"
                  onClick={() => applyScopedFilter(`ip.src == ${selectedNode.ip}`)}
                >
                  {t('topology.filterHostSrc')}
                </button>
                <button
                  className="btn btn-xs"
                  onClick={() => applyScopedFilter(`ip.dst == ${selectedNode.ip}`)}
                >
                  {t('topology.filterHostDst')}
                </button>
              </div>

              {/* Resolved Hostnames */}
              {selectedNode.hostnames && selectedNode.hostnames.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label">{t('topology.hostnames')}</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                    {selectedNode.hostnames.map((h) => (
                      <span key={h} className="badge badge-blue mono">
                        {h}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Inbound vs Outbound Traffic */}
              <div className="topology-section">
                <div className="topology-traffic-grid">
                  <div className="topology-mini-card">
                    <div className="topology-mini-label">{t('topology.trafficOut')}</div>
                    <div className="topology-mini-val mono">{formatBytes(selectedNode.bytesOut)}</div>
                    <div className="topology-mini-sub mono">
                      {selectedNode.packetsOut.toLocaleString()} pkts
                    </div>
                  </div>
                  <div className="topology-mini-card">
                    <div className="topology-mini-label">{t('topology.trafficIn')}</div>
                    <div className="topology-mini-val mono">{formatBytes(selectedNode.bytesIn)}</div>
                    <div className="topology-mini-sub mono">
                      {selectedNode.packetsIn.toLocaleString()} pkts
                    </div>
                  </div>
                </div>
                {selectedNode.bytesIn + selectedNode.bytesOut > 0 && (
                  <div className="topology-ratio-bar">
                    <div
                      style={{
                        width: `${(selectedNode.bytesOut / (selectedNode.bytesIn + selectedNode.bytesOut)) * 100}%`,
                        background: 'var(--accent)',
                      }}
                    />
                    <div
                      style={{
                        flex: 1,
                        background: 'var(--emerald)',
                      }}
                    />
                  </div>
                )}
              </div>

              {/* Protocols & Service Ports */}
              <div className="topology-section">
                <div className="topology-section-label">{t('topology.protocols')}</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                  {(selectedNode.protocols || []).map((proto) => (
                    <span
                      key={proto}
                      className="proto-pill"
                      style={{
                        color: protocolColor(proto),
                        background: `${protocolColor(proto)}20`,
                        cursor: 'pointer',
                      }}
                      onClick={() => onApplyFilter(`ip == ${selectedNode.ip} && ${proto.toLowerCase()}`)}
                    >
                      {proto}
                    </span>
                  ))}
                </div>
              </div>

              {selectedNode.topPorts && selectedNode.topPorts.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label">{t('topology.servedPorts')}</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                    {selectedNode.topPorts.map((port) => (
                      <button
                        key={port}
                        className="chip mono"
                        onClick={() => onApplyFilter(`ip == ${selectedNode.ip} && port == ${port}`)}
                      >
                        :{port}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Connected Peers */}
              <div className="topology-section">
                <div className="topology-section-label">
                  {t('topology.connectedPeers', { count: selectedNodePeers.length })}
                </div>
                <div className="topology-list">
                  {selectedNodePeers.map(({ edge, peer, peerId }) => (
                    <div
                      key={edge.id}
                      className="topology-list-item"
                      onClick={() => {
                        setSelectedEdgeId(edge.id);
                        setSelectedNodeId(null);
                      }}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div
                          className="mono"
                          style={{
                            fontWeight: 600,
                            fontSize: 12,
                            color: 'var(--text-0)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {peer && peer.hostnames?.length ? peer.hostnames[0] : peerId}
                        </div>
                        <div style={{ fontSize: 11, color: 'var(--text-3)', display: 'flex', gap: 6, marginTop: 2 }}>
                          {peer && peer.hostnames?.length ? <span className="mono">{peerId}</span> : null}
                          <span style={{ color: protocolColor(edge.primaryProto), fontWeight: 600 }}>
                            {edge.primaryProto}
                          </span>
                          {edge.anomalyCount > 0 && (
                            <span style={{ color: 'var(--rose)' }}>! {edge.anomalyCount}</span>
                          )}
                        </div>
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)', textAlign: 'right' }}>
                        <div>{formatBytes(edge.bytes)}</div>
                        <div style={{ color: 'var(--text-3)', fontSize: 10.5 }}>
                          {edge.packets.toLocaleString()} pkts
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Related Sessions */}
              {selectedNodeSessions.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label">
                    {t('topology.relatedSessions', { count: selectedNodeSessions.length })}
                  </div>
                  <div className="topology-list">
                    {selectedNodeSessions.map((sess) => (
                      <div key={sess.id} className="topology-session-item">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 11.5, color: sess.color }}>
                            #S{sess.id} · {sess.protocol}
                          </span>
                          <span className={`badge ${stateBadgeClass(sess.state)}`}>{sess.state}</span>
                        </div>
                        <div
                          className="mono"
                          style={{
                            fontSize: 11,
                            color: 'var(--text-2)',
                            marginTop: 3,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {sess.clientIp}:{sess.clientPort} → {sess.serverIp}:{sess.serverPort}
                        </div>
                        <div style={{ display: 'flex', gap: 6, marginTop: 6 }}>
                          <button
                            className="btn btn-xs"
                            onClick={() => onOpenSessionFlow(sess.id)}
                          >
                            <GitBranch size={11} /> {t('topology.viewSessionFlow')}
                          </button>
                          <button
                            className="btn btn-xs"
                            onClick={() => onOpenFollowStream(sess.id)}
                          >
                            <MessageSquareText size={11} /> {t('topology.followStream')}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : selectedEdge ? (
            <div className="topology-inspector-content">
              <div className="topology-inspector-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <span
                    className="topology-role-badge"
                    style={{
                      color:
                        selectedEdge.anomalyCount > 0
                          ? 'var(--rose)'
                          : protocolColor(selectedEdge.primaryProto),
                    }}
                  >
                    <ArrowRightLeft size={15} />
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div className="topology-inspector-title">{t('topology.edgeDetailTitle')}</div>
                    <div style={{ display: 'flex', gap: 5, marginTop: 3 }}>
                      <span
                        className="proto-pill"
                        style={{
                          color: protocolColor(selectedEdge.primaryProto),
                          background: `${protocolColor(selectedEdge.primaryProto)}20`,
                        }}
                      >
                        {selectedEdge.primaryProto}
                      </span>
                      {selectedEdge.anomalyCount > 0 && (
                        <span className="badge badge-red">
                          <AlertTriangle size={10} /> {selectedEdge.anomalyCount}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <button
                  className="btn btn-xs"
                  onClick={() => setSelectedEdgeId(null)}
                  aria-label="Close inspector"
                >
                  <X size={13} />
                </button>
              </div>

              {/* Endpoints */}
              <div className="topology-link-endpoints">
                <button
                  className="topology-endpoint-pill"
                  onClick={() => focusNodeOnCanvas(selectedEdge.source)}
                >
                  <span className="mono" style={{ fontWeight: 600 }}>
                    {selectedEdge.source}
                  </span>
                  {nodeMap.get(selectedEdge.source)?.hostnames?.[0] && (
                    <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                      {nodeMap.get(selectedEdge.source)?.hostnames?.[0]}
                    </span>
                  )}
                </button>
                <span style={{ color: 'var(--text-3)', fontSize: 12 }}>↔</span>
                <button
                  className="topology-endpoint-pill"
                  onClick={() => focusNodeOnCanvas(selectedEdge.target)}
                >
                  <span className="mono" style={{ fontWeight: 600 }}>
                    {selectedEdge.target}
                  </span>
                  {nodeMap.get(selectedEdge.target)?.hostnames?.[0] && (
                    <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                      {nodeMap.get(selectedEdge.target)?.hostnames?.[0]}
                    </span>
                  )}
                </button>
              </div>

              <button
                className="btn btn-primary btn-xs"
                style={{ width: '100%', justifyContent: 'center' }}
                onClick={() =>
                  applyScopedFilter(
                    `(ip.src == ${selectedEdge.source} && ip.dst == ${selectedEdge.target}) || (ip.src == ${selectedEdge.target} && ip.dst == ${selectedEdge.source})`,
                  )
                }
              >
                <Filter size={12} />
                {t('topology.filterLinkPackets')}
              </button>

              {/* Directional Traffic Breakdown */}
              <div className="topology-section">
                <div className="topology-section-label">{t('topology.directionFlow')}</div>
                <div className="topology-traffic-grid">
                  <div className="topology-mini-card">
                    <div className="topology-mini-label mono">
                      {selectedEdge.source} →
                    </div>
                    <div className="topology-mini-val mono">{formatBytes(selectedEdge.bytesS2T)}</div>
                    <div className="topology-mini-sub mono">
                      {selectedEdge.packetsS2T.toLocaleString()} pkts
                    </div>
                  </div>
                  <div className="topology-mini-card">
                    <div className="topology-mini-label mono">
                      ← {selectedEdge.target}
                    </div>
                    <div className="topology-mini-val mono">{formatBytes(selectedEdge.bytesT2S)}</div>
                    <div className="topology-mini-sub mono">
                      {selectedEdge.packetsT2S.toLocaleString()} pkts
                    </div>
                  </div>
                </div>
                {selectedEdge.bytes > 0 && (
                  <div className="topology-ratio-bar">
                    <div
                      style={{
                        width: `${(selectedEdge.bytesS2T / selectedEdge.bytes) * 100}%`,
                        background: 'var(--accent)',
                      }}
                    />
                    <div style={{ flex: 1, background: 'var(--emerald)' }} />
                  </div>
                )}
              </div>

              {/* Protocols & Ports */}
              <div className="topology-section">
                <div className="topology-section-label">{t('topology.protocols')}</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                  {(selectedEdge.protocols || []).map((proto) => (
                    <span
                      key={proto}
                      className="proto-pill"
                      style={{
                        color: protocolColor(proto),
                        background: `${protocolColor(proto)}20`,
                      }}
                    >
                      {proto}
                    </span>
                  ))}
                  {(selectedEdge.ports || []).map((port) => (
                    <span key={port} className="badge badge-slate mono">
                      :{port}
                    </span>
                  ))}
                </div>
              </div>

              {selectedEdge.anomalies && selectedEdge.anomalies.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label">
                    {t('topology.anomaliesDetected', { count: selectedEdge.anomalyCount })}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                    {selectedEdge.anomalies.map((an) => (
                      <span key={an} className="badge badge-red">
                        <AlertTriangle size={10} /> {an}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {selectedEdgeSessions.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label">
                    {t('topology.relatedSessions', { count: selectedEdge.sessionCount })}
                  </div>
                  <div className="topology-list">
                    {selectedEdgeSessions.map((sess) => (
                      <div key={sess.id} className="topology-session-item">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 11.5, color: sess.color }}>
                            #S{sess.id} · {sess.protocol}
                          </span>
                          <span className={`badge ${stateBadgeClass(sess.state)}`}>{sess.state}</span>
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)', marginTop: 3 }}>
                          {sess.packetCount.toLocaleString()} pkts · {formatBytes(sess.bytesTotal)}
                          {sess.hostName ? ` · ${sess.hostName}` : ''}
                        </div>
                        <div style={{ display: 'flex', gap: 6, marginTop: 6 }}>
                          <button
                            className="btn btn-xs"
                            onClick={() => onOpenSessionFlow(sess.id)}
                          >
                            <GitBranch size={11} /> {t('topology.viewSessionFlow')}
                          </button>
                          <button
                            className="btn btn-xs"
                            onClick={() => onOpenFollowStream(sess.id)}
                          >
                            <MessageSquareText size={11} /> {t('topology.followStream')}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            /* Default Overview Panel */
            <div className="topology-inspector-content">
              <div className="topology-inspector-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Network size={15} color="var(--accent)" />
                  <span className="topology-inspector-title">{t('topology.overviewTitle')}</span>
                </div>
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.5 }}>
                {t('topology.overviewHint')}
              </div>

              <div className="topology-stat-grid">
                <div className="topology-mini-card">
                  <div className="topology-mini-label">{t('topology.statHosts')}</div>
                  <div className="topology-mini-val mono">{visibleNodes.length.toLocaleString()}</div>
                </div>
                <div className="topology-mini-card">
                  <div className="topology-mini-label">{t('topology.statLinks')}</div>
                  <div className="topology-mini-val mono">{visibleEdges.length.toLocaleString()}</div>
                </div>
                <div className="topology-mini-card">
                  <div className="topology-mini-label">{t('topology.statPrivate')}</div>
                  <div className="topology-mini-val mono" style={{ color: 'var(--emerald)' }}>
                    {overviewStats.privateCount.toLocaleString()}
                  </div>
                </div>
                <div className="topology-mini-card">
                  <div className="topology-mini-label">{t('topology.statPublic')}</div>
                  <div className="topology-mini-val mono" style={{ color: 'var(--accent)' }}>
                    {overviewStats.publicCount.toLocaleString()}
                  </div>
                </div>
              </div>

              {overviewStats.anomalousEdges.length > 0 && (
                <div className="topology-section">
                  <div className="topology-section-label" style={{ color: 'var(--rose)' }}>
                    <AlertTriangle size={12} /> {t('topology.anomalousLinks')}
                  </div>
                  <div className="topology-list">
                    {overviewStats.anomalousEdges.map((edge) => (
                      <div
                        key={edge.id}
                        className="topology-list-item anomaly"
                        onClick={() => {
                          setSelectedEdgeId(edge.id);
                          setSelectedNodeId(null);
                        }}
                      >
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div
                            className="mono"
                            style={{
                              fontSize: 11.5,
                              fontWeight: 600,
                              color: 'var(--text-0)',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {edge.source} ↔ {edge.target}
                          </div>
                          <div style={{ fontSize: 10.5, color: 'var(--rose)', marginTop: 2 }}>
                            {(edge.anomalies || []).join(', ')} ({edge.anomalyCount})
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="topology-section">
                <div className="topology-section-label">{t('topology.topHosts')}</div>
                <div className="topology-list">
                  {overviewStats.topNodes.map((node) => (
                    <div
                      key={node.id}
                      className="topology-list-item"
                      onClick={() => focusNodeOnCanvas(node.id)}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div
                          className="mono"
                          style={{
                            fontWeight: 600,
                            fontSize: 12,
                            color: 'var(--text-0)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {showHostnames && node.hostnames?.length ? node.hostnames[0] : node.ip}
                        </div>
                        <div style={{ fontSize: 10.5, color: 'var(--text-3)', display: 'flex', gap: 6, marginTop: 2 }}>
                          {showHostnames && node.hostnames?.length ? (
                            <span className="mono">{node.ip}</span>
                          ) : null}
                          <span>{roleLabel(node.role)}</span>
                          <span>· {node.degree} links</span>
                        </div>
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)', textAlign: 'right' }}>
                        <div>{formatBytes(node.bytesIn + node.bytesOut)}</div>
                        <div style={{ color: 'var(--text-3)', fontSize: 10.5 }}>
                          {(node.packetsIn + node.packetsOut).toLocaleString()} pkts
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
};
