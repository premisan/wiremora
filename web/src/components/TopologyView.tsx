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
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Router,
  Search,
  Server,
  Sparkles,
  Tag,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  PROTOCOL_FILTER_PRESETS,
  api,
  countryCodeToFlag,
  formatBytes,
  formatIPInfoTooltip,
  protocolColor,
  stateBadgeClass,
} from '../api';
import { useIPInfo } from '../hooks/useIPInfo';
import { useI18n, type I18nKey } from '../i18n';
import type { SessionInfo, TopologyData, TopologyEdge, TopologyNode } from '../types';

type LayoutMode = 'force' | 'radial' | 'circle';
type MetricMode = 'bytes' | 'packets';

const LIVE_THROTTLE_MS = 1600;
const MAX_ANIMATED_EDGES = 75;

interface Point {
  x: number;
  y: number;
}

interface EdgeActivity {
  deltaS2T: number;
  deltaT2S: number;
  deltaTotal: number;
}

interface TopologyViewProps {
  sessions: SessionInfo[];
  refreshToken: number;
  resetToken: number;
  isLive: boolean;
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
  return 18 + ratio * 12;
}

function edgeStrokeWidth(edge: TopologyEdge, maxTraffic: number, metric: MetricMode): number {
  const v = edgeTraffic(edge, metric);
  const ratio = maxTraffic > 0 ? Math.log1p(v) / Math.log1p(maxTraffic) : 0;
  return 1.5 + ratio * 3.8;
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

function isInnerScope(scope: string): boolean {
  return scope === 'private' || scope === 'loopback' || scope === 'linklocal';
}

function hashString(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function normalizeAngle(a: number): number {
  let res = a % (2 * Math.PI);
  if (res < 0) res += 2 * Math.PI;
  return res;
}

function angularDistance(a: number, b: number): number {
  const diff = Math.abs(normalizeAngle(a) - normalizeAngle(b));
  return Math.min(diff, 2 * Math.PI - diff);
}

/**
 * Finds the open angular slot on a ring closest to preferredAngle while maintaining
 * minimum angular separation from occupiedAngles. Returns null if the ring is full.
 */
function findOpenRingAngle(
  occupiedAngles: number[],
  preferredAngle: number,
  minSep: number,
): number | null {
  if (occupiedAngles.length === 0) return preferredAngle;
  const candidates = 48;
  let bestAngle: number | null = null;
  let bestScore = -Infinity;

  for (let i = 0; i < candidates; i++) {
    const ang = normalizeAngle(preferredAngle + (i * 2 * Math.PI) / candidates);
    let nearest = Math.PI;
    for (const occ of occupiedAngles) {
      const d = angularDistance(ang, occ);
      if (d < nearest) nearest = d;
    }
    if (nearest < minSep) continue;
    const prefDist = angularDistance(ang, preferredAngle);
    // Prefer slots close to connected peer while still well separated
    const score = nearest * 0.55 - prefDist * 0.85;
    if (score > bestScore) {
      bestScore = score;
      bestAngle = ang;
    }
  }
  return bestAngle;
}

interface LayoutResult {
  positions: Record<string, Point>;
  radialZones: { innerR: number; outerR: number; showRings: boolean };
}

/**
 * Computes deterministic, visually structured layouts that preserve existing node positions
 * during incremental live updates so nodes never jump erratically as packets arrive.
 */
function computeLayout(
  nodes: TopologyNode[],
  edges: TopologyEdge[],
  mode: LayoutMode,
  existingPositions: Record<string, Point>,
  pinnedIds: Set<string>,
  seenOrder: Map<string, number>,
  forceFullReset: boolean,
): LayoutResult {
  const positions: Record<string, Point> = {};
  const n = nodes.length;
  if (n === 0) {
    return { positions, radialZones: { innerR: 120, outerR: 280, showRings: false } };
  }

  const orderOf = (id: string) => seenOrder.get(id) ?? Number.MAX_SAFE_INTEGER;
  const stableSort = (list: TopologyNode[]) =>
    [...list].sort((a, b) => {
      const oa = orderOf(a.id);
      const ob = orderOf(b.id);
      if (oa !== ob) return oa - ob;
      return a.id.localeCompare(b.id);
    });

  // Build adjacency map for peer-aware placement
  const peerMap = new Map<string, string[]>();
  for (const e of edges) {
    if (!peerMap.has(e.source)) peerMap.set(e.source, []);
    if (!peerMap.has(e.target)) peerMap.set(e.target, []);
    peerMap.get(e.source)!.push(e.target);
    peerMap.get(e.target)!.push(e.source);
  }

  const hasExisting =
    !forceFullReset && nodes.some((node) => existingPositions[node.id] !== undefined);

  // ------------------------------------------------------------------
  // 1. RADIAL (Structured Concentric Zones: Inner LAN / Outer External)
  // ------------------------------------------------------------------
  if (mode === 'radial') {
    const innerNodes: TopologyNode[] = [];
    const outerNodes: TopologyNode[] = [];
    for (const node of nodes) {
      if (isInnerScope(node.scope)) {
        innerNodes.push(node);
      } else {
        outerNodes.push(node);
      }
    }

    const mixedZones = innerNodes.length > 0 && outerNodes.length > 0;
    let ringInnerNodes = innerNodes;
    let ringOuterNodes = outerNodes;

    if (!mixedZones) {
      // Single-scope capture: keep highest-degree hub at center and peers on outer ring
      const byHub = [...nodes].sort((a, b) => {
        if (b.degree !== a.degree) return b.degree - a.degree;
        return a.id.localeCompare(b.id);
      });
      ringInnerNodes = byHub.slice(0, 1);
      ringOuterNodes = stableSort(byHub.slice(1));
    } else {
      ringInnerNodes = stableSort(innerNodes);
      ringOuterNodes = stableSort(outerNodes);
    }

    const innerR = ringInnerNodes.length <= 1 ? 105 : Math.max(115, Math.min(190, ringInnerNodes.length * 24));
    const outerR = Math.max(innerR + 155, Math.min(400, ringOuterNodes.length * 20 + 130));
    const outerR2 = outerR + 105;

    if (!hasExisting) {
      // Fresh structured radial placement
      const innerAngles = new Map<string, number>();
      if (ringInnerNodes.length === 1) {
        positions[ringInnerNodes[0].id] = { x: 0, y: 0 };
        innerAngles.set(ringInnerNodes[0].id, -Math.PI / 2);
      } else {
        ringInnerNodes.forEach((node, idx) => {
          const angle = (2 * Math.PI * idx) / ringInnerNodes.length - Math.PI / 2;
          positions[node.id] = {
            x: Math.cos(angle) * innerR,
            y: Math.sin(angle) * innerR,
          };
          innerAngles.set(node.id, angle);
        });
      }

      // Order outer nodes by average angle of connected inner peers to minimize crossings
      const outerWithPref = ringOuterNodes.map((node, idx) => {
        const peers = peerMap.get(node.id) || [];
        let sinSum = 0;
        let cosSum = 0;
        let cnt = 0;
        for (const pid of peers) {
          const ang = innerAngles.get(pid);
          if (ang !== undefined) {
            sinSum += Math.sin(ang);
            cosSum += Math.cos(ang);
            cnt++;
          }
        }
        const pref =
          cnt > 0
            ? Math.atan2(sinSum / cnt, cosSum / cnt)
            : (idx / Math.max(1, ringOuterNodes.length)) * 2 * Math.PI - Math.PI / 2;
        return { node, pref };
      });
      outerWithPref.sort((a, b) => a.pref - b.pref);

      const maxPerRing = 22;
      outerWithPref.forEach(({ node }, idx) => {
        const tier = Math.floor(idx / maxPerRing);
        const countInTier = Math.min(maxPerRing, outerWithPref.length - tier * maxPerRing);
        const posInTier = idx % maxPerRing;
        const r = tier === 0 ? outerR : outerR2 + (tier - 1) * 95;
        const angle = (2 * Math.PI * posInTier) / Math.max(1, countInTier) - Math.PI / 2 + tier * 0.14;
        positions[node.id] = {
          x: Math.cos(angle) * r,
          y: Math.sin(angle) * r,
        };
      });

      return {
        positions,
        radialZones: { innerR, outerR, showRings: true },
      };
    }

    // Incremental radial update: keep ALL existing nodes anchored at their exact current spots!
    const occupiedInnerAngles: number[] = [];
    const occupiedOuterAngles: number[] = [];
    const occupiedOuter2Angles: number[] = [];
    let maxExistingInnerR = innerR;
    let maxExistingOuterR = outerR;

    for (const node of nodes) {
      const prev = existingPositions[node.id];
      if (!prev) continue;
      positions[node.id] = { x: prev.x, y: prev.y };
      const dist = Math.hypot(prev.x, prev.y);
      if (dist > 15) {
        const ang = normalizeAngle(Math.atan2(prev.y, prev.x));
        if (isInnerScope(node.scope) && mixedZones) {
          occupiedInnerAngles.push(ang);
          if (dist > maxExistingInnerR && dist < outerR - 40) maxExistingInnerR = dist;
        } else if (dist > outerR + 50) {
          occupiedOuter2Angles.push(ang);
        } else {
          occupiedOuterAngles.push(ang);
          if (dist > maxExistingOuterR && dist < outerR + 50) maxExistingOuterR = dist;
        }
      }
    }

    const effectiveInnerR = Math.max(innerR, maxExistingInnerR);
    const effectiveOuterR = Math.max(outerR, maxExistingOuterR, effectiveInnerR + 150);

    // Place ONLY newly discovered nodes smoothly into open slots near their peers
    const newNodes = stableSort(nodes.filter((node) => !positions[node.id]));
    for (const node of newNodes) {
      const peers = peerMap.get(node.id) || [];
      let sx = 0;
      let sy = 0;
      let cnt = 0;
      for (const pid of peers) {
        const p = positions[pid];
        if (p) {
          sx += p.x;
          sy += p.y;
          cnt++;
        }
      }
      const fallbackAngle = normalizeAngle((hashString(node.id) % 360) * (Math.PI / 180));
      const prefAngle = cnt > 0 && Math.hypot(sx, sy) > 8 ? normalizeAngle(Math.atan2(sy, sx)) : fallbackAngle;

      if (isInnerScope(node.scope) && mixedZones) {
        const slot = findOpenRingAngle(occupiedInnerAngles, prefAngle, 0.36);
        const ang = slot ?? normalizeAngle(prefAngle + occupiedInnerAngles.length * 0.45);
        const r = slot !== null ? effectiveInnerR : effectiveInnerR * 0.62;
        positions[node.id] = { x: Math.cos(ang) * r, y: Math.sin(ang) * r };
        occupiedInnerAngles.push(ang);
      } else {
        const slot1 = findOpenRingAngle(occupiedOuterAngles, prefAngle, 0.27);
        if (slot1 !== null) {
          positions[node.id] = { x: Math.cos(slot1) * effectiveOuterR, y: Math.sin(slot1) * effectiveOuterR };
          occupiedOuterAngles.push(slot1);
        } else {
          const slot2 =
            findOpenRingAngle(occupiedOuter2Angles, prefAngle, 0.22) ??
            normalizeAngle(prefAngle + occupiedOuter2Angles.length * 0.28);
          positions[node.id] = { x: Math.cos(slot2) * outerR2, y: Math.sin(slot2) * outerR2 };
          occupiedOuter2Angles.push(slot2);
        }
      }
    }

    return {
      positions,
      radialZones: { innerR: effectiveInnerR, outerR: effectiveOuterR, showRings: true },
    };
  }

  // ------------------------------------------------------------------
  // 2. CIRCLE (Clean stable ring, preserves existing positions on live ticks)
  // ------------------------------------------------------------------
  if (mode === 'circle') {
    const radius = Math.max(165, Math.min(440, n * 22));
    if (!hasExisting) {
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
        return a.id.localeCompare(b.id);
      });
      sorted.forEach((node, idx) => {
        const angle = (2 * Math.PI * idx) / n - Math.PI / 2;
        positions[node.id] = {
          x: Math.cos(angle) * radius,
          y: Math.sin(angle) * radius,
        };
      });
      return { positions, radialZones: { innerR: 120, outerR: radius, showRings: false } };
    }

    const occupied: number[] = [];
    let currentR = radius;
    for (const node of nodes) {
      const prev = existingPositions[node.id];
      if (!prev) continue;
      positions[node.id] = { x: prev.x, y: prev.y };
      const d = Math.hypot(prev.x, prev.y);
      if (d > 20) {
        occupied.push(normalizeAngle(Math.atan2(prev.y, prev.x)));
        if (d > currentR) currentR = d;
      }
    }
    const newNodes = stableSort(nodes.filter((node) => !positions[node.id]));
    for (const node of newNodes) {
      const pref = normalizeAngle((hashString(node.id) % 360) * (Math.PI / 180));
      const slot = findOpenRingAngle(occupied, pref, 0.26);
      const ang = slot ?? normalizeAngle(pref + occupied.length * 0.3);
      const r = slot !== null ? currentR : currentR + 90;
      positions[node.id] = { x: Math.cos(ang) * r, y: Math.sin(ang) * r };
      occupied.push(ang);
    }
    return { positions, radialZones: { innerR: 120, outerR: currentR, showRings: false } };
  }

  // ------------------------------------------------------------------
  // 3. FORCE (Stabilized warm-start force layout with high anchor inertia)
  // ------------------------------------------------------------------
  const ordered = stableSort(nodes);
  const idxById = new Map<string, number>();
  const xs = new Float64Array(n);
  const ys = new Float64Array(n);
  const anchorX = new Float64Array(n);
  const anchorY = new Float64Array(n);
  const isAnchored = new Uint8Array(n);
  const isLocked = new Uint8Array(n);
  const dxs = new Float64Array(n);
  const dys = new Float64Array(n);

  const idealLen = Math.max(150, Math.min(235, 130 + Math.sqrt(n) * 16));
  const initSpread = Math.max(130, Math.sqrt(n) * 92);

  // First pass: place existing nodes at their current positions
  let existingCount = 0;
  ordered.forEach((node, i) => {
    idxById.set(node.id, i);
    const prev = !forceFullReset ? existingPositions[node.id] : undefined;
    if (prev) {
      xs[i] = prev.x;
      ys[i] = prev.y;
      anchorX[i] = prev.x;
      anchorY[i] = prev.y;
      isAnchored[i] = 1;
      if (pinnedIds.has(node.id)) isLocked[i] = 1;
      existingCount++;
    }
  });

  // Second pass: place brand new nodes gracefully near their connected existing peers (or spiral if fresh)
  let newIdx = 0;
  ordered.forEach((node, i) => {
    if (isAnchored[i]) return;
    if (existingCount > 0) {
      const peers = peerMap.get(node.id) || [];
      let sx = 0;
      let sy = 0;
      let cnt = 0;
      for (const pid of peers) {
        const pi = idxById.get(pid);
        if (pi !== undefined && isAnchored[pi]) {
          sx += xs[pi];
          sy += ys[pi];
          cnt++;
        }
      }
      const angle = ((hashString(node.id) % 360) * Math.PI) / 180 + newIdx * 0.7;
      if (cnt > 0) {
        const px = sx / cnt;
        const py = sy / cnt;
        const outward = Math.hypot(px, py) > 15 ? Math.atan2(py, px) + ((newIdx % 2 === 0 ? 1 : -1) * 0.45) : angle;
        xs[i] = px + Math.cos(outward) * idealLen * 0.95;
        ys[i] = py + Math.sin(outward) * idealLen * 0.95;
      } else {
        xs[i] = Math.cos(angle) * (initSpread + 60);
        ys[i] = Math.sin(angle) * (initSpread + 60);
      }
      newIdx++;
    } else {
      if (i === 0) {
        xs[i] = 0;
        ys[i] = 0;
      } else {
        const angle = i * 2.399963229728653;
        const r = (Math.sqrt(i) / Math.sqrt(n)) * initSpread;
        xs[i] = Math.cos(angle) * r;
        ys[i] = Math.sin(angle) * r;
      }
    }
  });

  // If incremental and NO new nodes arrived, keep exact positions!
  if (hasExisting && existingCount === n) {
    ordered.forEach((node, i) => {
      positions[node.id] = { x: xs[i], y: ys[i] };
    });
    return { positions, radialZones: { innerR: 120, outerR: 280, showRings: false } };
  }

  const edgePairs: [number, number][] = [];
  for (const e of edges) {
    const s = idxById.get(e.source);
    const t = idxById.get(e.target);
    if (s !== undefined && t !== undefined && s !== t) {
      edgePairs.push([s, t]);
    }
  }

  const repulsionK = idealLen * idealLen * 1.4;
  const incremental = hasExisting && existingCount > 0;
  const iterations = incremental ? 48 : n > 80 ? 120 : 165;
  let temp = incremental ? idealLen * 0.55 : idealLen * 1.5;
  const minDist = 92;

  for (let iter = 0; iter < iterations; iter++) {
    dxs.fill(0);
    dys.fill(0);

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
          force += (minDist - dist) * 2.1;
        }
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        dxs[i] += fx;
        dys[i] += fy;
        dxs[j] -= fx;
        dys[j] -= fy;
      }
    }

    for (const [s, t] of edgePairs) {
      const dx = xs[t] - xs[s];
      const dy = ys[t] - ys[s];
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const force = (dist - idealLen) * 0.14;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      dxs[s] += fx;
      dys[s] += fy;
      dxs[t] -= fx;
      dys[t] -= fy;
    }

    for (let i = 0; i < n; i++) {
      if (isAnchored[i]) {
        // Strong elastic anchor keeps existing nodes rock-steady during live capture
        dxs[i] += (anchorX[i] - xs[i]) * 0.85;
        dys[i] += (anchorY[i] - ys[i]) * 0.85;
      } else {
        dxs[i] -= xs[i] * 0.032;
        dys[i] -= ys[i] * 0.032;
      }
    }

    for (let i = 0; i < n; i++) {
      if (isLocked[i]) continue;
      // Existing nodes move at most 18% of step so only minimal room is cleared for newcomers
      const stepCap = isAnchored[i] ? temp * 0.18 : temp;
      const disp = Math.sqrt(dxs[i] * dxs[i] + dys[i] * dys[i]);
      if (disp > 0) {
        const capped = Math.min(disp, stepCap);
        xs[i] += (dxs[i] / disp) * capped;
        ys[i] += (dys[i] / disp) * capped;
      }
    }
    temp *= incremental ? 0.92 : 0.966;
  }

  if (!incremental) {
    let cx = 0;
    let cy = 0;
    for (let i = 0; i < n; i++) {
      cx += xs[i];
      cy += ys[i];
    }
    cx /= n;
    cy /= n;
    for (let i = 0; i < n; i++) {
      xs[i] -= cx;
      ys[i] -= cy;
    }
  }

  ordered.forEach((node, i) => {
    positions[node.id] = { x: xs[i], y: ys[i] };
  });
  return { positions, radialZones: { innerR: 120, outerR: 280, showRings: false } };
}

function renderRoleGlyph(role: string, color: string, animated: boolean) {
  switch (role) {
    case 'dns':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <circle cx={0} cy={0} r={6.5} />
          <ellipse cx={0} cy={0} rx={3} ry={6.5} className={animated ? 'topology-glyph-breathe' : undefined} />
          <line x1={-6.5} y1={0} x2={6.5} y2={0} />
        </g>
      );
    case 'gateway':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-7} y={-1.5} width={14} height={6} rx={1.5} />
          <line x1={-3.5} y1={-1.5} x2={-5.5} y2={-6} />
          <line x1={3.5} y1={-1.5} x2={5.5} y2={-6} />
          <path
            d="M -2.5 -6.5 Q 0 -9.2 2.5 -6.5"
            strokeWidth={1.2}
            className={animated ? 'topology-led-blink' : undefined}
          />
          <circle cx={-3.5} cy={1.5} r={0.9} fill={color} className={animated ? 'topology-led-blink' : undefined} />
          <circle cx={0} cy={1.5} r={0.9} fill={color} />
          <circle cx={3.5} cy={1.5} r={0.9} fill={color} className={animated ? 'topology-led-blink-alt' : undefined} />
        </g>
      );
    case 'server':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-6.5} y={-6.5} width={13} height={5} rx={1.2} />
          <rect x={-6.5} y={1.5} width={13} height={5} rx={1.2} />
          <circle cx={-3.5} cy={-4} r={0.9} fill={color} className={animated ? 'topology-led-blink' : undefined} />
          <circle cx={-3.5} cy={4} r={0.9} fill={color} className={animated ? 'topology-led-blink-alt' : undefined} />
          <line x1={0} y1={-4} x2={3.5} y2={-4} strokeWidth={1.2} opacity={0.7} />
          <line x1={0} y1={4} x2={3.5} y2={4} strokeWidth={1.2} opacity={0.7} />
        </g>
      );
    case 'client':
      return (
        <g stroke={color} strokeWidth={1.6} fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x={-6} y={-5.5} width={12} height={8} rx={1.2} />
          <rect
            x={-4}
            y={-3.6}
            width={8}
            height={4.2}
            rx={0.5}
            fill={color}
            stroke="none"
            opacity={0.22}
            className={animated ? 'topology-glyph-breathe' : undefined}
          />
          <line x1={-8} y1={5} x2={8} y2={5} />
        </g>
      );
    default:
      return (
        <g stroke={color} strokeWidth={1.6} fill="none">
          <circle cx={0} cy={0} r={4.8} />
          <circle cx={0} cy={0} r={1.8} fill={color} className={animated ? 'topology-glyph-breathe' : undefined} />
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
  resetToken,
  isLive,
  initialFocusIp,
  onApplyFilter,
  onOpenSessionFlow,
  onOpenFollowStream,
}) => {
  const { t } = useI18n();

  const [data, setData] = useState<TopologyData | null>(null);
  const [loading, setLoading] = useState(false);
  const [protocolFilter, setProtocolFilter] = useState('');
  const [anomalyOnly, setAnomalyOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [layoutMode, setLayoutMode] = useState<LayoutMode>('force');
  const [metricMode, setMetricMode] = useState<MetricMode>('bytes');
  const [showHostnames, setShowHostnames] = useState(true);
  const [motionEnabled, setMotionEnabled] = useState<boolean>(() => {
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      return false;
    }
    return true;
  });
  const [livePaused, setLivePaused] = useState(false);
  const [layoutNonce, setLayoutNonce] = useState(0);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(initialFocusIp || null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);

  // Rendered positions (smoothly interpolated toward targetPositionsRef)
  const [positions, setPositions] = useState<Record<string, Point>>({});
  const [radialZones, setRadialZones] = useState<{ innerR: number; outerR: number; showRings: boolean }>({
    innerR: 120,
    outerR: 280,
    showRings: true,
  });
  const [isInterpolating, setIsInterpolating] = useState(false);

  // Live delta activity tracking for packet flow bursts & node ripples
  const [nodeActivity, setNodeActivity] = useState<Record<string, number>>({});
  const [edgeActivity, setEdgeActivity] = useState<Record<string, EdgeActivity>>({});
  const [newlyJoinedIds, setNewlyJoinedIds] = useState<Set<string>>(new Set());
  const [activityBurstSeq, setActivityBurstSeq] = useState(0);

  const [viewport, setViewport] = useState<{ tx: number; ty: number; scale: number }>({
    tx: 0,
    ty: 0,
    scale: 1,
  });

  const canvasWrapRef = useRef<HTMLDivElement>(null);
  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>({ w: 800, h: 600 });
  const userMovedViewportRef = useRef(false);
  const hasInitialFitRef = useRef(false);

  // Persistent layout memory across incremental updates
  const targetPositionsRef = useRef<Record<string, Point>>({});
  const renderedPositionsRef = useRef<Record<string, Point>>({});
  const pinnedNodesRef = useRef<Set<string>>(new Set());
  const seenOrderRef = useRef<Map<string, number>>(new Map());
  const nextSeenOrderRef = useRef(0);
  const prevLayoutModeRef = useRef<LayoutMode>(layoutMode);
  const prevLayoutNonceRef = useRef<number>(layoutNonce);
  const prevResetTokenRef = useRef<number>(resetToken);
  const rafRef = useRef<number | null>(null);

  // Activity snapshot refs
  const prevNodePktsRef = useRef<Map<string, number>>(new Map());
  const prevEdgePktsRef = useRef<Map<string, { s2t: number; t2s: number }>>(new Map());
  const activityClearTimerRef = useRef<number | null>(null);

  // Live throttling refs
  const lastFetchTimeRef = useRef<number>(0);
  const throttleTimerRef = useRef<number | null>(null);
  const prevFilterSigRef = useRef<string>('');
  const prevLivePausedRef = useRef<boolean>(false);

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

  // Reset layout memory when capture resets (file switch / clear)
  useEffect(() => {
    if (prevResetTokenRef.current === resetToken) return;
    prevResetTokenRef.current = resetToken;
    targetPositionsRef.current = {};
    renderedPositionsRef.current = {};
    pinnedNodesRef.current.clear();
    seenOrderRef.current.clear();
    nextSeenOrderRef.current = 0;
    prevNodePktsRef.current.clear();
    prevEdgePktsRef.current.clear();
    hasInitialFitRef.current = false;
    userMovedViewportRef.current = false;
    setNodeActivity({});
    setEdgeActivity({});
    setNewlyJoinedIds(new Set());
  }, [resetToken]);

  // Auto-unpause if live capture stops
  useEffect(() => {
    if (!isLive && livePaused) {
      setLivePaused(false);
    }
  }, [isLive, livePaused]);

  // Fetch topology data with calm live-capture throttling (immediate on filter/reset/resume)
  const fetchTopologyNow = useCallback(
    (cancelledRef: { current: boolean }) => {
      lastFetchTimeRef.current = Date.now();
      setLoading((cur) => (data === null ? true : cur));
      api
        .getTopology({
          protocol: protocolFilter || undefined,
          anomaly: anomalyOnly || undefined,
          maxNodes: 150,
        })
        .then((res) => {
          if (cancelledRef.current) return;

          // Compute per-node and per-edge traffic deltas for live animations
          const hadPrev = prevNodePktsRef.current.size > 0;
          const nextNodePkts = new Map<string, number>();
          const nextEdgePkts = new Map<string, { s2t: number; t2s: number }>();
          const nDelta: Record<string, number> = {};
          const eDelta: Record<string, EdgeActivity> = {};
          const joined = new Set<string>();
          let anyDelta = false;

          for (const node of res.nodes || []) {
            const total = node.packetsIn + node.packetsOut;
            nextNodePkts.set(node.id, total);
            const prev = prevNodePktsRef.current.get(node.id);
            if (prev === undefined) {
              if (hadPrev) {
                joined.add(node.id);
                nDelta[node.id] = total;
                anyDelta = true;
              }
            } else if (total > prev) {
              nDelta[node.id] = total - prev;
              anyDelta = true;
            }
          }

          for (const edge of res.edges || []) {
            nextEdgePkts.set(edge.id, { s2t: edge.packetsS2T, t2s: edge.packetsT2S });
            const prev = prevEdgePktsRef.current.get(edge.id);
            if (!prev) {
              if (hadPrev) {
                eDelta[edge.id] = {
                  deltaS2T: edge.packetsS2T,
                  deltaT2S: edge.packetsT2S,
                  deltaTotal: edge.packets,
                };
                anyDelta = true;
              }
            } else {
              const ds = Math.max(0, edge.packetsS2T - prev.s2t);
              const dt = Math.max(0, edge.packetsT2S - prev.t2s);
              if (ds + dt > 0) {
                eDelta[edge.id] = { deltaS2T: ds, deltaT2S: dt, deltaTotal: ds + dt };
                anyDelta = true;
              }
            }
          }

          prevNodePktsRef.current = nextNodePkts;
          prevEdgePktsRef.current = nextEdgePkts;

          setData(res);
          setLoading(false);

          if (anyDelta) {
            setNodeActivity(nDelta);
            setEdgeActivity(eDelta);
            setNewlyJoinedIds(joined);
            setActivityBurstSeq((s) => s + 1);
            if (activityClearTimerRef.current !== null) {
              window.clearTimeout(activityClearTimerRef.current);
            }
            activityClearTimerRef.current = window.setTimeout(() => {
              setNodeActivity({});
              setEdgeActivity({});
              setNewlyJoinedIds(new Set());
              activityClearTimerRef.current = null;
            }, 1850);
          }
        })
        .catch(() => {
          if (!cancelledRef.current) {
            setLoading(false);
          }
        });
    },
    [protocolFilter, anomalyOnly, data],
  );

  useEffect(() => {
    const cancelledRef = { current: false };
    const filterSig = `${protocolFilter}|${anomalyOnly}|${resetToken}`;
    const isFilterOrResetChange = prevFilterSigRef.current !== filterSig;
    const justResumed = prevLivePausedRef.current && !livePaused;
    prevFilterSigRef.current = filterSig;
    prevLivePausedRef.current = livePaused;

    if (isFilterOrResetChange) {
      prevNodePktsRef.current.clear();
      prevEdgePktsRef.current.clear();
      setNodeActivity({});
      setEdgeActivity({});
      setNewlyJoinedIds(new Set());
      hasInitialFitRef.current = false;
    }

    if (livePaused && !isFilterOrResetChange) {
      return () => {
        cancelledRef.current = true;
      };
    }

    if (throttleTimerRef.current !== null) {
      window.clearTimeout(throttleTimerRef.current);
      throttleTimerRef.current = null;
    }

    const elapsed = Date.now() - lastFetchTimeRef.current;
    if (isFilterOrResetChange || justResumed || !isLive || elapsed >= LIVE_THROTTLE_MS) {
      fetchTopologyNow(cancelledRef);
    } else {
      const waitMs = Math.max(250, LIVE_THROTTLE_MS - elapsed);
      throttleTimerRef.current = window.setTimeout(() => {
        throttleTimerRef.current = null;
        if (!cancelledRef.current) {
          fetchTopologyNow(cancelledRef);
        }
      }, waitMs);
    }

    return () => {
      cancelledRef.current = true;
      if (throttleTimerRef.current !== null) {
        window.clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [protocolFilter, anomalyOnly, refreshToken, resetToken, isLive, livePaused]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
      if (activityClearTimerRef.current !== null) window.clearTimeout(activityClearTimerRef.current);
    };
  }, []);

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
      const pad = 95;
      const bw = Math.max(140, maxX - minX + pad * 2);
      const bh = Math.max(140, maxY - minY + pad * 2);
      const scale = Math.max(0.28, Math.min(1.28, Math.min(size.w / bw, size.h / bh)));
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

  // Smooth cubic ease-out interpolation between current rendered positions and new target positions
  const animatePositionsTo = useCallback(
    (nextTargets: Record<string, Point>, animate: boolean) => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }

      const startPos = renderedPositionsRef.current;
      const keys = Object.keys(nextTargets);

      // Check if any existing node actually moved > 0.5px
      let needsMotion = false;
      if (animate && keys.length > 0 && Object.keys(startPos).length > 0) {
        for (const id of keys) {
          const prev = startPos[id];
          const next = nextTargets[id];
          if (prev && (Math.abs(prev.x - next.x) > 0.5 || Math.abs(prev.y - next.y) > 0.5)) {
            needsMotion = true;
            break;
          }
        }
      }

      targetPositionsRef.current = nextTargets;

      if (!needsMotion) {
        renderedPositionsRef.current = nextTargets;
        setPositions(nextTargets);
        setIsInterpolating(false);
        return;
      }

      const fromMap: Record<string, Point> = {};
      for (const id of keys) {
        fromMap[id] = startPos[id] ?? nextTargets[id];
      }

      const durationMs = 380;
      const startTime = performance.now();
      setIsInterpolating(true);

      const step = (now: number) => {
        const rawT = Math.min(1, (now - startTime) / durationMs);
        const eased = 1 - Math.pow(1 - rawT, 3);
        const interp: Record<string, Point> = {};
        for (const id of keys) {
          const a = fromMap[id];
          const b = nextTargets[id];
          interp[id] = {
            x: a.x + (b.x - a.x) * eased,
            y: a.y + (b.y - a.y) * eased,
          };
        }
        renderedPositionsRef.current = interp;
        setPositions(interp);

        if (rawT < 1) {
          rafRef.current = requestAnimationFrame(step);
        } else {
          rafRef.current = null;
          renderedPositionsRef.current = nextTargets;
          setPositions(nextTargets);
          setIsInterpolating(false);
        }
      };

      rafRef.current = requestAnimationFrame(step);
    },
    [],
  );

  // Order-independent structural signature: sorted node IDs (immune to traffic-rank swaps!)
  const structuralSignature = useMemo(() => {
    const sortedNodeIds = visibleNodes.map((n) => n.id).sort().join(',');
    const sortedEdgeIds = visibleEdges.map((e) => e.id).sort().join(',');
    return `${sortedNodeIds}|${sortedEdgeIds}|${layoutMode}|${layoutNonce}`;
  }, [visibleNodes, visibleEdges, layoutMode, layoutNonce]);

  useEffect(() => {
    // Record stable first-seen order for newly observed nodes
    for (const node of visibleNodes) {
      if (!seenOrderRef.current.has(node.id)) {
        seenOrderRef.current.set(node.id, nextSeenOrderRef.current++);
      }
    }

    const modeChanged = prevLayoutModeRef.current !== layoutMode;
    const explicitRelayout = prevLayoutNonceRef.current !== layoutNonce;
    prevLayoutModeRef.current = layoutMode;
    prevLayoutNonceRef.current = layoutNonce;

    const forceFullReset = modeChanged || explicitRelayout;
    if (forceFullReset) {
      pinnedNodesRef.current.clear();
    }

    const result = computeLayout(
      visibleNodes,
      visibleEdges,
      layoutMode,
      targetPositionsRef.current,
      pinnedNodesRef.current,
      seenOrderRef.current,
      forceFullReset,
    );

    setRadialZones(result.radialZones);
    animatePositionsTo(result.positions, motionEnabled);

    // Only auto-fit viewport on initial load, layout mode switch, or explicit re-layout.
    // Never yank the user's camera during incremental live packet arrivals!
    if (visibleNodes.length > 0 && (!hasInitialFitRef.current || forceFullReset)) {
      hasInitialFitRef.current = true;
      userMovedViewportRef.current = false;
      fitPositionsToViewport(result.positions, visibleNodes, canvasSize);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [structuralSignature]);

  // Re-fit smoothly on container resize until the user manually pans or zooms
  useEffect(() => {
    if (!userMovedViewportRef.current && visibleNodes.length > 0 && Object.keys(targetPositionsRef.current).length > 0) {
      fitPositionsToViewport(targetPositionsRef.current, visibleNodes, canvasSize);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canvasSize.w, canvasSize.h]);

  const handleFitView = () => {
    userMovedViewportRef.current = false;
    fitPositionsToViewport(targetPositionsRef.current, visibleNodes, canvasSize);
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
      const nextPt = {
        x: ds.origX + dx / viewport.scale,
        y: ds.origY + dy / viewport.scale,
      };
      pinnedNodesRef.current.add(ds.nodeId);
      targetPositionsRef.current = { ...targetPositionsRef.current, [ds.nodeId]: nextPt };
      renderedPositionsRef.current = { ...renderedPositionsRef.current, [ds.nodeId]: nextPt };
      setPositions((prev) => ({
        ...prev,
        [ds.nodeId]: nextPt,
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

  // Pick top edges eligible for particle flow animation (keeps 60fps on large captures)
  const animatedEdgeIds = useMemo(() => {
    if (!motionEnabled) return new Set<string>();
    if (visibleEdges.length <= MAX_ANIMATED_EDGES) {
      return new Set(visibleEdges.map((e) => e.id));
    }
    const ranked = [...visibleEdges].sort((a, b) => {
      const aAct = edgeActivity[a.id]?.deltaTotal ?? 0;
      const bAct = edgeActivity[b.id]?.deltaTotal ?? 0;
      if (aAct !== bAct) return bAct - aAct;
      return edgeTraffic(b, metricMode) - edgeTraffic(a, metricMode);
    });
    return new Set(ranked.slice(0, MAX_ANIMATED_EDGES).map((e) => e.id));
  }, [motionEnabled, visibleEdges, edgeActivity, metricMode]);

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
  const selectedNodeIPInfo = useIPInfo(selectedNode?.scope === 'public' ? selectedNode.ip : null);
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
      userMovedViewportRef.current = true;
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
    if (protocolFilter) {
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

  const hasAnyCapture = (data?.totalPackets ?? 0) > 0 || (data?.protocols?.length ?? 0) > 0;

  if (!loading && !hasAnyCapture && !protocolFilter && !anomalyOnly) {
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
              className={`chip ${protocolFilter === '' && !anomalyOnly ? 'active' : ''}`}
              onClick={() => {
                setProtocolFilter('');
                setAnomalyOnly(false);
              }}
            >
              {t('topology.allProtocols')}
            </button>
            {PROTOCOL_FILTER_PRESETS.map((proto) => {
              const active = protocolFilter.toUpperCase() === proto;
              const col = protocolColor(proto);
              return (
                <button
                  key={proto}
                  className={`chip ${active ? 'active' : ''}`}
                  onClick={() => setProtocolFilter(active ? '' : proto)}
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
            type="button"
            className={`btn btn-xs topology-toggle-btn ${showHostnames ? 'active' : ''}`}
            onClick={() => setShowHostnames((v) => !v)}
            aria-pressed={showHostnames}
            title={t('topology.labelsHostTitle')}
          >
            <span className="topology-toggle-dot" aria-hidden="true" />
            <Tag size={12} />
            {t('topology.labelsHost')}
          </button>

          <button
            type="button"
            className={`btn btn-xs topology-toggle-btn ${motionEnabled ? 'active' : ''}`}
            onClick={() => setMotionEnabled((v) => !v)}
            aria-pressed={motionEnabled}
            title={t('topology.motionTitle')}
          >
            <span className="topology-toggle-dot" aria-hidden="true" />
            <Sparkles size={12} />
            {t('topology.motion')}
          </button>

          {isLive && (
            <button
              className={`btn btn-xs ${livePaused ? 'btn-amber' : ''}`}
              onClick={() => setLivePaused((v) => !v)}
              title={t('topology.liveSyncTitle')}
            >
              {livePaused ? <Play size={11} fill="currentColor" /> : <Pause size={11} />}
              {livePaused ? t('topology.liveResume') : t('topology.livePause')}
            </button>
          )}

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
              <defs>
                {/* Soft neon glow filter for packet particles & active beacons */}
                <filter id="topo-glow" x="-60%" y="-60%" width="220%" height="220%">
                  <feGaussianBlur stdDeviation="2.6" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>

                {/* Subtle radial shading for nodes */}
                <radialGradient id="topo-node-gloss" cx="32%" cy="28%" r="72%">
                  <stop offset="0%" stopColor="var(--text-0)" stopOpacity="0.11" />
                  <stop offset="100%" stopColor="var(--bg-0)" stopOpacity="0" />
                </radialGradient>
              </defs>

              <g transform={`translate(${viewport.tx}, ${viewport.ty}) scale(${viewport.scale})`}>
                {/* Concentric Zone Guides in Radial Layout */}
                {layoutMode === 'radial' && radialZones.showRings && visibleNodes.length > 1 && (
                  <g className="topology-zone-guides" style={{ pointerEvents: 'none' }}>
                    <circle
                      cx={0}
                      cy={0}
                      r={radialZones.innerR}
                      fill="var(--emerald)"
                      fillOpacity={0.025}
                      stroke="var(--emerald)"
                      strokeOpacity={0.2}
                      strokeWidth={1}
                      strokeDasharray="5 5"
                    />
                    <circle
                      cx={0}
                      cy={0}
                      r={radialZones.outerR}
                      fill="none"
                      stroke="var(--accent)"
                      strokeOpacity={0.18}
                      strokeWidth={1}
                      strokeDasharray="6 6"
                    />
                    <text
                      x={0}
                      y={-radialZones.innerR - 8}
                      textAnchor="middle"
                      fontSize={9.5}
                      fontWeight={700}
                      letterSpacing="0.08em"
                      fontFamily="var(--mono)"
                      fill="var(--emerald)"
                      opacity={0.55}
                    >
                      {t('topology.zoneLocal')}
                    </text>
                    <text
                      x={0}
                      y={-radialZones.outerR - 8}
                      textAnchor="middle"
                      fontSize={9.5}
                      fontWeight={700}
                      letterSpacing="0.08em"
                      fontFamily="var(--mono)"
                      fill="var(--accent)"
                      opacity={0.55}
                    >
                      {t('topology.zoneExternal')}
                    </text>
                  </g>
                )}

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
                    const act = edgeActivity[edge.id];
                    const hasLiveBurst = Boolean(act && act.deltaTotal > 0);

                    const dx = p2.x - p1.x;
                    const dy = p2.y - p1.y;
                    const len = Math.hypot(dx, dy) || 1;
                    const ux = dx / len;
                    const uy = dy / len;

                    const srcNode = nodeMap.get(edge.source);
                    const dstNode = nodeMap.get(edge.target);
                    const r1 = srcNode ? nodeRadius(srcNode, maxNodeTraffic, metricMode) : 20;
                    const r2 = dstNode ? nodeRadius(dstNode, maxNodeTraffic, metricMode) : 20;

                    const x1 = p1.x + ux * (r1 + 4);
                    const y1 = p1.y + uy * (r1 + 4);
                    const x2 = p2.x - ux * (r2 + 5);
                    const y2 = p2.y - uy * (r2 + 5);

                    // Subtle deterministic curve offset so parallel/nearby links stay visually distinct
                    const curveSign = hashString(edge.id) % 2 === 0 ? 1 : -1;
                    const curveMag = Math.min(24, len * 0.09) * curveSign;
                    const nx = -uy;
                    const ny = ux;
                    const cx = (x1 + x2) / 2 + nx * curveMag;
                    const cy = (y1 + y2) / 2 + ny * curveMag;

                    // Quadratic Bézier midpoint (t = 0.5)
                    const mx = 0.25 * x1 + 0.5 * cx + 0.25 * x2;
                    const my = 0.25 * y1 + 0.5 * cy + 0.25 * y2;
                    const angleDeg = (Math.atan2(y2 - y1, x2 - x1) * 180) / Math.PI;
                    const isBidi = edge.packetsS2T > 0 && edge.packetsT2S > 0;

                    const forwardPath = `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
                    const reversePath = `M ${x2.toFixed(1)} ${y2.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x1.toFixed(1)} ${y1.toFixed(1)}`;

                    const isLiveIdle = isLive && !hasLiveBurst && !isSelected && !isHovered;

                    // Dynamic particle speed: faster when active/heavy; idle links stay static during live capture
                    const trafficRatio = Math.log1p(edgeTraffic(edge, metricMode)) / Math.log1p(maxEdgeTraffic);
                    const baseDur = hasLiveBurst
                      ? Math.max(1.05, 1.75 - Math.min(0.6, Math.log1p(act.deltaTotal) * 0.14))
                      : 4.0 - trafficRatio * 2.1;
                    const showParticles =
                      motionEnabled &&
                      !isDragging &&
                      !isInterpolating &&
                      !dimmed &&
                      !isLiveIdle &&
                      len > 48 &&
                      (animatedEdgeIds.has(edge.id) || isSelected || isHovered || hasLiveBurst);
                    const showFwdParticle =
                      showParticles &&
                      (isLive
                        ? (act?.deltaS2T ?? 0) > 0 || (edge.packetsS2T > 0 && (isSelected || isHovered))
                        : edge.packetsS2T > 0);
                    const showRevParticle =
                      showParticles &&
                      isBidi &&
                      (isLive ? (act?.deltaT2S ?? 0) > 0 || isSelected || isHovered : true);

                    const phaseOffset = ((hashString(edge.id) % 100) / 100) * baseDur;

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
                        <path
                          d={forwardPath}
                          fill="none"
                          stroke="transparent"
                          strokeWidth={Math.max(15, strokeWidth + 10)}
                        />

                        {/* Glow halo when selected, hovered, live burst, or active anomaly */}
                        {(isSelected || isHovered || hasLiveBurst || (edge.anomalyCount > 0 && !dimmed && !isLiveIdle)) && (
                          <path
                            d={forwardPath}
                            fill="none"
                            stroke={baseColor}
                            strokeWidth={strokeWidth + (isSelected ? 6 : hasLiveBurst ? 5 : 3.5)}
                            strokeOpacity={isSelected ? 0.3 : hasLiveBurst ? 0.24 : 0.15}
                            strokeLinecap="round"
                          />
                        )}

                        {/* Main curved edge line */}
                        <path
                          d={forwardPath}
                          fill="none"
                          stroke={baseColor}
                          strokeWidth={isSelected || isHovered ? strokeWidth + 1 : isLiveIdle ? Math.max(1.2, strokeWidth * 0.85) : strokeWidth}
                          strokeOpacity={
                            dimmed
                              ? 0.12
                              : isSelected || isHovered || isHighlighted || hasLiveBurst
                                ? 0.94
                                : isLiveIdle
                                  ? 0.28
                                  : 0.56
                          }
                          strokeDasharray={
                            edge.anomalyCount > 0
                              ? '6 4'
                              : isSelected || isHovered
                                ? '8 5'
                                : undefined
                          }
                          className={
                            motionEnabled && (isSelected || isHovered || (edge.anomalyCount > 0 && !isLiveIdle))
                              ? 'topology-edge-animated'
                              : undefined
                          }
                          strokeLinecap="round"
                        />

                        {/* Subtle animated flowing shimmer overlay on active/focused links */}
                        {motionEnabled && !dimmed && (hasLiveBurst || isSelected || isHovered) && (
                          <path
                            d={forwardPath}
                            fill="none"
                            stroke={baseColor}
                            strokeWidth={Math.max(1.6, strokeWidth * 0.72)}
                            strokeOpacity={0.75}
                            strokeDasharray="4 16"
                            strokeLinecap="round"
                            className="topology-edge-stream"
                          />
                        )}

                        {/* Animated packet flow pulses (Source -> Target) */}
                        {showFwdParticle && (
                          <circle
                            r={hasLiveBurst || isSelected ? 3.5 : 2.6}
                            fill={baseColor}
                            filter="url(#topo-glow)"
                            opacity={hasLiveBurst || isSelected || isHovered ? 1 : 0.85}
                            style={{ pointerEvents: 'none' }}
                          >
                            <animateMotion
                              dur={`${baseDur.toFixed(2)}s`}
                              begin={`-${phaseOffset.toFixed(2)}s`}
                              repeatCount="indefinite"
                              path={forwardPath}
                            />
                          </circle>
                        )}

                        {/* Secondary staggered pulse on heavy or active burst links */}
                        {showFwdParticle && (hasLiveBurst || trafficRatio > 0.65 || isSelected) && (
                          <circle
                            r={hasLiveBurst ? 2.8 : 2.1}
                            fill="#ffffff"
                            fillOpacity={0.85}
                            style={{ pointerEvents: 'none' }}
                          >
                            <animateMotion
                              dur={`${baseDur.toFixed(2)}s`}
                              begin={`-${(phaseOffset + baseDur * 0.5).toFixed(2)}s`}
                              repeatCount="indefinite"
                              path={forwardPath}
                            />
                          </circle>
                        )}

                        {/* Animated return packet pulse (Target -> Source for bidirectional links) */}
                        {showRevParticle && (
                          <circle
                            r={hasLiveBurst || isSelected ? 2.9 : 2.2}
                            fill="var(--emerald)"
                            filter="url(#topo-glow)"
                            opacity={hasLiveBurst || isSelected || isHovered ? 0.92 : 0.62}
                            style={{ pointerEvents: 'none' }}
                          >
                            <animateMotion
                              dur={`${(baseDur * 1.18).toFixed(2)}s`}
                              begin={`-${(phaseOffset * 0.7).toFixed(2)}s`}
                              repeatCount="indefinite"
                              path={reversePath}
                            />
                          </circle>
                        )}

                        {/* Directional chevron at curve midpoint */}
                        {len > 65 && !dimmed && (
                          <g transform={`translate(${mx}, ${my}) rotate(${angleDeg})`}>
                            <path
                              d="M -3.8 -3.2 L 3.4 0 L -3.8 3.2"
                              fill="none"
                              stroke={baseColor}
                              strokeWidth={1.7}
                              strokeLinecap="round"
                              strokeLinejoin="round"
                              opacity={isSelected || isHovered || hasLiveBurst ? 0.96 : isLiveIdle ? 0.32 : 0.78}
                            />
                            {isBidi && (
                              <path
                                d="M -6.8 -2.3 L -11.5 0 L -6.8 2.3"
                                fill="none"
                                stroke={baseColor}
                                strokeWidth={1.35}
                                strokeLinecap="round"
                                strokeLinejoin="round"
                                opacity={isLiveIdle ? 0.24 : 0.58}
                              />
                            )}
                          </g>
                        )}

                        {/* Edge pill label when selected, hovered, or connected to focused node */}
                        {(isSelected || isHovered || (hasFocus && isHighlighted)) && len > 70 && (
                          <g transform={`translate(${mx}, ${my - 15})`} style={{ pointerEvents: 'none' }}>
                            <rect
                              x={-50}
                              y={-10}
                              width={100}
                              height={18}
                              rx={9}
                              fill="var(--bg-1)"
                              stroke={baseColor}
                              strokeWidth={1}
                              opacity={0.95}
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
                    const nodeColor = node.anomalyCount > 0 ? 'var(--rose)' : ringColor;
                    const deltaPkts = nodeActivity[node.id] ?? 0;
                    const isNewlyJoined = newlyJoinedIds.has(node.id);
                    const isLiveIdleNode = isLive && deltaPkts === 0 && !isNewlyJoined && !isSelected && !isHovered;
                    const isHubOrInfra =
                      node.role === 'gateway' ||
                      node.role === 'dns' ||
                      node.degree >= 3 ||
                      nodeTotalTraffic(node, metricMode) >= maxNodeTraffic * 0.55;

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
                        <g className={motionEnabled && isNewlyJoined ? 'topology-node-enter' : undefined}>
                          {/* Live traffic burst / newly joined expanding radar ripple */}
                          {motionEnabled && !dimmed && (deltaPkts > 0 || isNewlyJoined) && (
                            <circle
                              key={`ripple-${node.id}-${activityBurstSeq}`}
                              r={r}
                              fill="none"
                              stroke={isNewlyJoined ? 'var(--amber)' : nodeColor}
                              strokeWidth={2}
                              className="topology-ripple"
                              style={{ pointerEvents: 'none' }}
                            />
                          )}

                          {/* Anomaly pulsing beacon halo */}
                          {motionEnabled && !dimmed && !isLiveIdleNode && node.anomalyCount > 0 && (
                            <circle
                              r={r + 4}
                              fill="none"
                              stroke="var(--rose)"
                              strokeWidth={1.8}
                              className="topology-alert-pulse"
                              style={{ pointerEvents: 'none' }}
                            />
                          )}

                          {/* Graceful rotating orbital ring on hub / infra / selected / active nodes */}
                          {motionEnabled && !dimmed && !isLiveIdleNode && (isHubOrInfra || isSelected || deltaPkts > 0) && (
                            <circle
                              r={r + 5.5}
                              fill="none"
                              stroke={isSelected ? 'var(--accent)' : nodeColor}
                              strokeWidth={1.1}
                              strokeDasharray="6 8"
                              strokeOpacity={isSelected ? 0.72 : 0.34}
                              className="topology-orbit"
                              style={{ pointerEvents: 'none' }}
                            />
                          )}

                          {/* Outer focus / search halo */}
                          {(isSelected || isHovered || isSearchMatch) && (
                            <circle
                              r={r + 8}
                              fill={isSelected ? 'var(--accent-dim)' : 'transparent'}
                              stroke={isSearchMatch && !isSelected ? 'var(--amber)' : 'var(--accent)'}
                              strokeWidth={isSelected ? 2 : 1.5}
                              strokeDasharray={isSearchMatch && !isSelected ? '4 3' : undefined}
                              opacity={0.92}
                            />
                          )}

                          {/* Node body */}
                          <circle
                            r={r}
                            fill="var(--bg-1)"
                            stroke={nodeColor}
                            strokeWidth={isSelected || isHovered ? 2.8 : 2}
                            strokeDasharray={node.scope === 'public' ? '4 2.5' : undefined}
                            filter={isSelected || deltaPkts > 0 ? 'url(#topo-glow)' : undefined}
                          />

                          {/* Inner subtle scope tint + radial gloss */}
                          <circle
                            r={Math.max(4, r - 2.5)}
                            fill={ringColor}
                            fillOpacity={isSelected || isHovered ? 0.18 : deltaPkts > 0 ? 0.15 : 0.08}
                          />
                          <circle r={Math.max(4, r - 2.5)} fill="url(#topo-node-gloss)" />

                          {/* Animated role icon glyph */}
                          {renderRoleGlyph(node.role, nodeColor, motionEnabled && !dimmed && !isLiveIdleNode)}

                          {/* Anomaly indicator badge */}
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

                          {/* Live delta badge when packets just arrived */}
                          {deltaPkts > 0 && isLive && !dimmed && (
                            <g transform={`translate(${-r * 0.75}, ${-r * 0.75})`} style={{ pointerEvents: 'none' }}>
                              <rect
                                x={-14}
                                y={-7}
                                width={28}
                                height={14}
                                rx={7}
                                fill="var(--accent)"
                                stroke="var(--bg-0)"
                                strokeWidth={1.2}
                              />
                              <text
                                textAnchor="middle"
                                y={3}
                                fontSize={8}
                                fontFamily="var(--mono)"
                                fontWeight={700}
                                fill="#fff"
                              >
                                +{deltaPkts > 99 ? '99' : deltaPkts}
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
            {isLive && (
              <span className={`badge ${livePaused ? 'badge-amber' : 'badge-emerald'}`}>
                {livePaused ? t('topology.livePausedBadge') : 'LIVE'}
              </span>
            )}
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

              {/* Public IP WHOIS/RDAP Info (on-demand single lookup) */}
              {selectedNode.scope === 'public' && (selectedNodeIPInfo.loading || selectedNodeIPInfo.info?.found) && (
                <div className="topology-section">
                  <div className="topology-section-label">
                    <Globe size={11} />
                    {t('ipinfo.title')}
                  </div>
                  {selectedNodeIPInfo.loading ? (
                    <div className="ipinfo-card ipinfo-card-loading">{t('ipinfo.loading')}</div>
                  ) : selectedNodeIPInfo.info?.found ? (
                    <div className="ipinfo-card" title={formatIPInfoTooltip(selectedNodeIPInfo.info)}>
                      <div className="ipinfo-primary">
                        {selectedNodeIPInfo.info.country && (
                          <span className="badge badge-cyan ipinfo-cc-badge">
                            {countryCodeToFlag(selectedNodeIPInfo.info.country)}{' '}
                            {selectedNodeIPInfo.info.country}
                          </span>
                        )}
                        <span className="ipinfo-org-name">
                          {selectedNodeIPInfo.info.org || selectedNodeIPInfo.info.netName || '—'}
                        </span>
                      </div>
                      {((selectedNodeIPInfo.info.netName &&
                        selectedNodeIPInfo.info.netName !== selectedNodeIPInfo.info.org) ||
                        selectedNodeIPInfo.info.cidr ||
                        selectedNodeIPInfo.info.rir) && (
                        <div className="ipinfo-meta-grid">
                          {selectedNodeIPInfo.info.netName &&
                            selectedNodeIPInfo.info.netName !== selectedNodeIPInfo.info.org && (
                              <div className="ipinfo-meta-row">
                                <span className="ipinfo-meta-key">{t('ipinfo.network')}</span>
                                <span className="ipinfo-meta-val mono">{selectedNodeIPInfo.info.netName}</span>
                              </div>
                            )}
                          {selectedNodeIPInfo.info.cidr && (
                            <div className="ipinfo-meta-row">
                              <span className="ipinfo-meta-key">{t('ipinfo.cidr')}</span>
                              <span className="ipinfo-meta-val mono">{selectedNodeIPInfo.info.cidr}</span>
                            </div>
                          )}
                          {selectedNodeIPInfo.info.rir && (
                            <div className="ipinfo-meta-row">
                              <span className="ipinfo-meta-key">{t('ipinfo.rir')}</span>
                              <span className="ipinfo-meta-val mono">{selectedNodeIPInfo.info.rir}</span>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ) : null}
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
