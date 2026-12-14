import type {
  AnalyticsData,
  EngineStatus,
  IPInfo,
  InterfaceInfo,
  K8sCaptureOptions,
  K8sContextsResult,
  K8sNamespacesResult,
  K8sPodInfo,
  K8sTargetStatus,
  Layer,
  PacketDetail,
  PacketSummary,
  SearchHit,
  SessionDetail,
  SessionInfo,
  TopologyData,
} from './types';

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export interface ExportParams {
  filter?: string;
  session?: number | null;
  protocol?: string;
  anomaly?: boolean;
  marked?: boolean;
  filename?: string;
  format?: 'pcapng' | 'pcap';
  path?: string;
  updateSource?: boolean;
}

export const api = {
  getStatus: () => request<EngineStatus>('/api/status'),

  getInterfaces: () =>
    request<{ interfaces: InterfaceInfo[] }>('/api/interfaces').then((r) => r.interfaces || []),

  getK8sContexts: () => request<K8sContextsResult>('/api/k8s/contexts'),

  getK8sNamespaces: (context: string, signal?: AbortSignal) => {
    const sp = new URLSearchParams();
    if (context) sp.set('context', context);
    const q = sp.toString();
    return request<K8sNamespacesResult>(q ? `/api/k8s/namespaces?${q}` : '/api/k8s/namespaces', { signal });
  },

  getK8sPods: (context: string, namespace: string, signal?: AbortSignal) => {
    const sp = new URLSearchParams({ namespace });
    if (context) sp.set('context', context);
    return request<{ context: string; namespace: string; pods: K8sPodInfo[] }>(
      `/api/k8s/pods?${sp.toString()}`,
      { signal },
    ).then((r) => r.pods || []);
  },

  startCapture: (iface: string, bpf: string, reset: boolean) =>
    request<EngineStatus>('/api/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'local', interface: iface, bpf, reset }),
    }),

  startK8sCapture: (k8s: K8sCaptureOptions, bpf: string, reset: boolean) =>
    request<EngineStatus>('/api/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'k8s', bpf, reset, k8s }),
    }),

  stopCapture: () =>
    request<EngineStatus>('/api/capture/stop', { method: 'POST' }),

  clear: (keepLive = false) =>
    request<EngineStatus>(keepLive ? '/api/clear?keepLive=1' : '/api/clear', { method: 'POST' }),

  openLocalFile: (path: string) =>
    request<{ loaded: number; name: string; path: string; status: EngineStatus }>('/api/open', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    }),

  pickLocalFile: () =>
    request<{ path: string; cancelled: boolean; supported: boolean }>('/api/fs/pick', {
      method: 'POST',
    }),

  locatePacket: (params: {
    id: number;
    filter?: string;
    session?: number | null;
    protocol?: string;
    anomaly?: boolean;
    marked?: boolean;
  }) => {
    const sp = new URLSearchParams({ id: String(params.id) });
    if (params.filter) sp.set('filter', params.filter);
    if (params.session) sp.set('session', String(params.session));
    if (params.protocol) sp.set('protocol', params.protocol);
    if (params.anomaly) sp.set('anomaly', '1');
    if (params.marked) sp.set('marked', '1');
    return request<{ packetId: number; index: number; found: boolean }>(`/api/packets/locate?${sp.toString()}`);
  },

  getPackets: (params: {
    filter?: string;
    session?: number | null;
    protocol?: string;
    anomaly?: boolean;
    marked?: boolean;
    offset?: number;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params.filter) sp.set('filter', params.filter);
    if (params.session) sp.set('session', String(params.session));
    if (params.protocol) sp.set('protocol', params.protocol);
    if (params.anomaly) sp.set('anomaly', '1');
    if (params.marked) sp.set('marked', '1');
    if (params.offset) sp.set('offset', String(params.offset));
    sp.set('limit', String(params.limit || 2000));
    return request<{ total: number; matched: number; offset: number; packets: PacketSummary[] }>(
      `/api/packets?${sp.toString()}`,
    );
  },

  getPacketDetail: (id: number) => request<PacketDetail>(`/api/packets/${id}`),

  deepDissectPacket: (id: number) =>
    request<{ packetId: number; layers: Layer[] }>(`/api/packets/${id}/deep`),

  setPacketMark: (id: number, body: { marked?: boolean; note?: string }) =>
    request<{ packet: PacketSummary; status: EngineStatus }>(`/api/packets/${id}/mark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),

  getSessions: (params?: { protocol?: string; state?: string; anomaly?: boolean }) => {
    const sp = new URLSearchParams();
    if (params?.protocol) sp.set('protocol', params.protocol);
    if (params?.state) sp.set('state', params.state);
    if (params?.anomaly) sp.set('anomaly', '1');
    return request<{ total: number; sessions: SessionInfo[] }>(`/api/sessions?${sp.toString()}`).then(
      (r) => r.sessions || [],
    );
  },

  getSessionDetail: (
    id: number,
    opts?: { eventOffset?: number; eventLimit?: number; chunkOffset?: number; chunkLimit?: number },
  ) => {
    const sp = new URLSearchParams();
    if (opts?.eventOffset) sp.set('eventOffset', String(opts.eventOffset));
    if (opts?.eventLimit) sp.set('eventLimit', String(opts.eventLimit));
    if (opts?.chunkOffset) sp.set('chunkOffset', String(opts.chunkOffset));
    if (opts?.chunkLimit) sp.set('chunkLimit', String(opts.chunkLimit));
    const q = sp.toString();
    return request<SessionDetail>(q ? `/api/sessions/${id}?${q}` : `/api/sessions/${id}`);
  },

  search: (params: { q: string; mode: 'text' | 'regex' | 'hex'; caseSensitive: boolean; scope: 'all' | 'payload' }) => {
    const sp = new URLSearchParams({
      q: params.q,
      mode: params.mode,
      case: params.caseSensitive ? '1' : '0',
      scope: params.scope,
    });
    return request<{ query: string; mode: string; total: number; hits: SearchHit[] }>(
      `/api/search?${sp.toString()}`,
    );
  },

  getAnalytics: () => request<AnalyticsData>('/api/analytics'),

  getTopology: (params?: { filter?: string; protocol?: string; anomaly?: boolean; maxNodes?: number }) => {
    const sp = new URLSearchParams();
    if (params?.filter) sp.set('filter', params.filter);
    if (params?.protocol) sp.set('protocol', params.protocol);
    if (params?.anomaly) sp.set('anomaly', '1');
    if (params?.maxNodes) sp.set('maxNodes', String(params.maxNodes));
    const q = sp.toString();
    return request<TopologyData>(q ? `/api/topology?${q}` : '/api/topology');
  },

  getIPInfo: (ip: string, signal?: AbortSignal) => {
    const sp = new URLSearchParams({ ip });
    return request<IPInfo>(`/api/ipinfo?${sp.toString()}`, { signal });
  },

  exportUrl: (params: ExportParams) => {
    const format = params.format ?? 'pcapng';
    const sp = new URLSearchParams();
    if (params.filter) sp.set('filter', params.filter);
    if (params.session) sp.set('session', String(params.session));
    if (params.protocol) sp.set('protocol', params.protocol);
    if (params.anomaly) sp.set('anomaly', '1');
    if (params.marked) sp.set('marked', '1');
    if (params.filename) sp.set('filename', params.filename);
    sp.set('format', format);
    const endpoint = format === 'pcap' ? '/api/export.pcap' : '/api/export.pcapng';
    return `${endpoint}?${sp.toString()}`;
  },

  saveExportLocal: (params: ExportParams) =>
    request<{
      supported: boolean;
      cancelled?: boolean;
      path?: string;
      name?: string;
      format?: 'pcapng' | 'pcap';
      packets?: number;
      bytes?: number;
      status?: EngineStatus;
    }>('/api/export/save', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filter: params.filter || '',
        session: params.session || 0,
        protocol: params.protocol || '',
        anomaly: Boolean(params.anomaly),
        marked: Boolean(params.marked),
        filename: params.filename || '',
        format: params.format ?? 'pcapng',
        path: params.path || '',
        updateSource: Boolean(params.updateSource),
      }),
    }),
};

export function buildExportPrefix(
  sourceName?: string,
  sourceKind?: string,
  filteredOnly = false,
  k8sTarget?: K8sTargetStatus,
): string {
  const raw = (sourceName || '').trim();
  const sanitizeSeg = (v?: string) =>
    (v || '')
      .trim()
      .replace(/[^a-zA-Z0-9._-]+/g, '_')
      .replace(/^_+|_+$/g, '');
  let base = 'wiremora';

  if (sourceKind === 'k8s' || /^k8s:\s*/i.test(raw)) {
    let pod = sanitizeSeg(k8sTarget?.pod);
    if (!pod) {
      const stripped = raw
        .replace(/^k8s:\s*/i, '')
        .replace(/\s*\([^)]*\)\s*$/, '')
        .trim();
      const parts = stripped.split('/');
      pod = sanitizeSeg(parts[parts.length - 1]);
    }
    base = pod ? `wiremora-k8s-${pod}` : 'wiremora-k8s';
  } else if (sourceKind === 'live' || /^live:\s*/i.test(raw)) {
    const iface = raw
      .replace(/^live:\s*/i, '')
      .replace(/[^a-zA-Z0-9._-]+/g, '_')
      .replace(/^_+|_+$/g, '');
    base = iface ? `wiremora-live-${iface}` : 'wiremora-live';
  } else if (sourceKind === 'stdin' || raw.toLowerCase() === 'stdin stream') {
    base = 'wiremora-stdin';
  } else if (raw && raw.toLowerCase() !== 'empty') {
    let stem = raw.replace(/\.(pcapng|pcap|cap)$/i, '');
    // Strip trailing auto-generated timestamp(s) and -filtered suffixes so re-saving
    // an already-saved file never stacks timestamps onto the filename.
    let prev = '';
    while (stem !== prev) {
      prev = stem;
      stem = stem.replace(/-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$/, '');
      stem = stem.replace(/-filtered$/i, '');
    }
    stem = stem.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^[_-]+|[_-]+$/g, '');
    base = stem || 'wiremora';
  }

  return filteredOnly ? `${base}-filtered` : base;
}

export function defaultSaveFilename(prefix = 'wiremora', ext: 'pcapng' | 'pcap' = 'pcapng'): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}-${pad(d.getMinutes())}-${pad(d.getSeconds())}`;
  return `${prefix}-${date}_${time}.${ext}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatMs(ms: number): string {
  if (!Number.isFinite(ms)) return '0.000ms';
  if (Math.abs(ms) < 1000) return `${ms.toFixed(3)}ms`;
  return `${ms.toLocaleString('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 })}ms`;
}

export function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso || '—';
  const pad = (n: number, len = 2) => String(n).padStart(len, '0');
  const y = d.getFullYear();
  const m = pad(d.getMonth() + 1);
  const day = pad(d.getDate());
  const hh = pad(d.getHours());
  const mm = pad(d.getMinutes());
  const ss = pad(d.getSeconds());
  const ms = pad(d.getMilliseconds(), 3);
  return `${y}-${m}-${day} ${hh}:${mm}:${ss}.${ms}`;
}

export const PROTOCOL_FILTER_PRESETS = ['HTTP', 'TLS', 'DNS', 'TCP', 'UDP', 'ICMP'] as const;

export function protocolColor(proto: string): string {
  switch (proto.toUpperCase()) {
    case 'HTTP':
      return '#34d399';
    case 'TLS':
    case 'HTTPS':
      return '#38bdf8';
    case 'WS':
      return '#a78bfa';
    case 'DNS':
      return '#fbbf24';
    case 'TCP':
      return '#60a5fa';
    case 'UDP':
      return '#22d3ee';
    case 'ICMP':
    case 'ICMPV6':
      return '#84cc16';
    case 'ARP':
      return '#fb923c';
    case 'SYSLOG':
      return '#2dd4bf';
    case 'SSH':
      return '#c084fc';
    default:
      return '#94a3b8';
  }
}

export function phaseBadgeClass(phase?: string): string {
  switch (phase) {
    case 'HANDSHAKE':
      return 'badge-cyan';
    case 'ESTABLISHED':
      return 'badge-emerald';
    case 'CLOSING':
    case 'CLOSED':
      return 'badge-slate';
    case 'RESET':
      return 'badge-red';
    case 'RETRANS':
      return 'badge-orange';
    case 'REQ':
      return 'badge-blue';
    case 'RES':
      return 'badge-violet';
    case 'DATA':
      return 'badge-indigo';
    default:
      return 'badge-muted';
  }
}

export function stateBadgeClass(state: string): string {
  switch (state) {
    case 'ESTABLISHED':
    case 'ACTIVE':
      return 'badge-emerald';
    case 'CLOSED':
    case 'COMPLETE':
      return 'badge-slate';
    case 'RESET':
      return 'badge-red';
    case 'SYN_SENT':
    case 'SYN_RCVD':
    case 'QUERY':
      return 'badge-cyan';
    case 'CLOSING':
      return 'badge-amber';
    default:
      return 'badge-muted';
  }
}

export function relationBadgeInfo(
  relationType?: string,
  selectedId?: number | null,
  lang: 'en' | 'ko' = 'en',
): { label: string; tooltip: string } {
  const ref = selectedId ? `#${selectedId}` : lang === 'ko' ? '선택 패킷' : 'selected';
  if (lang === 'en') {
    switch (relationType) {
      case 'HTTP_REQ':
        return { label: `HTTP Req of ${ref}`, tooltip: `HTTP request paired with response ${ref}` };
      case 'HTTP_RES':
        return { label: `HTTP Res of ${ref}`, tooltip: `HTTP response paired with request ${ref}` };
      case 'DNS_QUERY':
        return { label: `DNS Query of ${ref}`, tooltip: `DNS query paired with answer ${ref}` };
      case 'DNS_ANSWER':
        return { label: `DNS Answer of ${ref}`, tooltip: `DNS answer paired with query ${ref}` };
      case 'ICMP_REQ':
        return { label: `Ping Req of ${ref}`, tooltip: `ICMP Echo request paired with reply ${ref}` };
      case 'ICMP_REPLY':
        return { label: `Ping Reply of ${ref}`, tooltip: `ICMP Echo reply paired with request ${ref}` };
      case 'ARP_REQ':
        return { label: `ARP Req of ${ref}`, tooltip: `ARP request paired with reply ${ref}` };
      case 'ARP_REPLY':
        return { label: `ARP Reply of ${ref}`, tooltip: `ARP reply paired with request ${ref}` };
      case 'RETRANS_OF':
        return { label: `Original of ${ref}`, tooltip: `Original segment retransmitted by ${ref}` };
      default:
        return { label: `Paired with ${ref}`, tooltip: `Packet directly paired with ${ref}` };
    }
  }
  switch (relationType) {
    case 'HTTP_REQ':
      return {
        label: `${ref}의 HTTP 요청`,
        tooltip: `선택한 HTTP 응답(${ref})에 대응하는 요청 패킷입니다`,
      };
    case 'HTTP_RES':
      return {
        label: `${ref}의 HTTP 응답`,
        tooltip: `선택한 HTTP 요청(${ref})에 대한 응답 패킷입니다`,
      };
    case 'DNS_QUERY':
      return {
        label: `${ref}의 DNS 질의`,
        tooltip: `선택한 DNS 응답(${ref})에 대응하는 질의 패킷입니다`,
      };
    case 'DNS_ANSWER':
      return {
        label: `${ref}의 DNS 응답`,
        tooltip: `선택한 DNS 질의(${ref})에 대한 응답 패킷입니다`,
      };
    case 'ICMP_REQ':
      return {
        label: `${ref}의 Ping 요청`,
        tooltip: `선택한 ICMP 응답(${ref})에 대응하는 Echo 요청입니다`,
      };
    case 'ICMP_REPLY':
      return {
        label: `${ref}의 Ping 응답`,
        tooltip: `선택한 ICMP 요청(${ref})에 대한 Echo 응답입니다`,
      };
    case 'ARP_REQ':
      return {
        label: `${ref}의 ARP 요청`,
        tooltip: `선택한 ARP 응답(${ref})에 대응하는 요청입니다`,
      };
    case 'ARP_REPLY':
      return {
        label: `${ref}의 ARP 응답`,
        tooltip: `선택한 ARP 요청(${ref})에 대한 응답입니다`,
      };
    case 'RETRANS_OF':
      return {
        label: `${ref}의 원본 패킷`,
        tooltip: `선택한 TCP 재전송 패킷(${ref})의 최초 전송 원본입니다`,
      };
    default:
      return {
        label: `${ref}의 대응 패킷`,
        tooltip: `선택한 패킷(${ref})과 1:1로 대응되는 패킷입니다`,
      };
  }
}

/**
 * Fast client-side check for globally routable public IPv4/IPv6 addresses.
 * Used to skip network calls completely for private/local/multicast endpoints.
 */
export function isPublicIP(raw?: string | null): boolean {
  if (!raw) return false;
  const ip = raw.trim();
  if (!ip) return false;

  // IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
    const [a, b, c] = parts;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // Link-local
    if (a === 172 && b >= 16 && b <= 31) return false; // Private
    if (a === 192 && b === 168) return false; // Private
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false; // Multicast & Reserved
    return true;
  }

  // IPv6
  if (ip.includes(':')) {
    const low = ip.toLowerCase();
    if (low === '::' || low === '::1') return false;
    if (low.startsWith('fe80:') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb')) return false;
    if (low.startsWith('fc') || low.startsWith('fd')) return false; // ULA
    if (low.startsWith('ff')) return false; // Multicast
    if (low.startsWith('2001:db8:') || low.startsWith('2001:0db8:')) return false;
    if (low.startsWith('::ffff:')) {
      return isPublicIP(low.slice(7));
    }
    return true;
  }

  return false;
}

/** Converts an ISO 3166-1 alpha-2 country code (e.g. "KR", "US") to its regional indicator flag emoji. */
export function countryCodeToFlag(code?: string): string {
  if (!code || !/^[a-zA-Z]{2}$/.test(code)) return '';
  const up = code.toUpperCase();
  return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65);
}

/** Builds a concise single-line tooltip summary for an IPInfo record. */
export function formatIPInfoTooltip(info: IPInfo): string {
  const lines: string[] = [];
  if (info.org) lines.push(`Org: ${info.org}`);
  if (info.country) lines.push(`Country: ${info.country}`);
  if (info.netName) lines.push(`Network: ${info.netName}`);
  if (info.cidr) lines.push(`CIDR: ${info.cidr}`);
  if (info.rir) lines.push(`Registry: ${info.rir}`);
  return lines.join('\n');
}
