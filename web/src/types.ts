export interface Field {
  name: string;
  value: string;
  offset: number;
  length: number;
  children?: Field[];
}

export interface Layer {
  name: string;
  summary: string;
  offset: number;
  length: number;
  fields: Field[];
}

export interface PacketSummary {
  id: number;
  timestamp: string;
  relTimeSec: number;
  deltaMs: number;
  length: number;
  srcIp: string;
  dstIp: string;
  srcPort?: number;
  dstPort?: number;
  transport?: string;
  protocol: string;
  info: string;
  sessionId?: number;
  sessionColor?: string;
  direction?: 'c2s' | 's2c' | string;
  sessionPhase?: string;
  relatedPacket?: number;
  relationType?: string;
  marked?: boolean;
  markNote?: string;
  anomalies?: string[];
  tcpFlags?: string;
  payloadLen: number;
}

export interface PacketDetail {
  id: number;
  timestamp: string;
  relTimeSec: number;
  deltaMs: number;
  captureLen: number;
  originalLen: number;
  linkType: number;
  srcIp: string;
  dstIp: string;
  srcPort?: number;
  dstPort?: number;
  srcMac?: string;
  dstMac?: string;
  transport?: string;
  protocol: string;
  info: string;
  sessionId?: number;
  sessionColor?: string;
  direction?: string;
  sessionPhase?: string;
  relatedPacket?: number;
  relationType?: string;
  marked?: boolean;
  markNote?: string;
  anomalies?: string[];
  payloadOffset: number;
  payloadLen: number;
  payloadText?: string;
  layers: Layer[];
  rawBytes: number[];
  sessionState?: string;
  sessionHost?: string;
  sessionPackets?: number;
  nextInSession?: number;
  prevInSession?: number;
  tcp?: {
    srcPort: number;
    dstPort: number;
    seq: number;
    ack: number;
    relSeq: number;
    relAck: number;
    flags: number;
    flagStr: string;
    window: number;
    payloadLen: number;
    isRetrans?: boolean;
  };
  http?: {
    isRequest: boolean;
    method?: string;
    uri?: string;
    version?: string;
    statusCode?: number;
    statusText?: string;
    host?: string;
    contentType?: string;
    contentEncoding?: string;
    transferEncoding?: string;
    headers?: Record<string, string>;
    bodyOffset?: number;
    bodyPreview?: string;
    bodyDecoded?: boolean;
    decodedBodyLen?: number;
  };
  dns?: {
    txId: number;
    isResponse: boolean;
    rcode: number;
    rcodeName: string;
    questions?: string[];
    answers?: string[];
  };
  tls?: {
    recordType: string;
    version: string;
    handshakeType?: string;
    sni?: string;
    cipherSuite?: string;
  };
}

export interface SessionInfo {
  id: number;
  key: string;
  color: string;
  transport: string;
  protocol: string;
  clientIp: string;
  clientPort?: number;
  serverIp: string;
  serverPort?: number;
  hostName?: string;
  state: string;
  startTime: string;
  endTime: string;
  durationMs: number;
  handshakeMs?: number;
  packetCount: number;
  bytesTotal: number;
  bytesC2S: number;
  bytesS2C: number;
  retransCount: number;
  anomalyCount: number;
  anomalies?: string[];
}

export interface TimelineEvent {
  packetId: number;
  timestamp: string;
  relTimeSec: number;
  sessionElapsedMs: number;
  deltaMs: number;
  direction: 'c2s' | 's2c' | string;
  protocol: string;
  phase: string;
  tcpFlags?: string;
  length: number;
  payloadLen: number;
  info: string;
  anomalies?: string[];
  relatedPacket?: number;
  marked?: boolean;
  markNote?: string;
}

export interface StreamChunk {
  packetId: number;
  packetIds?: number[];
  timestamp: string;
  relSec: number;
  direction: 'c2s' | 's2c' | string;
  protocol: string;
  summary: string;
  text: string;
  rawText?: string;
  hex: string;
  size: number;
  decoded?: boolean;
  encoding?: string;
  decodedSize?: number;
}

export interface SessionDetail extends SessionInfo {
  totalEvents: number;
  eventOffset: number;
  events: TimelineEvent[];
  totalChunks: number;
  chunkOffset: number;
  chunks: StreamChunk[];
}

export interface SearchSpan {
  offset: number;
  length: number;
}

export interface SearchHit {
  packetId: number;
  sessionId?: number;
  sessionColor?: string;
  protocol: string;
  srcIp: string;
  dstIp: string;
  info: string;
  marked?: boolean;
  markNote?: string;
  location: string;
  matchCount: number;
  snippet: string;
  spans?: SearchSpan[];
}

export interface K8sTargetStatus {
  context?: string;
  namespace?: string;
  pod?: string;
  container?: string;
  interface?: string;
  debugContainer?: string;
}

export interface K8sContextInfo {
  name: string;
  cluster: string;
  user?: string;
  namespace: string;
  server?: string;
  current: boolean;
}

export interface K8sContextsResult {
  available: boolean;
  currentContext?: string;
  kubeconfig?: string;
  contexts: K8sContextInfo[];
  error?: string;
}

export interface K8sNamespaceInfo {
  name: string;
  status?: string;
}

export interface K8sNamespacesResult {
  context: string;
  defaultNamespace: string;
  namespaces: K8sNamespaceInfo[];
  forbidden?: boolean;
  error?: string;
}

export interface K8sContainerInfo {
  name: string;
  image?: string;
  ready: boolean;
  state?: string;
}

export interface K8sPodInfo {
  name: string;
  namespace: string;
  phase: string;
  ready: string;
  podIp?: string;
  nodeName?: string;
  containers: K8sContainerInfo[];
  hasDebugContainer?: boolean;
}

export interface K8sCaptureOptions {
  context?: string;
  namespace: string;
  pod: string;
  container?: string;
  interface?: string;
  debugImage?: string;
  privileged?: boolean;
}

export interface EngineStatus {
  sourceName: string;
  sourceKind: 'empty' | 'file' | 'live' | 'k8s' | 'stdin' | string;
  sourcePath?: string;
  packetCount: number;
  sessionCount: number;
  markedCount: number;
  markedIds?: number[];
  totalBytes: number;
  maxPackets?: number;
  truncated?: boolean;
  live: {
    running: boolean;
    kind?: 'local' | 'k8s' | string;
    phase?: 'preparing' | 'capturing' | string;
    message?: string;
    interface?: string;
    bpf?: string;
    backend?: string;
    lastError?: string;
    k8s?: K8sTargetStatus;
  };
  tshark: {
    available: boolean;
    path?: string;
    version?: string;
  };
}

export interface InterfaceInfo {
  name: string;
  addresses?: string[];
  flags: string;
  up: boolean;
  loopback: boolean;
}

export interface AnalyticsData {
  totalPackets: number;
  totalBytes: number;
  totalSessions: number;
  durationSec: number;
  protocols: { name: string; count: number; bytes?: number }[];
  sessionStates: { name: string; count: number }[];
  anomalies: { name: string; count: number }[];
  topTalkers: { ip: string; packets: number; bytes: number }[];
  timeline: { relSec: number; endRelSec?: number; timestamp?: string; packets: number; bytes: number; anomalies: number }[];
}

export interface TopologyNode {
  id: string;
  label: string;
  ip: string;
  hostnames?: string[];
  scope: 'private' | 'public' | 'loopback' | 'multicast' | 'linklocal' | 'other' | string;
  role: 'client' | 'server' | 'dns' | 'gateway' | 'peer' | string;
  packetsIn: number;
  packetsOut: number;
  bytesIn: number;
  bytesOut: number;
  sessionCount: number;
  anomalyCount: number;
  protocols: string[];
  topPorts?: number[];
  degree: number;
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  packets: number;
  bytes: number;
  packetsS2T: number;
  packetsT2S: number;
  bytesS2T: number;
  bytesT2S: number;
  protocols: string[];
  primaryProto: string;
  ports?: number[];
  sessionIds?: number[];
  sessionCount: number;
  anomalyCount: number;
  anomalies?: string[];
}

export interface TopologyData {
  totalPackets: number;
  totalBytes: number;
  totalNodes: number;
  totalEdges: number;
  truncated?: boolean;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  protocols: string[];
}

export interface IPInfo {
  ip: string;
  public: boolean;
  found: boolean;
  country?: string;
  org?: string;
  netName?: string;
  cidr?: string;
  rir?: string;
  handle?: string;
  source?: string;
  cached?: boolean;
  error?: string;
}

export type ActiveTab = 'packets' | 'sessions' | 'topology' | 'search' | 'analytics';

export type SearchMode = 'text' | 'regex' | 'hex';

export interface SearchHistoryItem {
  query: string;
  mode: SearchMode;
  caseSensitive: boolean;
  scope: 'all' | 'payload';
  timestamp: number;
}

export interface SearchState {
  query: string;
  mode: SearchMode;
  caseSensitive: boolean;
  scope: 'all' | 'payload';
  hits: SearchHit[];
  searchedQuery: string;
  searchedMode: SearchMode;
  loading: boolean;
  error: string;
}
