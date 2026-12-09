import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronUp, Layers, UploadCloud } from 'lucide-react';
import { api, protocolColor } from './api';
import { useI18n } from './i18n';
import { AnalyticsView } from './components/AnalyticsView';
import { FilterBar, type FilterDynamicHints } from './components/FilterBar';
import { FollowStreamModal } from './components/FollowStreamModal';
import { HexPayloadView } from './components/HexPayloadView';
import { PACKET_SCROLL_KEY, PacketTable } from './components/PacketTable';
import { ProtocolTree } from './components/ProtocolTree';
import { SearchView } from './components/SearchView';
import { SessionsView } from './components/SessionsView';
import { TopBar } from './components/TopBar';
import type {
  ActiveTab,
  AnalyticsData,
  EngineStatus,
  PacketDetail,
  PacketSummary,
  SearchSpan,
  SearchState,
  SessionInfo,
} from './types';

const INITIAL_SEARCH_STATE: SearchState = {
  query: '',
  mode: 'text',
  caseSensitive: false,
  scope: 'all',
  hits: [],
  searchedQuery: '',
  searchedMode: 'text',
  loading: false,
  error: '',
};

const VIEW_STATE_KEY = 'wireremora.viewState.v1';

interface PersistedViewState {
  activeTab?: ActiveTab;
  selectedPacketId?: number | null;
  selectedSessionId?: number | null;
  filterExpr?: string;
  protocolFilter?: string;
  anomalyOnly?: boolean;
  markedOnly?: boolean;
  sessionFilter?: number | null;
  searchQuery?: string;
  searchMode?: 'text' | 'regex' | 'hex';
  searchCaseSensitive?: boolean;
  searchScope?: 'all' | 'payload';
  searchedQuery?: string;
  searchedMode?: 'text' | 'regex' | 'hex';
}

function isValidTab(v: unknown): v is ActiveTab {
  return v === 'packets' || v === 'sessions' || v === 'search' || v === 'analytics';
}

function loadViewState(): PersistedViewState {
  try {
    const raw = sessionStorage.getItem(VIEW_STATE_KEY);
    const parsed: PersistedViewState = raw ? JSON.parse(raw) : {};
    const hash = window.location.hash.replace(/^#/, '');
    const [hashTab, hashId] = hash.split('/');
    if (isValidTab(hashTab)) {
      parsed.activeTab = hashTab;
      if (hashTab === 'sessions' && hashId) {
        const sid = Number(hashId);
        if (Number.isInteger(sid) && sid > 0) {
          parsed.selectedSessionId = sid;
        }
      } else if (hashTab === 'packets' && hashId) {
        const pid = Number(hashId);
        if (Number.isInteger(pid) && pid > 0) {
          parsed.selectedPacketId = pid;
        }
      }
    }
    return parsed;
  } catch {
    return {};
  }
}

export const App: React.FC = () => {
  const { t } = useI18n();
  const initialView = useMemo(() => loadViewState(), []);

  const [activeTab, setActiveTab] = useState<ActiveTab>(
    isValidTab(initialView.activeTab) ? initialView.activeTab : 'packets',
  );
  const [status, setStatus] = useState<EngineStatus | null>(null);

  // Packet list & filters
  const [packets, setPackets] = useState<PacketSummary[]>([]);
  const [matchedCount, setMatchedCount] = useState(0);
  const [totalCount, setTotalCount] = useState(0);
  const [filterExpr, setFilterExpr] = useState(initialView.filterExpr || '');
  const [protocolFilter, setProtocolFilter] = useState(initialView.protocolFilter || '');
  const [anomalyOnly, setAnomalyOnly] = useState(Boolean(initialView.anomalyOnly));
  const [markedOnly, setMarkedOnly] = useState(Boolean(initialView.markedOnly));
  const [sessionFilter, setSessionFilter] = useState<number | null>(initialView.sessionFilter ?? null);
  const [filterError, setFilterError] = useState('');

  // Selected packet & highlights
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(initialView.selectedPacketId ?? null);
  const [pendingScrollId, setPendingScrollId] = useState<number | null>(null);
  const [packetDetail, setPacketDetail] = useState<PacketDetail | null>(null);
  const [highlightRange, setHighlightRange] = useState<{ offset: number; length: number } | null>(null);
  const [searchSpans, setSearchSpans] = useState<SearchSpan[]>([]);
  const [searchHighlightQuery, setSearchHighlightQuery] = useState('');

  // Lifted message search state (persists across tab switches & browser refresh!)
  const [searchState, setSearchState] = useState<SearchState>(() => ({
    ...INITIAL_SEARCH_STATE,
    query: initialView.searchQuery || '',
    mode: initialView.searchMode || 'text',
    caseSensitive: Boolean(initialView.searchCaseSensitive),
    scope: initialView.searchScope || 'all',
    searchedQuery: initialView.searchedQuery || '',
    searchedMode: initialView.searchedMode || 'text',
  }));

  // Sessions & Analytics
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(initialView.selectedSessionId ?? null);
  const [followSessionId, setFollowSessionId] = useState<number | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsData | null>(null);

  // Signals to trigger TopBar modals/file picker from empty state
  const [liveModalSignal, setLiveModalSignal] = useState(0);
  const [filePickerSignal, setFilePickerSignal] = useState(0);

  // Theme state (persisted in localStorage, defaults to system preference)
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('wireremora.theme');
    if (saved === 'light' || saved === 'dark') return saved;
    if (window.matchMedia?.('(prefers-color-scheme: light)').matches) return 'light';
    return 'dark';
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('wireremora.theme', theme);
    } catch {
      // ignore
    }
  }, [theme]);

  // Bottom inspector pane resize & minimize state (persisted in localStorage)
  const [inspectorHeight, setInspectorHeight] = useState<number>(() => {
    const saved = Number(localStorage.getItem('wireremora.inspectorHeight'));
    return Number.isFinite(saved) && saved >= 140 && saved <= 900 ? saved : 300;
  });
  const [inspectorMinimized, setInspectorMinimized] = useState<boolean>(() => {
    return localStorage.getItem('wireremora.inspectorMinimized') === '1';
  });
  const [inspectorSplitPct, setInspectorSplitPct] = useState<number>(() => {
    const saved = Number(localStorage.getItem('wireremora.inspectorSplitPct'));
    return Number.isFinite(saved) && saved >= 20 && saved <= 80 ? saved : 46;
  });
  const [resizingAxis, setResizingAxis] = useState<'v' | 'h' | null>(null);
  const workspaceRef = useRef<HTMLDivElement>(null);
  const inspectorRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      localStorage.setItem('wireremora.inspectorHeight', String(Math.round(inspectorHeight)));
    } catch {
      // ignore
    }
  }, [inspectorHeight]);

  useEffect(() => {
    try {
      localStorage.setItem('wireremora.inspectorMinimized', inspectorMinimized ? '1' : '0');
    } catch {
      // ignore
    }
  }, [inspectorMinimized]);

  useEffect(() => {
    try {
      localStorage.setItem('wireremora.inspectorSplitPct', String(Math.round(inspectorSplitPct)));
    } catch {
      // ignore
    }
  }, [inspectorSplitPct]);

  const startVerticalResize = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeight = inspectorHeight;
    const maxHeight = Math.max(200, (workspaceRef.current?.clientHeight ?? 700) - 140);
    setResizingAxis('v');

    const onMove = (ev: PointerEvent) => {
      const dy = startY - ev.clientY;
      const next = Math.min(maxHeight, Math.max(130, startHeight + dy));
      setInspectorHeight(next);
    };
    const onUp = () => {
      setResizingAxis(null);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const startHorizontalResize = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const rect = inspectorRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return;
    setResizingAxis('h');

    const onMove = (ev: PointerEvent) => {
      const pct = ((ev.clientX - rect.left) / rect.width) * 100;
      setInspectorSplitPct(Math.min(78, Math.max(22, pct)));
    };
    const onUp = () => {
      setResizingAxis(null);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  // Drag & drop upload state & toast
  const [dragging, setDragging] = useState(false);
  const [toast, setToast] = useState('');

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 3200);
  }, []);

  const packetReqSeqRef = useRef(0);

  const refreshPackets = useCallback(async () => {
    const seq = ++packetReqSeqRef.current;
    try {
      const res = await api.getPackets({
        filter: filterExpr,
        session: sessionFilter,
        protocol: protocolFilter,
        anomaly: anomalyOnly,
        marked: markedOnly,
        limit: 5000,
      });
      if (seq !== packetReqSeqRef.current) return;
      setPackets(res.packets || []);
      setMatchedCount(res.matched);
      setTotalCount(res.total);
      setFilterError('');
    } catch (e) {
      if (seq !== packetReqSeqRef.current) return;
      setFilterError(e instanceof Error ? e.message : t('toast.unknownError'));
    }
  }, [filterExpr, sessionFilter, protocolFilter, anomalyOnly, markedOnly]);

  const refreshAll = useCallback(async () => {
    try {
      const [st, sess, ana] = await Promise.all([
        api.getStatus(),
        api.getSessions(),
        api.getAnalytics(),
      ]);
      setStatus(st);
      setSessions(sess);
      setAnalytics(ana);
    } catch {
      // ignore transient errors
    }
    await refreshPackets();
  }, [refreshPackets]);

  // Dynamic autocomplete hints derived from current sessions & analytics
  const dynamicHints = useMemo<FilterDynamicHints>(() => {
    const ipSet = new Set<string>();
    const portSet = new Set<number>();
    const hostSet = new Set<string>();
    const sessionIds: number[] = [];

    for (const t of analytics?.topTalkers || []) {
      if (t.ip) ipSet.add(t.ip);
    }
    for (const s of sessions) {
      sessionIds.push(s.id);
      if (s.clientIp) ipSet.add(s.clientIp);
      if (s.serverIp) ipSet.add(s.serverIp);
      if (s.serverPort) portSet.add(s.serverPort);
      if (s.clientPort) portSet.add(s.clientPort);
      if (s.hostName) hostSet.add(s.hostName);
    }

    return {
      ips: Array.from(ipSet).slice(0, 20),
      ports: Array.from(portSet)
        .sort((a, b) => a - b)
        .slice(0, 20),
      hosts: Array.from(hostSet).slice(0, 20),
      sessionIds,
    };
  }, [sessions, analytics]);

  // Always point to the latest refreshAll so the single persistent SSE connection never tears down on filter changes
  const refreshAllRef = useRef(refreshAll);
  refreshAllRef.current = refreshAll;

  // Persist view state (tab, selected packet/session, filters, search query) across browser refreshes
  useEffect(() => {
    try {
      const payload: PersistedViewState = {
        activeTab,
        selectedPacketId,
        selectedSessionId,
        filterExpr,
        protocolFilter,
        anomalyOnly,
        markedOnly,
        sessionFilter,
        searchQuery: searchState.query,
        searchMode: searchState.mode,
        searchCaseSensitive: searchState.caseSensitive,
        searchScope: searchState.scope,
        searchedQuery: searchState.searchedQuery,
        searchedMode: searchState.searchedMode,
      };
      sessionStorage.setItem(VIEW_STATE_KEY, JSON.stringify(payload));
      const targetHash =
        activeTab === 'sessions' && selectedSessionId
          ? `#sessions/${selectedSessionId}`
          : `#${activeTab}`;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, '', targetHash);
      }
      if (activeTab === 'sessions' && selectedSessionId) {
        document.title = `#S${selectedSessionId} — WireRemora`;
      } else {
        document.title = 'WireRemora — Web Packet & Session Analyzer';
      }
    } catch {
      // ignore storage errors
    }
  }, [
    activeTab,
    selectedPacketId,
    selectedSessionId,
    filterExpr,
    protocolFilter,
    anomalyOnly,
    markedOnly,
    sessionFilter,
    searchState.query,
    searchState.mode,
    searchState.caseSensitive,
    searchState.scope,
    searchState.searchedQuery,
    searchState.searchedMode,
  ]);

  // Initial load once on mount (+ restore active search hits if page was refreshed on a searched query)
  useEffect(() => {
    refreshAllRef.current();
    if (initialView.searchedQuery) {
      const q = initialView.searchedQuery;
      const mode = initialView.searchedMode || 'text';
      const caseSensitive = Boolean(initialView.searchCaseSensitive);
      const scope = initialView.searchScope || 'all';
      api
        .search({ q, mode, caseSensitive, scope })
        .then((res) => {
          setSearchState((prev) => ({
            ...prev,
            hits: res.hits || [],
          }));
        })
        .catch(() => {
          // ignore
        });
    }
  }, [initialView]);

  // Re-query packets whenever filters change
  useEffect(() => {
    refreshPackets();
  }, [refreshPackets]);

  // Load selected packet detail
  useEffect(() => {
    if (!selectedPacketId) {
      setPacketDetail(null);
      return;
    }
    let cancelled = false;
    api
      .getPacketDetail(selectedPacketId)
      .then((det) => {
        if (!cancelled) setPacketDetail(det);
      })
      .catch(() => {
        if (!cancelled) setPacketDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedPacketId]);

  // Real-time SSE live event subscription (single persistent connection)
  const refreshTimerRef = useRef<number | null>(null);
  const scheduleRefresh = useCallback(() => {
    if (refreshTimerRef.current !== null) return;
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = null;
      refreshAllRef.current();
    }, 280);
  }, []);

  useEffect(() => {
    const es = new EventSource('/api/events');
    es.addEventListener('status', (ev) => {
      try {
        setStatus(JSON.parse((ev as MessageEvent).data));
      } catch {
        // ignore
      }
    });
    es.addEventListener('packets', () => {
      scheduleRefresh();
    });
    es.addEventListener('reset', () => {
      setSelectedPacketId(null);
      setSelectedSessionId(null);
      setPacketDetail(null);
      setSearchSpans([]);
      setSearchHighlightQuery('');
      setMarkedOnly(false);
      try {
        sessionStorage.removeItem(PACKET_SCROLL_KEY);
      } catch {
        // ignore
      }
      // Reset search results only when the underlying capture itself is cleared/replaced
      setSearchState((prev) => ({
        ...prev,
        hits: [],
        searchedQuery: '',
        error: '',
      }));
      refreshAllRef.current();
    });
    return () => {
      es.close();
      if (refreshTimerRef.current !== null) {
        clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = null;
      }
    };
  }, [scheduleRefresh]);

  const handleUpdateMark = useCallback(
    async (id: number, marked?: boolean, note?: string) => {
      try {
        const res = await api.setPacketMark(id, { marked, note });
        setStatus(res.status);
        setPackets((prev) =>
          prev.map((p) =>
            p.id === id ? { ...p, marked: res.packet.marked, markNote: res.packet.markNote } : p,
          ),
        );
        setPacketDetail((prev) =>
          prev && prev.id === id
            ? { ...prev, marked: res.packet.marked, markNote: res.packet.markNote }
            : prev,
        );
        setSearchState((prev) => ({
          ...prev,
          hits: prev.hits.map((h) =>
            h.packetId === id ? { ...h, marked: res.packet.marked, markNote: res.packet.markNote } : h,
          ),
        }));
        if (markedOnly && !res.packet.marked) {
          refreshPackets();
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : t('toast.markFailed'));
      }
    },
    [markedOnly, refreshPackets, showToast, t],
  );

  // Keyboard navigation (ArrowUp/ArrowDown) and marker shortcut (M) in Packets tab
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (activeTab !== 'packets') return;
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;

      if ((e.key === 'm' || e.key === 'M') && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (selectedPacketId) {
          e.preventDefault();
          handleUpdateMark(selectedPacketId);
        }
        return;
      }

      if (packets.length === 0) return;

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const curIdx = packets.findIndex((p) => p.id === selectedPacketId);
        if (e.key === 'ArrowDown') {
          const next = curIdx < 0 ? 0 : Math.min(packets.length - 1, curIdx + 1);
          setSelectedPacketId(packets[next].id);
        } else {
          const prev = curIdx <= 0 ? 0 : curIdx - 1;
          setSelectedPacketId(packets[prev].id);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeTab, packets, selectedPacketId, handleUpdateMark]);

  const handleUploadFile = async (file: File) => {
    try {
      const res = await api.uploadFile(file);
      showToast(t('toast.fileLoaded', { name: res.name, count: res.loaded.toLocaleString() }));
      setActiveTab('packets');
      setSessionFilter(null);
      setFilterExpr('');
      setProtocolFilter('');
      setAnomalyOnly(false);
      setMarkedOnly(false);
      await refreshAll();
      if (res.loaded > 0) {
        setSelectedPacketId(1);
        setPendingScrollId(1);
      }
    } catch (e) {
      showToast(t('toast.fileError', { err: e instanceof Error ? e.message : t('toast.unknownError') }));
    }
  };

  const handleJumpToPacket = (packetId: number, spans: SearchSpan[] = [], hlQuery = '') => {
    const hasFilters = Boolean(filterExpr || protocolFilter || anomalyOnly || markedOnly || sessionFilter);
    const currentlyVisible = packets.some((p) => p.id === packetId);
    if (hasFilters && !currentlyVisible) {
      setFilterExpr('');
      setProtocolFilter('');
      setAnomalyOnly(false);
      setMarkedOnly(false);
      setSessionFilter(null);
      showToast(t('toast.filterClearedForJump', { id: packetId }));
    }
    setActiveTab('packets');
    setSelectedPacketId(packetId);
    setPendingScrollId(packetId);
    setSearchSpans(spans);
    setSearchHighlightQuery(hlQuery);
  };

  const handleStepMark = (dir: 'prev' | 'next') => {
    const ids = status?.markedIds || [];
    if (ids.length === 0) return;
    if (!selectedPacketId) {
      handleJumpToPacket(dir === 'next' ? ids[0] : ids[ids.length - 1]);
      return;
    }
    if (dir === 'next') {
      const next = ids.find((id) => id > selectedPacketId) ?? ids[0];
      handleJumpToPacket(next);
    } else {
      const prev = [...ids].reverse().find((id) => id < selectedPacketId) ?? ids[ids.length - 1];
      handleJumpToPacket(prev);
    }
  };

  const handleOpenSessionFlow = (sessionId: number) => {
    setSelectedSessionId(sessionId);
    setActiveTab('sessions');
  };

  const handleFilterBySession = (sessionId: number) => {
    setSessionFilter(sessionId);
    setActiveTab('packets');
  };

  const handleApplyFilterFromAnalytics = (expr: string) => {
    setFilterExpr(expr);
    setSessionFilter(null);
    setProtocolFilter('');
    setAnomalyOnly(false);
    setMarkedOnly(false);
    setActiveTab('packets');
  };

  const handlePendingScrollDone = useCallback(() => {
    setPendingScrollId(null);
  }, []);

  return (
    <div
      className="app-shell"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const f = e.dataTransfer.files?.[0];
        if (f) handleUploadFile(f);
      }}
    >
      <TopBar
        status={status}
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onRefresh={refreshAll}
        onUploadFile={handleUploadFile}
        onNotify={showToast}
        filterExpr={filterExpr}
        sessionFilter={sessionFilter}
        liveModalSignal={liveModalSignal}
        filePickerSignal={filePickerSignal}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
      />

      {activeTab === 'packets' && (
        <FilterBar
          filterExpr={filterExpr}
          onApplyFilter={setFilterExpr}
          protocolFilter={protocolFilter}
          onProtocolFilter={setProtocolFilter}
          anomalyOnly={anomalyOnly}
          onToggleAnomaly={() => setAnomalyOnly((v) => !v)}
          markedOnly={markedOnly}
          onToggleMarked={() => setMarkedOnly((v) => !v)}
          markedCount={status?.markedCount ?? 0}
          onPrevMark={() => handleStepMark('prev')}
          onNextMark={() => handleStepMark('next')}
          sessionFilter={sessionFilter}
          onClearSessionFilter={() => setSessionFilter(null)}
          matchedCount={matchedCount}
          totalCount={totalCount}
          filterError={filterError}
          dynamicHints={dynamicHints}
        />
      )}

      <main className="main-area">
        {activeTab === 'packets' && (
          <div className="packets-workspace" ref={workspaceRef}>
            <div className="packet-table-pane">
              <PacketTable
                packets={packets}
                selectedId={selectedPacketId}
                selectedSessionId={packetDetail?.sessionId}
                relatedPacketId={packetDetail?.relatedPacket}
                selectedRelationType={packetDetail?.relationType}
                pendingScrollId={pendingScrollId}
                onPendingScrollDone={handlePendingScrollDone}
                onSelectPacket={(id) => {
                  setSelectedPacketId(id);
                  setSearchSpans([]);
                  setSearchHighlightQuery('');
                }}
                onToggleMark={(id) => handleUpdateMark(id)}
                onFilterSession={(sid) => setSessionFilter(sessionFilter === sid ? null : sid)}
                onOpenFollowStream={setFollowSessionId}
                onOpenSessionFlow={handleOpenSessionFlow}
                onOpenLiveCapture={() => setLiveModalSignal((n) => n + 1)}
                onOpenFilePicker={() => setFilePickerSignal((n) => n + 1)}
              />
            </div>

            {inspectorMinimized ? (
              <div
                className="inspector-minimized-bar"
                onClick={() => setInspectorMinimized(false)}
                title={t('inspector.expandTitle')}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <Layers size={13} color="var(--accent)" />
                  <span style={{ fontWeight: 600, fontSize: 12, color: 'var(--text-1)' }}>
                    {t('inspector.minimizedLabel')}
                  </span>
                  {packetDetail && (
                    <>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)' }}>
                        Packet #{packetDetail.id}
                      </span>
                      <span
                        className="proto-pill"
                        style={{
                          color: protocolColor(packetDetail.protocol),
                          background: `${protocolColor(packetDetail.protocol)}20`,
                        }}
                      >
                        {packetDetail.protocol}
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: 11.5,
                          color: 'var(--text-3)',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {packetDetail.info}
                      </span>
                    </>
                  )}
                </div>
                <button
                  className="btn btn-xs"
                  onClick={(e) => {
                    e.stopPropagation();
                    setInspectorMinimized(false);
                  }}
                >
                  <ChevronUp size={13} /> {t('inspector.expand')}
                </button>
              </div>
            ) : (
              <>
                <div
                  className={`v-resizer ${resizingAxis === 'v' ? 'dragging' : ''}`}
                  onPointerDown={startVerticalResize}
                  onDoubleClick={() => setInspectorMinimized(true)}
                  title={t('inspector.vResizeTitle')}
                >
                  <div className="v-resizer-grip" />
                </div>

                <div
                  className="inspector-pane"
                  ref={inspectorRef}
                  style={{ height: `${inspectorHeight}px` }}
                >
                  <div
                    style={{
                      width: `${inspectorSplitPct}%`,
                      minWidth: 200,
                      display: 'flex',
                      flexDirection: 'column',
                      minHeight: 0,
                    }}
                  >
                    <ProtocolTree
                      packet={packetDetail}
                      tsharkAvailable={Boolean(status?.tshark.available)}
                      onHighlightRange={setHighlightRange}
                      onUpdateMark={(id, marked, note) => handleUpdateMark(id, marked, note)}
                    />
                  </div>

                  <div
                    className={`h-resizer ${resizingAxis === 'h' ? 'dragging' : ''}`}
                    onPointerDown={startHorizontalResize}
                    title={t('inspector.hResizeTitle')}
                  >
                    <div className="h-resizer-grip" />
                  </div>

                  <HexPayloadView
                    packet={packetDetail}
                    highlightRange={highlightRange}
                    searchSpans={searchSpans}
                    searchHighlightQuery={searchHighlightQuery}
                    onJumpPacket={(id) => handleJumpToPacket(id)}
                    onOpenFollowStream={setFollowSessionId}
                    onOpenSessionFlow={handleOpenSessionFlow}
                    onMinimize={() => setInspectorMinimized(true)}
                  />
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === 'sessions' && (
          <SessionsView
            sessions={sessions}
            selectedSessionId={selectedSessionId}
            onSelectSession={setSelectedSessionId}
            onJumpToPacket={(pid) => handleJumpToPacket(pid)}
            onFilterBySession={handleFilterBySession}
            onOpenFollowStream={setFollowSessionId}
          />
        )}

        {activeTab === 'search' && (
          <SearchView
            state={searchState}
            onChangeState={setSearchState}
            onJumpToHit={(pid, spans, q) => handleJumpToPacket(pid, spans, q)}
          />
        )}

        {activeTab === 'analytics' && (
          <AnalyticsView analytics={analytics} onApplyFilter={handleApplyFilterFromAnalytics} />
        )}
      </main>

      <FollowStreamModal
        sessionId={followSessionId}
        onClose={() => setFollowSessionId(null)}
        onJumpToPacket={(pid) => handleJumpToPacket(pid)}
      />

      {dragging && (
        <div className="drop-overlay">
          <UploadCloud size={44} />
          <div>{t('drop.message')}</div>
        </div>
      )}

      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: 18,
            right: 20,
            background: 'var(--bg-2)',
            border: '1px solid var(--accent)',
            color: 'var(--text-0)',
            padding: '9px 14px',
            borderRadius: 8,
            boxShadow: '0 8px 28px rgba(0,0,0,0.5)',
            fontSize: 12.5,
            zIndex: 150,
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
};

export default App;
