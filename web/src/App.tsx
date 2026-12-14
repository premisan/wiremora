import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronUp, Layers, Loader2 } from 'lucide-react';
import { api, buildExportPrefix, defaultSaveFilename, protocolColor } from './api';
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
import { TopologyView } from './components/TopologyView';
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

const PAGE_SIZE = 500;
const MAX_CACHED_PAGES = 50; // Keeps up to 25,000 rows in browser LRU cache regardless of capture size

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

const VIEW_STATE_KEY = 'wiremora.viewState.v1';

interface PersistedViewState {
  activeTab?: ActiveTab;
  selectedPacketId?: number | null;
  selectedSessionId?: number | null;
  topologyFocusIp?: string | null;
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
  return v === 'packets' || v === 'sessions' || v === 'topology' || v === 'search' || v === 'analytics';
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
      } else if (hashTab === 'topology' && hashId) {
        try {
          parsed.topologyFocusIp = decodeURIComponent(hashId);
        } catch {
          parsed.topologyFocusIp = hashId;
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

  // Windowed LRU page cache for unlimited packet counts (1M+ rows)
  const pageCacheRef = useRef<Map<number, PacketSummary[]>>(new Map());
  const inFlightPagesRef = useRef<Set<number>>(new Set());
  const queryEpochRef = useRef<number>(0);
  const visibleRangeRef = useRef<{ start: number; end: number }>({ start: 0, end: 100 });
  const [, setCacheVersion] = useState(0);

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
  const selectedPacketIdRef = useRef<number | null>(selectedPacketId);
  selectedPacketIdRef.current = selectedPacketId;
  const [selectedRowIndex, setSelectedRowIndex] = useState<number | null>(null);
  const [pendingScrollIndex, setPendingScrollIndex] = useState<number | null>(null);
  const prePinRowIndexRef = useRef<number | null>(null);
  const pendingUnpinFallbackRef = useRef(false);
  const hasMountedFilterEffectRef = useRef(false);
  const [packetDetail, setPacketDetail] = useState<PacketDetail | null>(null);
  const [highlightRange, setHighlightRange] = useState<{ offset: number; length: number } | null>(null);
  const [searchSpans, setSearchSpans] = useState<SearchSpan[]>([]);
  const [searchHighlightQuery, setSearchHighlightQuery] = useState('');

  // Lifted message search state
  const [searchState, setSearchState] = useState<SearchState>(() => ({
    ...INITIAL_SEARCH_STATE,
    query: initialView.searchQuery || '',
    mode: initialView.searchMode || 'text',
    caseSensitive: Boolean(initialView.searchCaseSensitive),
    scope: initialView.searchScope || 'all',
    searchedQuery: initialView.searchedQuery || '',
    searchedMode: initialView.searchedMode || 'text',
  }));

  // Sessions, Analytics & Topology
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(initialView.selectedSessionId ?? null);
  const [followSessionId, setFollowSessionId] = useState<number | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsData | null>(null);
  const [topologyRefreshToken, setTopologyRefreshToken] = useState(0);
  const [topologyResetToken, setTopologyResetToken] = useState(0);

  // Native OS local file picker & direct-from-disk loading state
  const [pickingLocalFile, setPickingLocalFile] = useState(false);
  const [openingFile, setOpeningFile] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  // Signal to trigger TopBar live modal from empty state
  const [liveModalSignal, setLiveModalSignal] = useState(0);

  // Theme state
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('wiremora.theme');
    if (saved === 'light' || saved === 'dark') return saved;
    if (window.matchMedia?.('(prefers-color-scheme: light)').matches) return 'light';
    return 'dark';
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('wiremora.theme', theme);
    } catch {
      // ignore
    }
  }, [theme]);

  // Bottom inspector pane resize & minimize state
  const [inspectorHeight, setInspectorHeight] = useState<number>(() => {
    const saved = Number(localStorage.getItem('wiremora.inspectorHeight'));
    return Number.isFinite(saved) && saved >= 140 && saved <= 900 ? saved : 300;
  });
  const [inspectorMinimized, setInspectorMinimized] = useState<boolean>(() => {
    return localStorage.getItem('wiremora.inspectorMinimized') === '1';
  });
  const [inspectorSplitPct, setInspectorSplitPct] = useState<number>(() => {
    const saved = Number(localStorage.getItem('wiremora.inspectorSplitPct'));
    return Number.isFinite(saved) && saved >= 20 && saved <= 80 ? saved : 46;
  });
  const [resizingAxis, setResizingAxis] = useState<'v' | 'h' | null>(null);
  const workspaceRef = useRef<HTMLDivElement>(null);
  const inspectorRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      localStorage.setItem('wiremora.inspectorHeight', String(Math.round(inspectorHeight)));
    } catch {
      // ignore
    }
  }, [inspectorHeight]);

  useEffect(() => {
    try {
      localStorage.setItem('wiremora.inspectorMinimized', inspectorMinimized ? '1' : '0');
    } catch {
      // ignore
    }
  }, [inspectorMinimized]);

  useEffect(() => {
    try {
      localStorage.setItem('wiremora.inspectorSplitPct', String(Math.round(inspectorSplitPct)));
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

  // Toast notification state
  const [toast, setToast] = useState('');

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 3400);
  }, []);

  // Store a page in LRU cache (evicts oldest page beyond MAX_CACHED_PAGES)
  const storePage = useCallback((pageIdx: number, rows: PacketSummary[]) => {
    const cache = pageCacheRef.current;
    cache.delete(pageIdx);
    cache.set(pageIdx, rows);
    while (cache.size > MAX_CACHED_PAGES) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey === undefined) break;
      cache.delete(oldestKey);
    }
    setCacheVersion((v) => v + 1);
  }, []);

  const fetchPage = useCallback(
    async (pageIdx: number, epoch: number, force = false): Promise<{ matched: number; total: number } | null> => {
      if (pageIdx < 0) return null;
      if (!force && (pageCacheRef.current.has(pageIdx) || inFlightPagesRef.current.has(pageIdx))) {
        return null;
      }
      inFlightPagesRef.current.add(pageIdx);
      try {
        const res = await api.getPackets({
          filter: filterExpr,
          session: sessionFilter,
          protocol: protocolFilter,
          anomaly: anomalyOnly,
          marked: markedOnly,
          offset: pageIdx * PAGE_SIZE,
          limit: PAGE_SIZE,
        });
        if (epoch !== queryEpochRef.current) return null;
        setMatchedCount(res.matched);
        setTotalCount(res.total);
        setFilterError('');
        storePage(pageIdx, res.packets || []);
        return { matched: res.matched, total: res.total };
      } catch (e) {
        if (epoch !== queryEpochRef.current) return null;
        setFilterError(e instanceof Error ? e.message : t('toast.unknownError'));
        return null;
      } finally {
        inFlightPagesRef.current.delete(pageIdx);
      }
    },
    [filterExpr, sessionFilter, protocolFilter, anomalyOnly, markedOnly, storePage, t],
  );

  // Full packet cache reset (when filter/session changes or capture resets).
  // When anchorScroll is true, anchors scroll to the currently selected packet (or pre-pin scroll fallback).
  const resetAndFetchPackets = useCallback(
    async (anchorScroll = false) => {
      const epoch = ++queryEpochRef.current;
      pageCacheRef.current.clear();
      inFlightPagesRef.current.clear();
      setCacheVersion((v) => v + 1);

      let anchorIdx: number | null = null;
      const selId = selectedPacketIdRef.current;

      if (selId !== null) {
        try {
          const loc = await api.locatePacket({
            id: selId,
            filter: filterExpr,
            session: sessionFilter,
            protocol: protocolFilter,
            anomaly: anomalyOnly,
            marked: markedOnly,
          });
          if (epoch !== queryEpochRef.current) return;
          if (loc.found && loc.index >= 0) {
            anchorIdx = loc.index;
            setSelectedRowIndex(loc.index);
            pendingUnpinFallbackRef.current = false;
            if (sessionFilter === null) {
              prePinRowIndexRef.current = null;
            }
          } else {
            setSelectedRowIndex(null);
          }
        } catch {
          if (epoch !== queryEpochRef.current) return;
        }
      }

      if (anchorIdx === null && pendingUnpinFallbackRef.current) {
        pendingUnpinFallbackRef.current = false;
        if (prePinRowIndexRef.current !== null) {
          anchorIdx = prePinRowIndexRef.current;
          prePinRowIndexRef.current = null;
        }
      }

      let startPage = 0;
      let scrollTarget: number | null = null;
      if (anchorIdx !== null) {
        startPage = Math.max(0, Math.floor(anchorIdx / PAGE_SIZE));
        visibleRangeRef.current = { start: Math.max(0, anchorIdx - 25), end: anchorIdx + 75 };
        if (anchorScroll) {
          scrollTarget = anchorIdx;
        }
      } else if (anchorScroll) {
        startPage = 0;
        visibleRangeRef.current = { start: 0, end: 100 };
        scrollTarget = 0;
      } else {
        startPage = Math.max(0, Math.floor(visibleRangeRef.current.start / PAGE_SIZE));
      }

      const res = await fetchPage(startPage, epoch, true);
      if (epoch !== queryEpochRef.current) return;

      if (startPage > 0) {
        fetchPage(startPage - 1, epoch);
      }
      if (res && (startPage + 1) * PAGE_SIZE < res.matched) {
        fetchPage(startPage + 1, epoch);
      }

      if (anchorScroll && scrollTarget !== null && res && res.matched > 0) {
        const clamped = Math.min(scrollTarget, res.matched - 1);
        setPendingScrollIndex(clamped);
      }
    },
    [filterExpr, sessionFilter, protocolFilter, anomalyOnly, markedOnly, fetchPage],
  );

  // Lightweight live refresh (updates counts + currently visible pages & tail page without wiping cache)
  const refreshLivePackets = useCallback(async () => {
    const epoch = queryEpochRef.current;
    const { start, end } = visibleRangeRef.current;
    const pStart = Math.max(0, Math.floor(start / PAGE_SIZE));
    const pEnd = Math.max(pStart, Math.floor(Math.max(0, end - 1) / PAGE_SIZE));
    for (let p = pStart; p <= pEnd; p++) {
      await fetchPage(p, epoch, true);
    }
  }, [fetchPage]);

  const refreshAll = useCallback(
    async (liveIncremental = false) => {
      try {
        const [st, sess, ana] = await Promise.all([
          api.getStatus(),
          api.getSessions(),
          api.getAnalytics(),
        ]);
        setStatus(st);
        setSessions(sess);
        setAnalytics(ana);
        setTopologyRefreshToken((n) => n + 1);
      } catch {
        // ignore transient errors
      }
      if (liveIncremental) {
        await refreshLivePackets();
      } else {
        await resetAndFetchPackets(false);
      }
    },
    [refreshLivePackets, resetAndFetchPackets],
  );

  const getRow = useCallback((rowIndex: number): PacketSummary | undefined => {
    const pageIdx = Math.floor(rowIndex / PAGE_SIZE);
    const rows = pageCacheRef.current.get(pageIdx);
    if (!rows) return undefined;
    return rows[rowIndex - pageIdx * PAGE_SIZE];
  }, []);

  const handleVisibleRangeChange = useCallback(
    (startIdx: number, endIdx: number) => {
      visibleRangeRef.current = { start: startIdx, end: endIdx };
      const epoch = queryEpochRef.current;
      const firstPage = Math.max(0, Math.floor(startIdx / PAGE_SIZE));
      const lastPage = Math.max(firstPage, Math.floor(Math.max(0, endIdx - 1) / PAGE_SIZE));
      const maxPage = Math.max(0, Math.floor(Math.max(0, matchedCount - 1) / PAGE_SIZE));

      for (let p = firstPage; p <= lastPage; p++) {
        fetchPage(p, epoch);
      }
      // Prefetch 1 adjacent page ahead for zero-flicker fast scrolling
      if (lastPage + 1 <= maxPage) {
        fetchPage(lastPage + 1, epoch);
      }
    },
    [fetchPage, matchedCount],
  );

  // Dynamic autocomplete hints
  const dynamicHints = useMemo<FilterDynamicHints>(() => {
    const ipSet = new Set<string>();
    const portSet = new Set<number>();
    const hostSet = new Set<string>();
    const sessionIds: number[] = [];

    for (const tk of analytics?.topTalkers || []) {
      if (tk.ip) ipSet.add(tk.ip);
    }
    for (const s of sessions.slice(0, 500)) {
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

  const refreshAllRef = useRef(refreshAll);
  refreshAllRef.current = refreshAll;

  // Persist view state across browser refreshes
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
        document.title = `#S${selectedSessionId} — Wiremora`;
      } else if (activeTab === 'topology') {
        document.title = `${t('nav.topology')} — Wiremora`;
      } else {
        document.title = 'Wiremora — Web Packet & Session Analyzer';
      }
    } catch {
      // ignore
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
    t,
  ]);

  // Initial load once on mount
  useEffect(() => {
    refreshAllRef.current(false);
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
        .catch(() => {});
    }
  }, [initialView]);

  // Re-query packets whenever filters or session pin change, anchoring to selected packet
  useEffect(() => {
    if (!hasMountedFilterEffectRef.current) {
      hasMountedFilterEffectRef.current = true;
      return;
    }
    resetAndFetchPackets(true);
  }, [resetAndFetchPackets]);

  // Load selected packet detail on demand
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

  // Single persistent SSE connection
  const refreshTimerRef = useRef<number | null>(null);
  const scheduleRefresh = useCallback(() => {
    if (refreshTimerRef.current !== null) return;
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = null;
      refreshAllRef.current(true);
    }, 320);
  }, []);

  const lastLiveErrorRef = useRef<string>('');

  useEffect(() => {
    const err = status?.live.lastError || '';
    if (err && err !== lastLiveErrorRef.current && !status?.live.running) {
      showToast(t('toast.captureError', { err }));
    }
    lastLiveErrorRef.current = err;
  }, [status?.live.lastError, status?.live.running, showToast, t]);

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
      selectedPacketIdRef.current = null;
      prePinRowIndexRef.current = null;
      pendingUnpinFallbackRef.current = false;
      setSelectedPacketId(null);
      setSelectedRowIndex(null);
      setSelectedSessionId(null);
      setPacketDetail(null);
      setSearchSpans([]);
      setSearchHighlightQuery('');
      setMarkedOnly(false);
      setTopologyResetToken((n) => n + 1);
      visibleRangeRef.current = { start: 0, end: 100 };
      try {
        sessionStorage.removeItem(PACKET_SCROLL_KEY);
      } catch {
        // ignore
      }
      setSearchState((prev) => ({
        ...prev,
        hits: [],
        searchedQuery: '',
        error: '',
      }));
      refreshAllRef.current(false);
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
        // Patch cached pages in-place
        for (const [pageIdx, rows] of pageCacheRef.current.entries()) {
          const idx = rows.findIndex((p) => p.id === id);
          if (idx >= 0) {
            const nextRows = [...rows];
            nextRows[idx] = { ...nextRows[idx], marked: res.packet.marked, markNote: res.packet.markNote };
            pageCacheRef.current.set(pageIdx, nextRows);
            setCacheVersion((v) => v + 1);
            break;
          }
        }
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
          resetAndFetchPackets();
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : t('toast.markFailed'));
      }
    },
    [markedOnly, resetAndFetchPackets, showToast, t],
  );

  // Keyboard navigation across paged rows + M shortcut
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

      if (matchedCount === 0) return;

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const curIdx = selectedRowIndex ?? -1;
        const nextIdx =
          e.key === 'ArrowDown'
            ? curIdx < 0
              ? 0
              : Math.min(matchedCount - 1, curIdx + 1)
            : curIdx <= 0
              ? 0
              : curIdx - 1;
        setSelectedRowIndex(nextIdx);
        const row = getRow(nextIdx);
        if (row) {
          setSelectedPacketId(row.id);
        } else {
          const targetPage = Math.floor(nextIdx / PAGE_SIZE);
          fetchPage(targetPage, queryEpochRef.current).then(() => {
            const loaded = getRow(nextIdx);
            if (loaded) setSelectedPacketId(loaded.id);
          });
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeTab, matchedCount, selectedPacketId, selectedRowIndex, getRow, fetchPage, handleUpdateMark]);

  const handleOpenLocalFile = async (filePath: string) => {
    setOpeningFile(filePath);
    try {
      const res = await api.openLocalFile(filePath);
      setOpeningFile(null);
      showToast(t('toast.fileLoaded', { name: res.name, count: res.loaded.toLocaleString() }));
      setActiveTab('packets');
      prePinRowIndexRef.current = null;
      pendingUnpinFallbackRef.current = false;
      setSessionFilter(null);
      setFilterExpr('');
      setProtocolFilter('');
      setAnomalyOnly(false);
      setMarkedOnly(false);
      visibleRangeRef.current = { start: 0, end: 100 };
      if (res.loaded > 0) {
        selectedPacketIdRef.current = 1;
        setSelectedPacketId(1);
        setSelectedRowIndex(0);
        setPendingScrollIndex(0);
      }
      await refreshAll(false);
    } catch (e) {
      setOpeningFile(null);
      showToast(t('toast.fileError', { err: e instanceof Error ? e.message : t('toast.unknownError') }));
    }
  };

  const handlePickAndOpenLocalFile = async () => {
    if (pickingLocalFile || openingFile) return;
    setPickingLocalFile(true);
    try {
      const res = await api.pickLocalFile();
      setPickingLocalFile(false);
      if (!res.supported) {
        showToast(t('localFile.nativeUnsupported'));
        return;
      }
      if (res.cancelled || !res.path) return;
      await handleOpenLocalFile(res.path);
    } catch (e) {
      setPickingLocalFile(false);
      showToast(t('toast.fileError', { err: e instanceof Error ? e.message : t('toast.unknownError') }));
    }
  };
  const handlePickAndOpenLocalFileRef = useRef(handlePickAndOpenLocalFile);
  handlePickAndOpenLocalFileRef.current = handlePickAndOpenLocalFile;

  // Locate and jump directly to ANY packet ID (even #950,000 in a 2GB capture!)
  const handleJumpToPacket = async (packetId: number, spans: SearchSpan[] = [], hlQuery = '') => {
    setActiveTab('packets');
    selectedPacketIdRef.current = packetId;
    setSelectedPacketId(packetId);
    setSearchSpans(spans);
    setSearchHighlightQuery(hlQuery);

    const hasFilters = Boolean(filterExpr || protocolFilter || anomalyOnly || markedOnly || sessionFilter);
    try {
      const loc = await api.locatePacket({
        id: packetId,
        filter: filterExpr,
        session: sessionFilter,
        protocol: protocolFilter,
        anomaly: anomalyOnly,
        marked: markedOnly,
      });
      if (loc.found && loc.index >= 0) {
        setSelectedRowIndex(loc.index);
        setPendingScrollIndex(loc.index);
        fetchPage(Math.floor(loc.index / PAGE_SIZE), queryEpochRef.current);
        return;
      }
      if (hasFilters) {
        setFilterExpr('');
        setProtocolFilter('');
        setAnomalyOnly(false);
        setMarkedOnly(false);
        setSessionFilter(null);
        showToast(t('toast.filterClearedForJump', { id: packetId }));
        const idx = Math.max(0, packetId - 1);
        setSelectedRowIndex(idx);
        setPendingScrollIndex(idx);
      }
    } catch {
      const idx = Math.max(0, packetId - 1);
      setSelectedRowIndex(idx);
      setPendingScrollIndex(idx);
    }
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

  const updateSessionFilter = useCallback(
    (next: number | null) => {
      if (sessionFilter === null && next !== null) {
        const { start, end } = visibleRangeRef.current;
        prePinRowIndexRef.current = Math.max(0, Math.floor((start + end) / 2));
        pendingUnpinFallbackRef.current = false;
      } else if (sessionFilter !== null && next === null) {
        pendingUnpinFallbackRef.current = true;
      }
      setSessionFilter(next);
    },
    [sessionFilter],
  );

  const handleFilterBySession = (sessionId: number) => {
    updateSessionFilter(sessionId);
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
    setPendingScrollIndex(null);
  }, []);

  const hasActiveFilter = Boolean(
    filterExpr.trim() || protocolFilter || anomalyOnly || markedOnly || sessionFilter !== null,
  );

  const handleExportPackets = useCallback(
    async ({
      mode,
      format = 'pcapng',
    }: {
      mode: 'save' | 'saveAs' | 'exportFiltered';
      format?: 'pcapng' | 'pcap';
    }) => {
      if (exporting) return;
      const filteredOnly = mode === 'exportFiltered';
      const expectedCount = filteredOnly ? matchedCount : totalCount;
      if (expectedCount <= 0) {
        showToast(t('toast.exportEmpty'));
        return;
      }

      const isLiveRunning = Boolean(status?.live.running);
      const existingFilePath = !isLiveRunning && status?.sourceKind === 'file' ? status?.sourcePath || '' : '';
      const inPlaceSave = mode === 'save' && Boolean(existingFilePath);

      const effectiveFormat: 'pcapng' | 'pcap' = inPlaceSave
        ? existingFilePath.toLowerCase().endsWith('.pcap')
          ? 'pcap'
          : 'pcapng'
        : format;

      const prefix = buildExportPrefix(
        status?.sourceName,
        status?.sourceKind,
        filteredOnly && hasActiveFilter,
        status?.live.k8s,
      );
      const filename = inPlaceSave
        ? status?.sourceName || defaultSaveFilename(prefix, effectiveFormat)
        : defaultSaveFilename(prefix, effectiveFormat);

      const baseQuery = filteredOnly
        ? {
            filter: filterExpr,
            session: sessionFilter,
            protocol: protocolFilter,
            anomaly: anomalyOnly,
            marked: markedOnly,
          }
        : {};

      const updateSource = !filteredOnly && !isLiveRunning;

      setExporting(true);
      try {
        const res = await api.saveExportLocal({
          ...baseQuery,
          filename,
          format: effectiveFormat,
          path: inPlaceSave ? existingFilePath : '',
          updateSource,
        });
        if (res.supported) {
          if (res.cancelled) return;
          if (res.status) {
            setStatus(res.status);
          }
          const actualFmt = res.format === 'pcap' ? 'pcap' : 'pcapng';
          const exportedCount = typeof res.packets === 'number' ? res.packets : expectedCount;
          showToast(
            t('toast.saved', {
              name: res.name || filename,
              count: exportedCount.toLocaleString(),
              format: actualFmt === 'pcapng' ? t('toast.savedPcapng') : t('toast.savedPcap'),
            }),
          );
          return;
        }

        // Headless fallback: standard browser download (never triggers File System Access API warning)
        const url = api.exportUrl({ ...baseQuery, filename, format: effectiveFormat });
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        showToast(
          t('toast.saved', {
            name: filename,
            count: expectedCount.toLocaleString(),
            format: effectiveFormat === 'pcapng' ? t('toast.savedPcapng') : t('toast.savedPcap'),
          }),
        );
      } catch (e) {
        showToast(t('toast.saveFailed', { err: e instanceof Error ? e.message : t('toast.unknownError') }));
      } finally {
        setExporting(false);
      }
    },
    [
      exporting,
      matchedCount,
      totalCount,
      status?.live.running,
      status?.sourceKind,
      status?.sourcePath,
      status?.sourceName,
      hasActiveFilter,
      filterExpr,
      sessionFilter,
      protocolFilter,
      anomalyOnly,
      markedOnly,
      showToast,
      t,
    ],
  );

  // Global menu shortcuts:
  // - Save: Cmd/Ctrl+S, Save As: Shift+Cmd/Ctrl+S
  // - Open File: Option+Cmd+O (macOS) / Ctrl+Alt+O (Win/Linux) — avoids Chrome's Cmd/Ctrl+O & Ctrl+Shift+O
  // - Start Live Capture: Option+Cmd+R (macOS) / Ctrl+Alt+R (Win/Linux) — avoids Chrome's Cmd/Ctrl+R, Opt+Cmd+L, etc.
  useEffect(() => {
    const isMac = typeof navigator !== 'undefined' && /mac/i.test(navigator.platform || navigator.userAgent);
    const isLiveRunning = Boolean(status?.live.running);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.repeat) return;

      // Save / Save As
      if ((e.metaKey || e.ctrlKey) && !e.altKey && (e.code === 'KeyS' || e.key.toLowerCase() === 's')) {
        if (totalCount <= 0) return;
        e.preventDefault();
        if (e.shiftKey) {
          handleExportPackets({ mode: 'saveAs', format: 'pcapng' });
        } else {
          handleExportPackets({ mode: 'save', format: 'pcapng' });
        }
        return;
      }

      // Option+Cmd+<key> on macOS, Ctrl+Alt+<key> on Windows/Linux (non-conflicting with Chrome defaults)
      const isAltMod = isMac
        ? e.metaKey && e.altKey && !e.ctrlKey && !e.shiftKey
        : e.ctrlKey && e.altKey && !e.metaKey && !e.shiftKey;
      if (!isAltMod) return;

      if (e.code === 'KeyO') {
        e.preventDefault();
        handlePickAndOpenLocalFileRef.current();
      } else if (e.code === 'KeyR') {
        if (isLiveRunning) return;
        e.preventDefault();
        setLiveModalSignal((n) => n + 1);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [totalCount, status?.live.running, handleExportPackets]);

  return (
    <div className="app-shell">
      <TopBar
        status={status}
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onRefresh={() => refreshAll(false)}
        onOpenLocalFile={handlePickAndOpenLocalFile}
        pickingLocalFile={pickingLocalFile}
        onNotify={showToast}
        onExportPackets={handleExportPackets}
        exporting={exporting}
        hasActiveFilter={hasActiveFilter}
        matchedCount={matchedCount}
        totalCount={totalCount}
        liveModalSignal={liveModalSignal}
        theme={theme}
        onToggleTheme={() => setTheme((cur) => (cur === 'dark' ? 'light' : 'dark'))}
      />

      {openingFile && (
        <div
          style={{
            background: 'var(--bg-2)',
            borderBottom: '1px solid var(--border)',
            padding: '6px 14px',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            fontSize: 12,
          }}
        >
          <Loader2 size={14} color="var(--accent)" />
          <span style={{ color: 'var(--text-2)' }}>{t('localFile.indexingBanner')}</span>
          <span className="mono" style={{ fontWeight: 600, color: 'var(--text-0)' }}>
            {openingFile}
          </span>
        </div>
      )}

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
          onResetQuickFilters={() => {
            setProtocolFilter('');
            setAnomalyOnly(false);
            setMarkedOnly(false);
          }}
          markedCount={status?.markedCount ?? 0}
          onPrevMark={() => handleStepMark('prev')}
          onNextMark={() => handleStepMark('next')}
          sessionFilter={sessionFilter}
          onClearSessionFilter={() => updateSessionFilter(null)}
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
                totalRows={matchedCount}
                getRow={getRow}
                selectedId={selectedPacketId}
                selectedRowIndex={selectedRowIndex}
                selectedSessionId={packetDetail?.sessionId}
                relatedPacketId={packetDetail?.relatedPacket}
                selectedRelationType={packetDetail?.relationType}
                pendingScrollIndex={pendingScrollIndex}
                onPendingScrollDone={handlePendingScrollDone}
                onVisibleRangeChange={handleVisibleRangeChange}
                onSelectPacket={(id, rowIdx) => {
                  selectedPacketIdRef.current = id;
                  setSelectedPacketId(id);
                  setSelectedRowIndex(rowIdx);
                  setSearchSpans([]);
                  setSearchHighlightQuery('');
                }}
                onToggleMark={(id) => handleUpdateMark(id)}
                onFilterSession={(sid) => updateSessionFilter(sessionFilter === sid ? null : sid)}
                onOpenFollowStream={setFollowSessionId}
                onOpenSessionFlow={handleOpenSessionFlow}
                onOpenLiveCapture={() => setLiveModalSignal((n) => n + 1)}
                onOpenFilePicker={handlePickAndOpenLocalFile}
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

        {activeTab === 'topology' && (
          <TopologyView
            sessions={sessions}
            refreshToken={topologyRefreshToken}
            resetToken={topologyResetToken}
            isLive={Boolean(status?.live.running)}
            initialFocusIp={initialView.topologyFocusIp}
            onApplyFilter={handleApplyFilterFromAnalytics}
            onOpenSessionFlow={handleOpenSessionFlow}
            onOpenFollowStream={setFollowSessionId}
          />
        )}

        {activeTab === 'search' && (
          <SearchView
            state={searchState}
            onChangeState={setSearchState}
            onJumpToHit={(pid, spans, q) => handleJumpToPacket(pid, spans, q)}
            onOpenSessionFlow={handleOpenSessionFlow}
            onOpenFollowStream={setFollowSessionId}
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
