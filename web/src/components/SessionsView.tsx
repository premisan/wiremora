import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  Clock,
  ExternalLink,
  Filter,
  GitBranch,
  Globe,
  MessageSquareText,
  RefreshCw,
} from 'lucide-react';
import {
  api,
  countryCodeToFlag,
  formatBytes,
  formatIPInfoTooltip,
  formatMs,
  phaseBadgeClass,
  protocolColor,
  stateBadgeClass,
} from '../api';
import { useIPInfo } from '../hooks/useIPInfo';
import { useI18n } from '../i18n';
import type { SessionDetail, SessionInfo, TimelineEvent } from '../types';

interface SessionsViewProps {
  sessions: SessionInfo[];
  selectedSessionId: number | null;
  onSelectSession: (id: number) => void;
  onJumpToPacket: (packetId: number) => void;
  onFilterBySession: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
}

const SESSION_CARD_HEIGHT = 104;
const SESSION_OVERSCAN = 8;
const EVENT_PAGE_SIZE = 500;
const FLOW_ROW_HEIGHT = 82;
const FLOW_OVERSCAN = 10;

export const SessionsView: React.FC<SessionsViewProps> = ({
  sessions,
  selectedSessionId,
  onSelectSession,
  onJumpToPacket,
  onFilterBySession,
  onOpenFollowStream,
}) => {
  const { t } = useI18n();
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [stateFilter, setStateFilter] = useState('');
  const [onlyAnomaly, setOnlyAnomaly] = useState(false);
  const [query, setQuery] = useState('');

  // Left session list virtualization state
  const listRef = useRef<HTMLDivElement>(null);
  const hasScrolledInitialRef = useRef(false);
  const [listScrollTop, setListScrollTop] = useState(0);
  const [listViewportH, setListViewportH] = useState(600);

  // Right flow timeline virtualization state
  const flowRef = useRef<HTMLDivElement>(null);
  const [flowScrollTop, setFlowScrollTop] = useState(0);
  const [flowViewportH, setFlowViewportH] = useState(600);

  const openSessionInNewTab = (sessionId: number) => {
    const url = `${window.location.origin}${window.location.pathname}#sessions/${sessionId}`;
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return sessions.filter((s) => {
      if (stateFilter && s.state !== stateFilter) return false;
      if (onlyAnomaly && s.anomalyCount === 0) return false;
      if (q) {
        const hay = `${s.id} ${s.clientIp}:${s.clientPort} ${s.serverIp}:${s.serverPort} ${s.hostName || ''} ${s.protocol} ${s.state}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [sessions, stateFilter, onlyAnomaly, query]);

  const activeId = selectedSessionId ?? filtered[0]?.id ?? null;
  const activeSession = useMemo(
    () => (activeId != null ? sessions.find((s) => s.id === activeId) ?? null : null),
    [sessions, activeId],
  );
  const activePacketCount = activeSession?.packetCount ?? 0;

  // Observe left session list viewport size
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    const update = () => setListViewportH(el.clientHeight || 600);
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [sessions.length > 0]);

  // Observe right flow canvas viewport size
  useEffect(() => {
    const el = flowRef.current;
    if (!el) return;
    const update = () => setFlowViewportH(el.clientHeight || 600);
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [detail?.id]);

  // Scroll the deep-linked session card into view once when opening a session in a new tab
  useEffect(() => {
    if (hasScrolledInitialRef.current || !selectedSessionId || filtered.length === 0) return;
    const listEl = listRef.current;
    if (!listEl) return;
    const idx = filtered.findIndex((s) => s.id === selectedSessionId);
    if (idx >= 0) {
      hasScrolledInitialRef.current = true;
      const targetTop = Math.max(0, idx * SESSION_CARD_HEIGHT - listEl.clientHeight / 2 + SESSION_CARD_HEIGHT / 2);
      listEl.scrollTop = targetTop;
      setListScrollTop(targetTop);
    }
  }, [selectedSessionId, filtered]);

  // Reset flow scroll when switching to a different session
  const lastFetchedIdRef = useRef<number | null>(null);
  const loadedEventCountRef = useRef(0);

  useEffect(() => {
    if (!activeId) {
      setDetail(null);
      setEvents([]);
      lastFetchedIdRef.current = null;
      loadedEventCountRef.current = 0;
      return;
    }
    const switching = lastFetchedIdRef.current !== activeId;
    const fetchLimit = switching ? EVENT_PAGE_SIZE : Math.max(EVENT_PAGE_SIZE, loadedEventCountRef.current);
    if (switching && flowRef.current) {
      flowRef.current.scrollTop = 0;
      setFlowScrollTop(0);
    }
    let cancelled = false;
    api
      .getSessionDetail(activeId, { eventOffset: 0, eventLimit: fetchLimit, chunkLimit: 1 })
      .then((d) => {
        if (cancelled) return;
        lastFetchedIdRef.current = activeId;
        setDetail(d);
        const evs = d.events || [];
        setEvents(evs);
        loadedEventCountRef.current = evs.length;
      })
      .catch(() => {
        if (!cancelled) {
          setDetail(null);
          setEvents([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeId, activePacketCount]);

  const handleLoadMoreEvents = useCallback(async () => {
    if (!activeId || !detail || loadingMore) return;
    if (events.length >= detail.totalEvents) return;
    setLoadingMore(true);
    try {
      const next = await api.getSessionDetail(activeId, {
        eventOffset: events.length,
        eventLimit: EVENT_PAGE_SIZE,
        chunkLimit: 1,
      });
      setDetail(next);
      setEvents((prev) => {
        const merged = [...prev, ...(next.events || [])];
        loadedEventCountRef.current = merged.length;
        return merged;
      });
    } catch {
      // ignore
    } finally {
      setLoadingMore(false);
    }
  }, [activeId, detail, loadingMore, events.length]);

  const handleListScroll = useCallback(() => {
    if (listRef.current) {
      setListScrollTop(listRef.current.scrollTop);
    }
  }, []);

  const handleFlowScroll = useCallback(() => {
    if (flowRef.current) {
      setFlowScrollTop(flowRef.current.scrollTop);
    }
  }, []);

  const states = useMemo(() => Array.from(new Set(sessions.map((s) => s.state))), [sessions]);

  // On-demand single-IP lookup only for public endpoints of the currently selected session.
  // Keep hooks above any early return to satisfy Rules of Hooks when sessions transition from empty to populated.
  const clientIPInfo = useIPInfo(detail?.clientIp);
  const serverIPInfo = useIPInfo(detail?.serverIp);

  if (sessions.length === 0) {
    return (
      <div className="empty-state">
        <GitBranch size={28} color="var(--text-3)" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('sessions.emptyTitle')}</div>
        <div style={{ fontSize: 12.5 }}>{t('sessions.emptyDesc')}</div>
      </div>
    );
  }

  // Left virtual window
  const listStartIdx = Math.max(0, Math.floor(listScrollTop / SESSION_CARD_HEIGHT) - SESSION_OVERSCAN);
  const listVisibleCount = Math.ceil(listViewportH / SESSION_CARD_HEIGHT) + SESSION_OVERSCAN * 2;
  const listEndIdx = Math.min(filtered.length, listStartIdx + listVisibleCount);
  const listTopSpacer = listStartIdx * SESSION_CARD_HEIGHT;
  const listBottomSpacer = Math.max(0, (filtered.length - listEndIdx) * SESSION_CARD_HEIGHT);
  const visibleSessions = filtered.slice(listStartIdx, listEndIdx);

  // Right flow virtual window (account for ~84px sticky swimlane header)
  const flowEffectiveScroll = Math.max(0, flowScrollTop - 84);
  const flowStartIdx = Math.max(0, Math.floor(flowEffectiveScroll / FLOW_ROW_HEIGHT) - FLOW_OVERSCAN);
  const flowVisibleCount = Math.ceil(flowViewportH / FLOW_ROW_HEIGHT) + FLOW_OVERSCAN * 2;
  const flowEndIdx = Math.min(events.length, flowStartIdx + flowVisibleCount);
  const flowTopSpacer = flowStartIdx * FLOW_ROW_HEIGHT;
  const flowBottomSpacer = Math.max(0, (events.length - flowEndIdx) * FLOW_ROW_HEIGHT);
  const visibleEvents = events.slice(flowStartIdx, flowEndIdx);

  const totalEvents = detail?.totalEvents ?? events.length;
  const remainingEvents = Math.max(0, totalEvents - events.length);

  const renderEndpointIPInfo = (res: ReturnType<typeof useIPInfo>) => {
    if (!res.isPublic) return null;
    if (res.loading) {
      return (
        <div className="endpoint-ipinfo loading">
          <Globe size={10} />
          <span>{t('ipinfo.loading')}</span>
        </div>
      );
    }
    if (!res.info?.found) return null;
    const flag = countryCodeToFlag(res.info.country);
    const label = res.info.org || res.info.netName || res.info.cidr || '';
    const cc = res.info.country || '';
    if (!cc && !label) return null;
    return (
      <div className="endpoint-ipinfo" title={formatIPInfoTooltip(res.info)}>
        {flag && <span className="ipinfo-flag">{flag}</span>}
        {cc && <span className="endpoint-ipinfo-cc">{cc}</span>}
        {cc && label && <span className="endpoint-ipinfo-sep">·</span>}
        {label && <span className="endpoint-ipinfo-org">{label}</span>}
      </div>
    );
  };

  return (
    <div className="sessions-workspace">
      {/* Left: Virtualized Connection / Session List */}
      <div className="session-list-col">
        <div className="pane-header" style={{ height: 'auto', padding: '10px 12px', flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="pane-title">
              <GitBranch size={13} /> {t('sessions.listTitle', { count: filtered.length.toLocaleString() })}
            </span>
            <button
              className={`chip chip-danger ${onlyAnomaly ? 'active' : ''}`}
              onClick={() => setOnlyAnomaly((v) => !v)}
            >
              <AlertTriangle size={10} /> {t('sessions.anomalyOnly')}
            </button>
          </div>
          <input
            className="filter-input"
            style={{
              background: 'var(--bg-0)',
              border: '1px solid var(--border)',
              borderRadius: 6,
              padding: '5px 9px',
            }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('sessions.searchPlaceholder')}
          />
          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
            <button className={`chip ${stateFilter === '' ? 'active' : ''}`} onClick={() => setStateFilter('')}>
              {t('sessions.allStates')}
            </button>
            {states.map((st) => (
              <button
                key={st}
                className={`chip ${stateFilter === st ? 'active' : ''}`}
                onClick={() => setStateFilter(stateFilter === st ? '' : st)}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div style={{ flex: 1, overflow: 'auto' }} ref={listRef} onScroll={handleListScroll}>
          {listTopSpacer > 0 && <div style={{ height: listTopSpacer }} />}
          {visibleSessions.map((s) => {
            const isSel = s.id === activeId;
            const pCol = protocolColor(s.protocol);
            const c2sPct = s.bytesTotal > 0 ? Math.round((s.bytesC2S / s.bytesTotal) * 100) : 50;
            return (
              <div
                key={s.id}
                data-session-id={s.id}
                className={`session-card session-card-fixed ${isSel ? 'selected' : ''}`}
                style={{ borderLeftColor: s.color, height: SESSION_CARD_HEIGHT }}
                onClick={() => onSelectSession(s.id)}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                    <span className="mono" style={{ fontWeight: 700, color: s.color }}>
                      #S{s.id}
                    </span>
                    <span className="proto-pill" style={{ color: pCol, background: `${pCol}20` }}>
                      {s.protocol}
                    </span>
                    <span className={`badge ${stateBadgeClass(s.state)}`}>{s.state}</span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                      {s.packetCount.toLocaleString()} pkts · {formatBytes(s.bytesTotal)}
                    </div>
                    <button
                      className="btn btn-xs"
                      style={{ padding: '2px 5px', border: 'none', background: 'transparent', color: 'var(--text-3)' }}
                      onClick={(e) => {
                        e.stopPropagation();
                        openSessionInNewTab(s.id);
                      }}
                      title={t('sessions.openNewTabTitle', { id: s.id })}
                    >
                      <ExternalLink size={11} />
                    </button>
                  </div>
                </div>

                <div
                  className="mono"
                  style={{
                    fontSize: 11.5,
                    color: 'var(--text-0)',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={`${s.clientIp}${s.clientPort ? `:${s.clientPort}` : ''} ↔ ${s.serverIp}${s.serverPort ? `:${s.serverPort}` : ''}`}
                >
                  {s.clientIp}
                  {s.clientPort ? `:${s.clientPort}` : ''} <span style={{ color: 'var(--text-3)' }}>↔</span> {s.serverIp}
                  {s.serverPort ? `:${s.serverPort}` : ''}
                </div>

                <div
                  style={{
                    fontSize: 11,
                    color: 'var(--accent)',
                    fontFamily: 'var(--mono)',
                    minHeight: 15,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {s.hostName || ''}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--text-3)', overflow: 'hidden' }}>
                    <span>
                      <Clock size={10} style={{ display: 'inline', marginRight: 3 }} />
                      {formatMs(s.durationMs)}
                    </span>
                    {s.handshakeMs ? <span>RTT {formatMs(s.handshakeMs)}</span> : null}
                    {s.retransCount > 0 && (
                      <span style={{ color: 'var(--orange)' }}>
                        <RefreshCw size={10} style={{ display: 'inline', marginRight: 2 }} />
                        {t('sessions.retrans', { count: s.retransCount })}
                      </span>
                    )}
                    {s.anomalyCount > 0 && (
                      <span style={{ color: 'var(--rose)' }}>
                        <AlertTriangle size={10} style={{ display: 'inline', marginRight: 2 }} />
                        {t('sessions.anomalies', { count: s.anomalyCount })}
                      </span>
                    )}
                  </div>
                  <div
                    style={{
                      width: 68,
                      height: 5,
                      borderRadius: 99,
                      background: '#34d39955',
                      overflow: 'hidden',
                      flexShrink: 0,
                    }}
                    title={`Client→Server ${formatBytes(s.bytesC2S)} / Server→Client ${formatBytes(s.bytesS2C)}`}
                  >
                    <div style={{ width: `${c2sPct}%`, height: '100%', background: '#38bdf8' }} />
                  </div>
                </div>
              </div>
            );
          })}
          {listBottomSpacer > 0 && <div style={{ height: listBottomSpacer }} />}
        </div>
      </div>

      {/* Right: Visual Connection Sequence Timeline */}
      <div className="flow-col">
        {detail ? (
          <>
            <div className="pane-header" style={{ height: 46, padding: '0 16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                <span className="mono" style={{ fontWeight: 700, fontSize: 14, color: detail.color }}>
                  Session #S{detail.id}
                </span>
                <span className={`badge ${stateBadgeClass(detail.state)}`}>{detail.state}</span>
                {detail.hostName && (
                  <span className="mono" style={{ fontSize: 12, color: 'var(--text-1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {detail.hostName}
                  </span>
                )}
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)', flexShrink: 0 }}>
                  Duration {formatMs(detail.durationMs)}
                  {detail.handshakeMs ? ` · Handshake ${formatMs(detail.handshakeMs)}` : ''}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexShrink: 0 }}>
                <button
                  className="btn btn-xs"
                  onClick={() => openSessionInNewTab(detail.id)}
                  title={t('sessions.openNewTabTitle', { id: detail.id })}
                >
                  <ExternalLink size={12} /> {t('sessions.openNewTab')}
                </button>
                <button className="btn btn-xs" onClick={() => onFilterBySession(detail.id)}>
                  <Filter size={12} /> {t('sessions.filterSession')}
                </button>
                <button className="btn btn-xs btn-primary" onClick={() => onOpenFollowStream(detail.id)}>
                  <MessageSquareText size={12} /> {t('sessions.followStream', { count: detail.totalChunks ?? detail.chunks?.length ?? 0 })}
                </button>
              </div>
            </div>

            <div className="flow-canvas" ref={flowRef} onScroll={handleFlowScroll}>
              <div className="swimlane-header">
                <div className="endpoint-box" style={{ borderColor: '#38bdf855' }}>
                  <div className="endpoint-role" style={{ color: 'var(--accent)' }}>
                    Client / Initiator
                  </div>
                  <div className="endpoint-addr">
                    {detail.clientIp}
                    {detail.clientPort ? `:${detail.clientPort}` : ''}
                  </div>
                  {renderEndpointIPInfo(clientIPInfo)}
                </div>

                <div style={{ textAlign: 'center', fontSize: 11.5, color: 'var(--text-2)' }}>
                  {t('sessions.flowTitle', { count: totalEvents.toLocaleString() })}
                  <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>
                    {remainingEvents > 0
                      ? t('sessions.showingEvents', {
                          loaded: events.length.toLocaleString(),
                          total: totalEvents.toLocaleString(),
                        })
                      : t('sessions.flowHint')}
                  </div>
                </div>

                <div className="endpoint-box" style={{ borderColor: '#34d39955' }}>
                  <div className="endpoint-role" style={{ color: '#34d399' }}>
                    Server / Responder
                  </div>
                  <div className="endpoint-addr">
                    {detail.serverIp}
                    {detail.serverPort ? `:${detail.serverPort}` : ''}
                  </div>
                  {renderEndpointIPInfo(serverIPInfo)}
                </div>
              </div>

              <div>
                {flowTopSpacer > 0 && <div style={{ height: flowTopSpacer }} />}
                {visibleEvents.map((ev) => {
                  const isC2S = ev.direction === 'c2s';
                  const hasAnom = (ev.anomalies?.length ?? 0) > 0;
                  const lineColor = hasAnom ? '#fb7185' : isC2S ? '#38bdf8' : '#34d399';

                  return (
                    <div
                      key={ev.packetId}
                      className={`flow-row flow-row-fixed ${hasAnom ? 'flow-anomaly' : ''}`}
                      style={{ height: FLOW_ROW_HEIGHT - 6 }}
                      onClick={() => onJumpToPacket(ev.packetId)}
                    >
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                        <div>#{ev.packetId}</div>
                        <div
                          style={{ color: 'var(--text-3)', fontSize: 10.5 }}
                          title={t('sessions.deltaTitle')}
                        >
                          Δ +{formatMs(ev.deltaMs)}
                        </div>
                      </div>

                      <div className="arrow-track" style={{ minWidth: 0 }}>
                        <div className="arrow-meta">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, overflow: 'hidden' }}>
                            <span
                              className="proto-pill"
                              style={{
                                color: protocolColor(ev.protocol),
                                background: `${protocolColor(ev.protocol)}20`,
                              }}
                            >
                              {ev.protocol}
                            </span>
                            {ev.phase && <span className={`badge ${phaseBadgeClass(ev.phase)}`}>{ev.phase}</span>}
                            {ev.tcpFlags && (
                              <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                                [{ev.tcpFlags}]
                              </span>
                            )}
                            {ev.marked && (
                              <span className="badge badge-amber" title={ev.markNote || t('tree.markedBtn')}>
                                <Bookmark size={10} fill="currentColor" />
                                {ev.markNote || 'MARK'}
                              </span>
                            )}
                            {hasAnom && (
                              <span className="badge badge-red">
                                <AlertTriangle size={10} /> {ev.anomalies![0]}
                              </span>
                            )}
                          </div>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)', flexShrink: 0 }}>
                            {ev.payloadLen > 0 ? `Payload ${ev.payloadLen}B` : `${ev.length}B`}
                          </span>
                        </div>

                        <div
                          className="arrow-line-wrap"
                          style={{ opacity: hasAnom ? 1 : 0.88 }}
                        >
                          {!isC2S && (
                            <svg
                              width="11"
                              height="13"
                              viewBox="0 0 11 13"
                              className="arrow-head"
                              style={{ marginRight: -1 }}
                              aria-hidden="true"
                            >
                              <path d="M11 1.25 L0.75 6.5 L11 11.75 Z" fill={lineColor} />
                            </svg>
                          )}
                          <div
                            className="arrow-line"
                            style={{ background: lineColor }}
                          />
                          {isC2S && (
                            <svg
                              width="11"
                              height="13"
                              viewBox="0 0 11 13"
                              className="arrow-head"
                              style={{ marginLeft: -1 }}
                              aria-hidden="true"
                            >
                              <path d="M0 1.25 L10.25 6.5 L0 11.75 Z" fill={lineColor} />
                            </svg>
                          )}
                        </div>

                        <div
                          className="mono"
                          style={{
                            fontSize: 11.5,
                            color: 'var(--text-1)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={ev.info}
                        >
                          {ev.info}
                        </div>
                      </div>

                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)', textAlign: 'right' }}>
                        <div>{isC2S ? 'C → S' : 'S → C'}</div>
                        <div
                          style={{ color: 'var(--text-2)' }}
                          title={t('sessions.elapsedTitle', { sec: ev.relTimeSec.toFixed(6) })}
                        >
                          T+{formatMs(ev.sessionElapsedMs)}
                        </div>
                      </div>
                    </div>
                  );
                })}
                {flowBottomSpacer > 0 && <div style={{ height: flowBottomSpacer }} />}
              </div>

              {remainingEvents > 0 && (
                <div style={{ display: 'flex', justifyContent: 'center', padding: '14px 0 24px' }}>
                  <button
                    className="btn"
                    onClick={handleLoadMoreEvents}
                    disabled={loadingMore}
                  >
                    {loadingMore
                      ? t('sessions.loadingMore')
                      : t('sessions.loadMoreEvents', { remaining: remainingEvents.toLocaleString() })}
                  </button>
                </div>
              )}
            </div>
          </>
        ) : (
          <div className="empty-state">{t('sessions.selectPrompt')}</div>
        )}
      </div>
    </div>
  );
};
