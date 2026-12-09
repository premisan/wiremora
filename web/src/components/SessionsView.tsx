import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bookmark,
  Clock,
  ExternalLink,
  Filter,
  GitBranch,
  MessageSquareText,
  RefreshCw,
} from 'lucide-react';
import { api, formatBytes, formatMs, phaseBadgeClass, protocolColor, stateBadgeClass } from '../api';
import { useI18n } from '../i18n';
import type { SessionDetail, SessionInfo } from '../types';

interface SessionsViewProps {
  sessions: SessionInfo[];
  selectedSessionId: number | null;
  onSelectSession: (id: number) => void;
  onJumpToPacket: (packetId: number) => void;
  onFilterBySession: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
}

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
  const [stateFilter, setStateFilter] = useState('');
  const [onlyAnomaly, setOnlyAnomaly] = useState(false);
  const [query, setQuery] = useState('');
  const listRef = useRef<HTMLDivElement>(null);
  const hasScrolledInitialRef = useRef(false);

  const openSessionInNewTab = (sessionId: number) => {
    const url = `${window.location.origin}${window.location.pathname}#sessions/${sessionId}`;
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const filtered = sessions.filter((s) => {
    if (stateFilter && s.state !== stateFilter) return false;
    if (onlyAnomaly && s.anomalyCount === 0) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      const hay = `${s.id} ${s.clientIp}:${s.clientPort} ${s.serverIp}:${s.serverPort} ${s.hostName || ''} ${s.protocol} ${s.state}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const activeId = selectedSessionId ?? filtered[0]?.id ?? null;

  // Scroll the deep-linked session card into view once when opening a session in a new tab
  useEffect(() => {
    if (hasScrolledInitialRef.current || !selectedSessionId || sessions.length === 0) return;
    const listEl = listRef.current;
    if (!listEl) return;
    const card = listEl.querySelector<HTMLDivElement>(`[data-session-id="${selectedSessionId}"]`);
    if (card) {
      hasScrolledInitialRef.current = true;
      card.scrollIntoView({ block: 'center', behavior: 'auto' });
    }
  }, [selectedSessionId, sessions.length]);

  useEffect(() => {
    if (!activeId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    api
      .getSessionDetail(activeId)
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch(() => {
        if (!cancelled) setDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeId, sessions]);

  if (sessions.length === 0) {
    return (
      <div className="empty-state">
        <GitBranch size={28} color="var(--text-3)" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('sessions.emptyTitle')}</div>
        <div style={{ fontSize: 12.5 }}>{t('sessions.emptyDesc')}</div>
      </div>
    );
  }

  const states = Array.from(new Set(sessions.map((s) => s.state)));

  return (
    <div className="sessions-workspace">
      {/* Left: Connection / Session List */}
      <div className="session-list-col">
        <div className="pane-header" style={{ height: 'auto', padding: '10px 12px', flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="pane-title">
              <GitBranch size={13} /> {t('sessions.listTitle', { count: filtered.length })}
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

        <div style={{ flex: 1, overflow: 'auto' }} ref={listRef}>
          {filtered.map((s) => {
            const isSel = s.id === activeId;
            const pCol = protocolColor(s.protocol);
            const c2sPct = s.bytesTotal > 0 ? Math.round((s.bytesC2S / s.bytesTotal) * 100) : 50;
            return (
              <div
                key={s.id}
                data-session-id={s.id}
                className={`session-card ${isSel ? 'selected' : ''}`}
                style={{ borderLeftColor: s.color }}
                onClick={() => onSelectSession(s.id)}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span className="mono" style={{ fontWeight: 700, color: s.color }}>
                      #S{s.id}
                    </span>
                    <span className="proto-pill" style={{ color: pCol, background: `${pCol}20` }}>
                      {s.protocol}
                    </span>
                    <span className={`badge ${stateBadgeClass(s.state)}`}>{s.state}</span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                      {s.packetCount} pkts · {formatBytes(s.bytesTotal)}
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

                <div className="mono" style={{ fontSize: 11.5, marginTop: 6, color: 'var(--text-0)' }}>
                  {s.clientIp}
                  {s.clientPort ? `:${s.clientPort}` : ''} <span style={{ color: 'var(--text-3)' }}>↔</span> {s.serverIp}
                  {s.serverPort ? `:${s.serverPort}` : ''}
                </div>

                {s.hostName && (
                  <div style={{ fontSize: 11.5, color: 'var(--accent)', marginTop: 3, fontFamily: 'var(--mono)' }}>
                    {s.hostName}
                  </div>
                )}

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 7, gap: 8 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--text-3)' }}>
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
                    }}
                    title={`Client→Server ${formatBytes(s.bytesC2S)} / Server→Client ${formatBytes(s.bytesS2C)}`}
                  >
                    <div style={{ width: `${c2sPct}%`, height: '100%', background: '#38bdf8' }} />
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Right: Visual Connection Sequence Timeline */}
      <div className="flow-col">
        {detail ? (
          <>
            <div className="pane-header" style={{ height: 46, padding: '0 16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span className="mono" style={{ fontWeight: 700, fontSize: 14, color: detail.color }}>
                  Session #S{detail.id}
                </span>
                <span className={`badge ${stateBadgeClass(detail.state)}`}>{detail.state}</span>
                {detail.hostName && (
                  <span className="mono" style={{ fontSize: 12, color: 'var(--text-1)' }}>
                    {detail.hostName}
                  </span>
                )}
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
                  Duration {formatMs(detail.durationMs)}
                  {detail.handshakeMs ? ` · Handshake ${formatMs(detail.handshakeMs)}` : ''}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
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
                  <MessageSquareText size={12} /> {t('sessions.followStream', { count: detail.chunks?.length ?? 0 })}
                </button>
              </div>
            </div>

            <div className="flow-canvas">
              <div className="swimlane-header">
                <div className="endpoint-box" style={{ borderColor: '#38bdf855' }}>
                  <div className="endpoint-role" style={{ color: 'var(--accent)' }}>
                    Client / Initiator
                  </div>
                  <div className="endpoint-addr">
                    {detail.clientIp}
                    {detail.clientPort ? `:${detail.clientPort}` : ''}
                  </div>
                </div>

                <div style={{ textAlign: 'center', fontSize: 11.5, color: 'var(--text-2)' }}>
                  {t('sessions.flowTitle', { count: detail.events.length })}
                  <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>
                    {t('sessions.flowHint')}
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
                </div>
              </div>

              <div>
                {detail.events.map((ev) => {
                  const isC2S = ev.direction === 'c2s';
                  const hasAnom = (ev.anomalies?.length ?? 0) > 0;
                  const lineColor = hasAnom ? '#fb7185' : isC2S ? '#38bdf8' : '#34d399';

                  return (
                    <div
                      key={ev.packetId}
                      className={`flow-row ${hasAnom ? 'flow-anomaly' : ''}`}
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

                      <div className="arrow-track">
                        <div className="arrow-meta">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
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

                        <div className="arrow-line-wrap">
                          {!isC2S && <ArrowLeft size={15} color={lineColor} style={{ marginRight: -3 }} />}
                          <div
                            className="arrow-line"
                            style={{
                              background: lineColor,
                              opacity: hasAnom ? 0.95 : 0.78,
                            }}
                          />
                          {isC2S && <ArrowRight size={15} color={lineColor} style={{ marginLeft: -3 }} />}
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
              </div>
            </div>
          </>
        ) : (
          <div className="empty-state">{t('sessions.selectPrompt')}</div>
        )}
      </div>
    </div>
  );
};
