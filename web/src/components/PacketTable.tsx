import React, { useEffect, useRef } from 'react';
import { AlertTriangle, ArrowRight, Bookmark, FolderOpen, GitBranch, Link2, MessageSquareText, Radio } from 'lucide-react';
import { phaseBadgeClass, protocolColor, relationBadgeInfo } from '../api';
import { useI18n } from '../i18n';
import type { PacketSummary } from '../types';

interface PacketTableProps {
  packets: PacketSummary[];
  selectedId: number | null;
  selectedSessionId?: number;
  relatedPacketId?: number;
  selectedRelationType?: string;
  pendingScrollId: number | null;
  onPendingScrollDone: () => void;
  onSelectPacket: (id: number) => void;
  onToggleMark: (id: number) => void;
  onFilterSession: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
  onOpenSessionFlow: (sessionId: number) => void;
  onOpenLiveCapture: () => void;
  onOpenFilePicker: () => void;
}

export const PACKET_SCROLL_KEY = 'wireremora.packetScrollTop';

export const PacketTable: React.FC<PacketTableProps> = ({
  packets,
  selectedId,
  selectedSessionId,
  relatedPacketId,
  selectedRelationType,
  pendingScrollId,
  onPendingScrollDone,
  onSelectPacket,
  onToggleMark,
  onFilterSession,
  onOpenFollowStream,
  onOpenSessionFlow,
  onOpenLiveCapture,
  onOpenFilePicker,
}) => {
  const { lang, t } = useI18n();
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const lastScrolledIdRef = useRef<number | null>(selectedId);
  const hasRestoredScrollRef = useRef<boolean>(false);

  // Restore saved scroll position once after packets load (survives browser refresh & tab switches)
  useEffect(() => {
    if (hasRestoredScrollRef.current || packets.length === 0) return;
    if (pendingScrollId !== null) {
      hasRestoredScrollRef.current = true;
      return;
    }
    const container = scrollContainerRef.current;
    if (!container) return;

    hasRestoredScrollRef.current = true;
    const rawSaved = sessionStorage.getItem(PACKET_SCROLL_KEY);
    const savedTop = rawSaved !== null ? Number(rawSaved) : NaN;

    const rafId = requestAnimationFrame(() => {
      if (Number.isFinite(savedTop) && savedTop > 0) {
        container.scrollTop = savedTop;
      } else if (selectedId) {
        const row = container.querySelector<HTMLTableRowElement>(`tr[data-packet-id="${selectedId}"]`);
        if (row) row.scrollIntoView({ block: 'center', behavior: 'auto' });
      }
    });
    return () => cancelAnimationFrame(rafId);
  }, [packets.length, pendingScrollId, selectedId]);

  // Only scroll on explicit cross-view jumps (pendingScrollId) or when the user actively changes selection.
  // Never disturb scroll position when new live packets arrive while browsing!
  useEffect(() => {
    const container = scrollContainerRef.current;
    if (!container) return;

    if (pendingScrollId !== null) {
      const rafId = requestAnimationFrame(() => {
        const row = container.querySelector<HTMLTableRowElement>(`tr[data-packet-id="${pendingScrollId}"]`);
        if (!row) return;
        row.scrollIntoView({ block: 'center', behavior: 'auto' });
        sessionStorage.setItem(PACKET_SCROLL_KEY, String(Math.round(container.scrollTop)));
        lastScrolledIdRef.current = pendingScrollId;
        onPendingScrollDone();
      });
      return () => cancelAnimationFrame(rafId);
    }

    if (selectedId === lastScrolledIdRef.current) {
      return;
    }
    lastScrolledIdRef.current = selectedId;

    if (!selectedId) return;
    const rafId = requestAnimationFrame(() => {
      const row = container.querySelector<HTMLTableRowElement>(`tr[data-packet-id="${selectedId}"]`);
      if (!row) return;
      const cRect = container.getBoundingClientRect();
      const rRect = row.getBoundingClientRect();
      const headerOffset = 30;
      if (rRect.top < cRect.top + headerOffset || rRect.bottom > cRect.bottom) {
        row.scrollIntoView({ block: 'nearest', behavior: 'auto' });
        sessionStorage.setItem(PACKET_SCROLL_KEY, String(Math.round(container.scrollTop)));
      }
    });
    return () => cancelAnimationFrame(rafId);
  }, [selectedId, pendingScrollId, packets, onPendingScrollDone]);

  if (packets.length === 0) {
    return (
      <div className="empty-state">
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('table.emptyTitle')}</div>
        <div style={{ fontSize: 12.5, maxWidth: 460 }}>{t('table.emptyDesc')}</div>
        <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
          <button className="btn btn-primary" onClick={onOpenLiveCapture}>
            <Radio size={14} /> {t('table.startLiveBtn')}
          </button>
          <button className="btn" onClick={onOpenFilePicker}>
            <FolderOpen size={14} /> {t('table.openFileBtn')}
          </button>
        </div>
      </div>
    );
  }

  const relInfo = relationBadgeInfo(selectedRelationType, selectedId, lang);

  return (
    <div
      className="table-scroll"
      ref={scrollContainerRef}
      onScroll={(e) => {
        if (!hasRestoredScrollRef.current) return;
        try {
          sessionStorage.setItem(PACKET_SCROLL_KEY, String(Math.round(e.currentTarget.scrollTop)));
        } catch {
          // ignore
        }
      }}
    >
      <table className="pkt-table">
        <thead>
          <tr>
            <th style={{ width: 34, textAlign: 'center' }} title={t('table.colMarkTitle')}>★</th>
            <th style={{ width: 58 }}>No.</th>
            <th style={{ width: 106 }}>Time (s)</th>
            <th style={{ width: 74 }}>Session</th>
            <th style={{ width: 200 }}>Source</th>
            <th style={{ width: 200 }}>Destination</th>
            <th style={{ width: 76 }}>Proto</th>
            <th style={{ width: 102 }}>Phase</th>
            <th style={{ width: 64 }}>Len</th>
            <th>Info / Connectivity</th>
            <th style={{ width: 112, textAlign: 'right' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {packets.map((p) => {
            const isSelected = p.id === selectedId;
            const isSameSession = !isSelected && selectedSessionId && p.sessionId === selectedSessionId;
            const isRelated = !isSelected && Boolean(relatedPacketId) && relatedPacketId === p.id;
            const hasAnomaly = (p.anomalies?.length ?? 0) > 0;
            const pCol = protocolColor(p.protocol);

            const rowClasses = [
              isSelected ? 'row-selected' : '',
              p.marked ? 'row-marked' : '',
              isRelated ? 'row-related' : isSameSession ? 'row-same-session' : '',
              hasAnomaly ? 'row-anomaly' : '',
            ]
              .filter(Boolean)
              .join(' ');

            return (
              <tr
                key={p.id}
                data-packet-id={p.id}
                className={rowClasses}
                onClick={() => onSelectPacket(p.id)}
                style={{
                  boxShadow: p.sessionColor ? `inset 4px 0 0 ${p.sessionColor}` : undefined,
                }}
              >
                <td style={{ padding: '0 2px 0 8px', textAlign: 'center' }}>
                  <button
                    className={`mark-btn ${p.marked ? 'marked' : ''}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      onToggleMark(p.id);
                    }}
                    title={
                      p.marked
                        ? p.markNote
                          ? t('table.markRemoveWithNote', { note: p.markNote })
                          : t('table.markRemove')
                        : t('table.markAdd')
                    }
                  >
                    <Bookmark size={12} fill={p.marked ? 'currentColor' : 'none'} />
                  </button>
                </td>
                <td className="mono" style={{ color: 'var(--text-2)' }}>
                  {p.id}
                </td>
                <td className="mono" style={{ color: 'var(--text-2)' }} title={`Δ ${p.deltaMs.toFixed(3)} ms`}>
                  {p.relTimeSec.toFixed(6)}
                </td>
                <td>
                  {p.sessionId ? (
                    <button
                      className="session-pill"
                      style={{
                        color: p.sessionColor || '#38bdf8',
                        background: `${p.sessionColor || '#38bdf8'}1d`,
                        borderColor: `${p.sessionColor || '#38bdf8'}55`,
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onFilterSession(p.sessionId!);
                      }}
                      title={t('table.filterSessionTitle', { id: p.sessionId! })}
                    >
                      #S{p.sessionId}
                    </button>
                  ) : (
                    <span style={{ color: 'var(--text-3)' }}>—</span>
                  )}
                </td>
                <td className="mono" title={`${p.srcIp}${p.srcPort ? `:${p.srcPort}` : ''}`}>
                  <span>{p.srcIp || '—'}</span>
                  {p.srcPort ? <span style={{ color: 'var(--text-3)' }}>:{p.srcPort}</span> : null}
                </td>
                <td className="mono" title={`${p.dstIp}${p.dstPort ? `:${p.dstPort}` : ''}`}>
                  <span style={{ color: 'var(--text-3)', marginRight: 4 }}>
                    <ArrowRight size={10} style={{ display: 'inline', verticalAlign: 'middle' }} />
                  </span>
                  <span>{p.dstIp || '—'}</span>
                  {p.dstPort ? <span style={{ color: 'var(--text-3)' }}>:{p.dstPort}</span> : null}
                </td>
                <td>
                  <span className="proto-pill" style={{ color: pCol, background: `${pCol}20` }}>
                    {p.protocol}
                  </span>
                </td>
                <td>
                  {p.sessionPhase ? (
                    <span className={`badge ${phaseBadgeClass(p.sessionPhase)}`}>{p.sessionPhase}</span>
                  ) : (
                    <span style={{ color: 'var(--text-3)' }}>—</span>
                  )}
                </td>
                <td className="mono" style={{ color: 'var(--text-2)' }}>
                  {p.length}
                </td>
                <td title={p.info}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, overflow: 'hidden' }}>
                    {p.marked && p.markNote && (
                      <span className="badge badge-amber" title={t('table.markNoteTitle', { note: p.markNote })}>
                        <Bookmark size={9} fill="currentColor" />
                        {p.markNote}
                      </span>
                    )}
                    {hasAnomaly && (
                      <span className="badge badge-red" title={p.anomalies?.join(', ')}>
                        <AlertTriangle size={10} />
                        {p.anomalies![0]}
                      </span>
                    )}
                    {isRelated && (
                      <span className="badge badge-violet" title={relInfo.tooltip}>
                        <Link2 size={10} />
                        {relInfo.label}
                      </span>
                    )}
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{p.info}</span>
                  </div>
                </td>
                <td style={{ textAlign: 'right' }}>
                  {p.sessionId ? (
                    <div style={{ display: 'inline-flex', gap: 4 }}>
                      <button
                        className="btn btn-xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenSessionFlow(p.sessionId!);
                        }}
                        title={t('table.openFlowTitle')}
                      >
                        <GitBranch size={11} />
                      </button>
                      <button
                        className="btn btn-xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenFollowStream(p.sessionId!);
                        }}
                        title={t('table.followStreamTitle')}
                      >
                        <MessageSquareText size={11} />
                      </button>
                    </div>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};
