import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, ArrowRight, Bookmark, FolderOpen, GitBranch, Link2, MessageSquareText, Radio } from 'lucide-react';
import { formatTimestamp, phaseBadgeClass, protocolColor, relationBadgeInfo } from '../api';
import { useI18n } from '../i18n';
import type { PacketSummary } from '../types';

interface PacketTableProps {
  totalRows: number;
  getRow: (index: number) => PacketSummary | undefined;
  selectedId: number | null;
  selectedRowIndex: number | null;
  selectedSessionId?: number;
  relatedPacketId?: number;
  selectedRelationType?: string;
  pendingScrollIndex: number | null;
  onPendingScrollDone: () => void;
  onVisibleRangeChange: (startIdx: number, endIdx: number) => void;
  onSelectPacket: (id: number, rowIndex: number) => void;
  onToggleMark: (id: number) => void;
  onFilterSession: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
  onOpenSessionFlow: (sessionId: number) => void;
  onOpenLiveCapture: () => void;
  onOpenFilePicker: () => void;
}

type ColKey =
  | 'no'
  | 'timestamp'
  | 'time'
  | 'session'
  | 'source'
  | 'destination'
  | 'proto'
  | 'phase'
  | 'len'
  | 'info'
  | 'actions';

const DEFAULT_COL_WIDTHS: Record<ColKey, number> = {
  no: 58,
  timestamp: 174,
  time: 82,
  session: 72,
  source: 180,
  destination: 180,
  proto: 72,
  phase: 96,
  len: 58,
  info: 320,
  actions: 92,
};

const COL_WIDTHS_KEY = 'wireremora.colWidths.v1';
const ROW_HEIGHT = 29;
const HEADER_HEIGHT = 29;
const OVERSCAN = 16;

function loadColWidths(): Record<ColKey, number> {
  try {
    const raw = localStorage.getItem(COL_WIDTHS_KEY);
    if (!raw) return { ...DEFAULT_COL_WIDTHS };
    const parsed = JSON.parse(raw) as Partial<Record<ColKey, number>>;
    const out = { ...DEFAULT_COL_WIDTHS };
    (Object.keys(DEFAULT_COL_WIDTHS) as ColKey[]).forEach((k) => {
      const v = parsed[k];
      if (typeof v === 'number' && Number.isFinite(v) && v >= 36 && v <= 1200) {
        out[k] = v;
      }
    });
    return out;
  } catch {
    return { ...DEFAULT_COL_WIDTHS };
  }
}

function calcTotalWidth(w: Record<ColKey, number>): number {
  return (
    34 +
    w.no +
    w.timestamp +
    w.time +
    w.session +
    w.source +
    w.destination +
    w.proto +
    w.phase +
    w.len +
    w.info +
    w.actions
  );
}

export const PACKET_SCROLL_KEY = 'wireremora.packetScrollTop';

export const PacketTable: React.FC<PacketTableProps> = ({
  totalRows,
  getRow,
  selectedId,
  selectedRowIndex,
  selectedSessionId,
  relatedPacketId,
  selectedRelationType,
  pendingScrollIndex,
  onPendingScrollDone,
  onVisibleRangeChange,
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
  const tableRef = useRef<HTMLTableElement>(null);
  const colRefs = useRef<Partial<Record<ColKey, HTMLTableColElement | null>>>({});
  const lastScrolledRowRef = useRef<number | null>(selectedRowIndex);
  const hasRestoredScrollRef = useRef<boolean>(false);
  const saveScrollTimerRef = useRef<number | null>(null);

  const [colWidths, setColWidths] = useState<Record<ColKey, number>>(() => loadColWidths());
  const colWidthsRef = useRef(colWidths);
  colWidthsRef.current = colWidths;
  const [resizingCol, setResizingCol] = useState<ColKey | null>(null);

  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(500);

  // Observe container height for accurate virtualization window
  useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    setViewportHeight(el.clientHeight || 500);
    const ro = new ResizeObserver((entries) => {
      const h = entries[0]?.contentRect.height;
      if (h && h > 0) setViewportHeight(h);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      if (saveScrollTimerRef.current !== null) clearTimeout(saveScrollTimerRef.current);
    };
  }, [totalRows === 0]);

  // Direct DOM column resizing with zero React re-renders during drag; commits once on pointerup
  const startColResize = (col: ColKey, e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const baseWidths = { ...colWidthsRef.current };
    const startW = baseWidths[col];
    const baseTotal = calcTotalWidth(baseWidths);
    const minW = col === 'info' ? 120 : 40;
    let latestW = startW;
    let rafPending = false;
    setResizingCol(col);

    const applyDomWidth = () => {
      rafPending = false;
      const colEl = colRefs.current[col];
      if (colEl) colEl.style.width = `${latestW}px`;
      if (tableRef.current) {
        tableRef.current.style.width = `${baseTotal - startW + latestW}px`;
      }
    };

    const onMove = (ev: PointerEvent) => {
      latestW = Math.min(1200, Math.max(minW, Math.round(startW + (ev.clientX - startX))));
      if (!rafPending) {
        rafPending = true;
        requestAnimationFrame(applyDomWidth);
      }
    };

    const onUp = () => {
      setResizingCol(null);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      const nextWidths = { ...colWidthsRef.current, [col]: latestW };
      setColWidths(nextWidths);
      try {
        localStorage.setItem(COL_WIDTHS_KEY, JSON.stringify(nextWidths));
      } catch {
        // ignore
      }
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const resetColWidth = (col: ColKey) => {
    const nextWidths = { ...colWidthsRef.current, [col]: DEFAULT_COL_WIDTHS[col] };
    setColWidths(nextWidths);
    try {
      localStorage.setItem(COL_WIDTHS_KEY, JSON.stringify(nextWidths));
    } catch {
      // ignore
    }
  };

  const scrollToRowIndex = (idx: number, mode: 'center' | 'nearest') => {
    const container = scrollContainerRef.current;
    if (!container) return;
    const viewH = Math.max(ROW_HEIGHT, container.clientHeight - HEADER_HEIGHT);
    const rowTop = idx * ROW_HEIGHT;
    const rowBottom = rowTop + ROW_HEIGHT;
    let nextTop = container.scrollTop;

    if (mode === 'center') {
      nextTop = Math.max(0, Math.round(rowTop - viewH / 2 + ROW_HEIGHT / 2));
    } else {
      if (rowTop < container.scrollTop) {
        nextTop = rowTop;
      } else if (rowBottom > container.scrollTop + viewH) {
        nextTop = rowBottom - viewH;
      } else {
        return;
      }
    }

    container.scrollTop = nextTop;
    setScrollTop(nextTop);
    try {
      sessionStorage.setItem(PACKET_SCROLL_KEY, String(Math.round(nextTop)));
    } catch {
      // ignore
    }
  };

  // Restore saved scroll position once after rows become available
  useEffect(() => {
    if (hasRestoredScrollRef.current || totalRows === 0) return;
    if (pendingScrollIndex !== null) {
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
        const clamped = Math.min(savedTop, Math.max(0, totalRows * ROW_HEIGHT - viewportHeight));
        container.scrollTop = clamped;
        setScrollTop(clamped);
      } else if (selectedRowIndex !== null && selectedRowIndex >= 0 && selectedRowIndex < totalRows) {
        scrollToRowIndex(selectedRowIndex, 'center');
      }
    });
    return () => cancelAnimationFrame(rafId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [totalRows, pendingScrollIndex]);

  // Explicit jump (from Sessions Flow, Search, Marks) or active keyboard selection change
  useEffect(() => {
    if (pendingScrollIndex !== null && pendingScrollIndex >= 0 && pendingScrollIndex < totalRows) {
      const rafId = requestAnimationFrame(() => {
        scrollToRowIndex(pendingScrollIndex, 'center');
        lastScrolledRowRef.current = pendingScrollIndex;
        onPendingScrollDone();
      });
      return () => cancelAnimationFrame(rafId);
    }

    if (selectedRowIndex === lastScrolledRowRef.current) {
      return;
    }
    lastScrolledRowRef.current = selectedRowIndex;

    if (selectedRowIndex === null || selectedRowIndex < 0 || selectedRowIndex >= totalRows) return;
    const rafId = requestAnimationFrame(() => {
      scrollToRowIndex(selectedRowIndex, 'nearest');
    });
    return () => cancelAnimationFrame(rafId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedRowIndex, pendingScrollIndex, totalRows, onPendingScrollDone]);

  // Compute virtual visible window
  const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT) + 2;
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIdx = Math.min(totalRows, startIdx + visibleCount + OVERSCAN * 2);

  // Notify parent of visible row range so it can lazily fetch needed 500-row pages
  useEffect(() => {
    if (totalRows > 0 && endIdx > startIdx) {
      onVisibleRangeChange(startIdx, endIdx);
    }
  }, [startIdx, endIdx, totalRows, onVisibleRangeChange]);

  if (totalRows === 0) {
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
  const topPad = startIdx * ROW_HEIGHT;
  const bottomPad = Math.max(0, (totalRows - endIdx) * ROW_HEIGHT);

  const renderResizer = (col: ColKey) => (
    <div
      className={`col-resizer ${resizingCol === col ? 'dragging' : ''}`}
      onPointerDown={(e) => startColResize(col, e)}
      onDoubleClick={() => resetColWidth(col)}
    />
  );

  const totalTableWidth = calcTotalWidth(colWidths);

  const rows: React.ReactNode[] = [];
  for (let rowIdx = startIdx; rowIdx < endIdx; rowIdx++) {
    const p = getRow(rowIdx);
    if (!p) {
      rows.push(
        <tr key={`loading-${rowIdx}`} style={{ opacity: 0.45 }}>
          <td />
          <td className="mono" style={{ color: 'var(--text-3)' }}>
            {rowIdx + 1}
          </td>
          <td colSpan={10} className="mono" style={{ color: 'var(--text-3)', fontSize: 11 }}>
            ···
          </td>
        </tr>,
      );
      continue;
    }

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

    rows.push(
      <tr
        key={p.id}
        data-packet-id={p.id}
        className={rowClasses}
        onClick={() => onSelectPacket(p.id, rowIdx)}
        onDoubleClick={(e) => {
          if ((e.target as HTMLElement)?.closest('button')) return;
          if (p.sessionId) {
            onSelectPacket(p.id, rowIdx);
            onOpenFollowStream(p.sessionId);
          }
        }}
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
        <td className="mono" style={{ color: 'var(--text-1)' }} title={p.timestamp}>
          {formatTimestamp(p.timestamp)}
        </td>
        <td
          className="mono"
          style={{ color: 'var(--text-2)' }}
          title={`${p.relTimeSec.toFixed(6)}s · Δ ${p.deltaMs.toFixed(3)}ms`}
        >
          {p.relTimeSec.toFixed(3)}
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
      </tr>,
    );
  }

  return (
    <div
      className="table-scroll"
      ref={scrollContainerRef}
      onScroll={(e) => {
        const nextTop = e.currentTarget.scrollTop;
        setScrollTop(nextTop);
        if (!hasRestoredScrollRef.current) return;
        if (saveScrollTimerRef.current !== null) clearTimeout(saveScrollTimerRef.current);
        saveScrollTimerRef.current = window.setTimeout(() => {
          saveScrollTimerRef.current = null;
          try {
            sessionStorage.setItem(PACKET_SCROLL_KEY, String(Math.round(nextTop)));
          } catch {
            // ignore
          }
        }, 120);
      }}
    >
      <table ref={tableRef} className="pkt-table" style={{ width: totalTableWidth, minWidth: '100%' }}>
        <colgroup>
          <col style={{ width: 34 }} />
          <col ref={(el) => { colRefs.current.no = el; }} style={{ width: colWidths.no }} />
          <col ref={(el) => { colRefs.current.timestamp = el; }} style={{ width: colWidths.timestamp }} />
          <col ref={(el) => { colRefs.current.time = el; }} style={{ width: colWidths.time }} />
          <col ref={(el) => { colRefs.current.session = el; }} style={{ width: colWidths.session }} />
          <col ref={(el) => { colRefs.current.source = el; }} style={{ width: colWidths.source }} />
          <col ref={(el) => { colRefs.current.destination = el; }} style={{ width: colWidths.destination }} />
          <col ref={(el) => { colRefs.current.proto = el; }} style={{ width: colWidths.proto }} />
          <col ref={(el) => { colRefs.current.phase = el; }} style={{ width: colWidths.phase }} />
          <col ref={(el) => { colRefs.current.len = el; }} style={{ width: colWidths.len }} />
          <col ref={(el) => { colRefs.current.info = el; }} style={{ width: colWidths.info }} />
          <col ref={(el) => { colRefs.current.actions = el; }} style={{ width: colWidths.actions }} />
        </colgroup>
        <thead>
          <tr>
            <th style={{ textAlign: 'center' }} title={t('table.colMarkTitle')}>★</th>
            <th>No.{renderResizer('no')}</th>
            <th>Timestamp{renderResizer('timestamp')}</th>
            <th>Time (s){renderResizer('time')}</th>
            <th>Session{renderResizer('session')}</th>
            <th>Source{renderResizer('source')}</th>
            <th>Destination{renderResizer('destination')}</th>
            <th>Proto{renderResizer('proto')}</th>
            <th>Phase{renderResizer('phase')}</th>
            <th>Len{renderResizer('len')}</th>
            <th>Info / Connectivity{renderResizer('info')}</th>
            <th style={{ textAlign: 'right' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {topPad > 0 && (
            <tr className="virtual-spacer" aria-hidden="true">
              <td colSpan={12} style={{ height: topPad, padding: 0 }} />
            </tr>
          )}
          {rows}
          {bottomPad > 0 && (
            <tr className="virtual-spacer" aria-hidden="true">
              <td colSpan={12} style={{ height: bottomPad, padding: 0 }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
};
