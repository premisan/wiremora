import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  Filter,
  Trash2,
  X,
} from 'lucide-react';
import { protocolColor } from '../api';
import { type I18nKey, useI18n } from '../i18n';

export interface FilterDynamicHints {
  ips: string[];
  ports: number[];
  hosts: string[];
  sessionIds: number[];
}

interface FilterBarProps {
  filterExpr: string;
  onApplyFilter: (expr: string) => void;
  protocolFilter: string;
  onProtocolFilter: (proto: string) => void;
  anomalyOnly: boolean;
  onToggleAnomaly: () => void;
  markedOnly: boolean;
  onToggleMarked: () => void;
  markedCount: number;
  onPrevMark: () => void;
  onNextMark: () => void;
  sessionFilter: number | null;
  onClearSessionFilter: () => void;
  matchedCount: number;
  totalCount: number;
  hasActiveFilter: boolean;
  exporting?: boolean;
  onExportFiltered: () => void;
  filterError: string;
  dynamicHints: FilterDynamicHints;
}

interface Suggestion {
  insert: string;
  label: string;
  desc: string;
  replaceStart: number;
}

const HISTORY_KEY = 'wiremora.filterHistory.v1';
const MAX_HISTORY = 30;
const QUICK_PROTOS = ['HTTP', 'TLS', 'WS', 'DNS', 'TCP', 'UDP', 'ICMP', 'ARP', 'SYSLOG'];

const STATIC_SUGGESTIONS: { insert: string; label: string; descKey: I18nKey }[] = [
  { insert: 'http', label: 'http', descKey: 'fs.http' },
  { insert: 'tls', label: 'tls', descKey: 'fs.tls' },
  { insert: 'dns', label: 'dns', descKey: 'fs.dns' },
  { insert: 'ws', label: 'ws', descKey: 'fs.ws' },
  { insert: 'tcp', label: 'tcp', descKey: 'fs.tcp' },
  { insert: 'udp', label: 'udp', descKey: 'fs.udp' },
  { insert: 'icmp', label: 'icmp', descKey: 'fs.icmp' },
  { insert: 'arp', label: 'arp', descKey: 'fs.arp' },
  { insert: 'marked', label: 'marked', descKey: 'fs.marked' },
  { insert: 'anomaly', label: 'anomaly', descKey: 'fs.anomaly' },
  { insert: 'retrans', label: 'retrans', descKey: 'fs.retrans' },
  { insert: 'ip == ', label: 'ip == <addr>', descKey: 'fs.ip' },
  { insert: 'ip.src == ', label: 'ip.src == <addr>', descKey: 'fs.ipSrc' },
  { insert: 'ip.dst == ', label: 'ip.dst == <addr>', descKey: 'fs.ipDst' },
  { insert: 'port == ', label: 'port == <num>', descKey: 'fs.port' },
  { insert: 'tcp.port == ', label: 'tcp.port == <num>', descKey: 'fs.tcpPort' },
  { insert: 'udp.port == ', label: 'udp.port == <num>', descKey: 'fs.udpPort' },
  { insert: 'session == ', label: 'session == <id>', descKey: 'fs.session' },
  { insert: 'state == ', label: 'state == <state>', descKey: 'fs.state' },
  { insert: 'phase == ', label: 'phase == <phase>', descKey: 'fs.phase' },
  { insert: 'http.status >= ', label: 'http.status >= <code>', descKey: 'fs.httpStatus' },
  { insert: 'http.method == ', label: 'http.method == <GET|POST>', descKey: 'fs.httpMethod' },
  { insert: 'http.uri contains ', label: 'http.uri contains "<path>"', descKey: 'fs.httpUri' },
  { insert: 'http.host contains ', label: 'http.host contains "<host>"', descKey: 'fs.httpHost' },
  { insert: 'dns.qry contains ', label: 'dns.qry contains "<domain>"', descKey: 'fs.dnsQry' },
  { insert: 'tls.sni contains ', label: 'tls.sni contains "<sni>"', descKey: 'fs.tlsSni' },
  { insert: 'tcp.flags.syn == 1', label: 'tcp.flags.syn == 1', descKey: 'fs.tcpSyn' },
  { insert: 'tcp.flags.rst == 1', label: 'tcp.flags.rst == 1', descKey: 'fs.tcpRst' },
  { insert: 'tcp.flags.fin == 1', label: 'tcp.flags.fin == 1', descKey: 'fs.tcpFin' },
  { insert: 'len > ', label: 'len > <bytes>', descKey: 'fs.len' },
  { insert: 'payload.len > ', label: 'payload.len > <bytes>', descKey: 'fs.payloadLen' },
  { insert: 'contains ""', label: 'contains "<text>"', descKey: 'fs.contains' },
  { insert: 'payload contains ""', label: 'payload contains "<text>"', descKey: 'fs.payloadContains' },
  { insert: 'info contains ""', label: 'info contains "<text>"', descKey: 'fs.infoContains' },
];

function loadFilterHistory(): string[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function saveFilterHistory(items: string[]) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)));
  } catch {
    // ignore quota errors
  }
}

function buildSuggestions(
  text: string,
  hints: FilterDynamicHints,
  t: (key: I18nKey) => string,
): Suggestion[] {
  const cmpMatch = text.match(/([a-zA-Z0-9_.]+)\s*(==|!=|>=|<=|>|<|contains)\s*([^\s()]*)$/);
  if (cmpMatch) {
    const field = cmpMatch[1].toLowerCase();
    const op = cmpMatch[2].toLowerCase();
    const partial = cmpMatch[3].replace(/^["']/, '').toLowerCase();
    const replaceStart = text.length - cmpMatch[3].length;

    let candidates: { val: string; desc: string }[] = [];
    if (field === 'ip' || field === 'ip.addr' || field === 'ip.src' || field === 'ip.dst' || field === 'src' || field === 'dst') {
      candidates = hints.ips.map((ip) => ({ val: ip, desc: t('fs.dynIp') }));
    } else if (field === 'port' || field === 'tcp.port' || field === 'udp.port' || field === 'src.port' || field === 'dst.port') {
      candidates = hints.ports.map((p) => ({ val: String(p), desc: t('fs.dynPort') }));
    } else if (field === 'session' || field === 'stream' || field === 'tcp.stream') {
      candidates = hints.sessionIds.slice(0, 15).map((id) => ({ val: String(id), desc: `Session #S${id}` }));
    } else if (field === 'state' || field === 'session.state') {
      candidates = ['ESTABLISHED', 'CLOSED', 'RESET', 'SYN_SENT', 'CLOSING', 'ACTIVE', 'COMPLETE'].map((v) => ({
        val: v,
        desc: t('fs.dynState'),
      }));
    } else if (field === 'phase' || field === 'session.phase') {
      candidates = ['HANDSHAKE', 'ESTABLISHED', 'DATA', 'REQ', 'RES', 'CLOSING', 'CLOSED', 'RESET', 'RETRANS'].map((v) => ({
        val: v,
        desc: t('fs.dynPhase'),
      }));
    } else if (field === 'http.method' || field === 'http.request.method') {
      candidates = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map((v) => ({
        val: v,
        desc: t('fs.dynHttpMethod'),
      }));
    } else if (field === 'http.status' || field === 'http.response.code') {
      candidates = ['200', '201', '204', '301', '302', '400', '401', '403', '404', '500', '502', '503'].map((v) => ({
        val: v,
        desc: t('fs.dynHttpStatus'),
      }));
    } else if (field === 'tls.sni' || field === 'http.host' || field === 'host' || field === 'dns.qry') {
      candidates = hints.hosts.map((h) => ({
        val: op === 'contains' ? `"${h}"` : h,
        desc: t('fs.dynHost'),
      }));
    }

    if (candidates.length > 0) {
      return candidates
        .filter((c) => c.val.toLowerCase().includes(partial))
        .slice(0, 12)
        .map((c) => ({
          insert: c.val,
          label: c.val,
          desc: c.desc,
          replaceStart,
        }));
    }
  }

  if (/\S\s+$/.test(text) && !/(&&|\|\||!|\(|and|or|not|==|!=|>=|<=|>|<|contains)\s+$/i.test(text)) {
    const start = text.length;
    return [
      { insert: '&& ', label: '&&', desc: t('fs.and'), replaceStart: start },
      { insert: '|| ', label: '||', desc: t('fs.or'), replaceStart: start },
      { insert: '&& !', label: '&& !', desc: t('fs.andNot'), replaceStart: start },
    ];
  }

  const tokMatch = text.match(/([a-zA-Z0-9_.]*)$/);
  const partial = (tokMatch?.[1] || '').toLowerCase();
  const replaceStart = text.length - partial.length;

  return STATIC_SUGGESTIONS.map((s) => ({
    insert: s.insert,
    label: s.label,
    desc: t(s.descKey),
    replaceStart,
  }))
    .filter(
      (s) =>
        partial === '' ||
        s.label.toLowerCase().includes(partial) ||
        s.insert.toLowerCase().includes(partial) ||
        s.desc.toLowerCase().includes(partial),
    )
    .slice(0, 12);
}

export const FilterBar: React.FC<FilterBarProps> = ({
  filterExpr,
  onApplyFilter,
  protocolFilter,
  onProtocolFilter,
  anomalyOnly,
  onToggleAnomaly,
  markedOnly,
  onToggleMarked,
  markedCount,
  onPrevMark,
  onNextMark,
  sessionFilter,
  onClearSessionFilter,
  matchedCount,
  totalCount,
  hasActiveFilter,
  exporting = false,
  onExportFiltered,
  filterError,
  dynamicHints,
}) => {
  const { t } = useI18n();
  const [draft, setDraft] = useState(filterExpr);
  const [history, setHistory] = useState<string[]>(() => loadFilterHistory());
  const [dropdownMode, setDropdownMode] = useState<'none' | 'suggest' | 'history'>('none');
  const [activeIdx, setActiveIdx] = useState(-1);
  const anchorRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setDraft(filterExpr);
  }, [filterExpr]);

  useEffect(() => {
    const onMouseDown = (e: MouseEvent) => {
      if (anchorRef.current && !anchorRef.current.contains(e.target as Node)) {
        setDropdownMode('none');
      }
    };
    window.addEventListener('mousedown', onMouseDown);
    return () => window.removeEventListener('mousedown', onMouseDown);
  }, []);

  const suggestions = useMemo(() => buildSuggestions(draft, dynamicHints, t), [draft, dynamicHints, t]);

  const recordHistory = (expr: string) => {
    const trimmed = expr.trim();
    if (!trimmed) return;
    setHistory((prev) => {
      const next = [trimmed, ...prev.filter((h) => h !== trimmed)].slice(0, MAX_HISTORY);
      saveFilterHistory(next);
      return next;
    });
  };

  const applyAndRecord = (expr: string) => {
    const trimmed = expr.trim();
    setDraft(trimmed);
    if (trimmed) recordHistory(trimmed);
    onApplyFilter(trimmed);
    setDropdownMode('none');
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    applyAndRecord(draft);
  };

  const acceptSuggestion = (s: Suggestion) => {
    const next = draft.slice(0, s.replaceStart) + s.insert;
    setDraft(next);
    setActiveIdx(0);
    inputRef.current?.focus();
    if (s.insert.endsWith('""')) {
      requestAnimationFrame(() => {
        const pos = next.length - 1;
        inputRef.current?.setSelectionRange(pos, pos);
      });
    }
  };

  const removeHistoryItem = (item: string) => {
    setHistory((prev) => {
      const next = prev.filter((h) => h !== item);
      saveFilterHistory(next);
      return next;
    });
  };

  const clearHistory = () => {
    setHistory([]);
    saveFilterHistory([]);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (dropdownMode === 'suggest' && suggestions.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIdx((i) => (i + 1) % suggestions.length);
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => (i - 1 + suggestions.length) % suggestions.length);
        return;
      }
      if (e.key === 'Tab') {
        e.preventDefault();
        acceptSuggestion(suggestions[activeIdx] || suggestions[0]);
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        setDropdownMode('none');
        return;
      }
    } else if (dropdownMode === 'history' && history.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIdx((i) => (i < 0 ? 0 : (i + 1) % history.length));
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => (i <= 0 ? history.length - 1 : i - 1));
        return;
      }
      if (e.key === 'Enter' && activeIdx >= 0 && history[activeIdx]) {
        e.preventDefault();
        applyAndRecord(history[activeIdx]);
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        setDropdownMode('none');
        setActiveIdx(-1);
        return;
      }
    } else if (e.key === 'ArrowUp' && draft.trim() === '' && history.length > 0) {
      e.preventDefault();
      setDropdownMode('history');
      setActiveIdx(0);
    } else if (e.key === ' ' && e.ctrlKey) {
      e.preventDefault();
      setDropdownMode('suggest');
      setActiveIdx(0);
    }
  };

  return (
    <div className="filterbar">
      <form className="filter-row" onSubmit={submit}>
        <div className="dropdown-anchor" ref={anchorRef}>
          <div className={`filter-input-wrap ${filterError ? 'invalid' : ''}`}>
            <Filter size={14} color={filterError ? 'var(--rose)' : 'var(--text-3)'} />
            <input
              ref={inputRef}
              className="filter-input"
              value={draft}
              onFocus={() => {
                const openHistory = draft.trim() === '' && history.length > 0;
                setActiveIdx(openHistory ? -1 : 0);
                setDropdownMode(openHistory ? 'history' : 'suggest');
              }}
              onChange={(e) => {
                setDraft(e.target.value);
                setActiveIdx(0);
                setDropdownMode('suggest');
              }}
              onKeyDown={handleKeyDown}
              placeholder={t('filter.placeholder')}
            />
            {draft && (
              <button
                type="button"
                onClick={() => {
                  setDraft('');
                  onApplyFilter('');
                  inputRef.current?.focus();
                }}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-3)' }}
                title={t('filter.clear')}
              >
                <X size={14} />
              </button>
            )}
            <button
              type="button"
              className="btn btn-xs"
              style={{
                border: 'none',
                background: dropdownMode === 'history' ? 'var(--bg-3)' : 'transparent',
                color: history.length > 0 ? 'var(--text-2)' : 'var(--text-3)',
              }}
              onClick={() => {
                setActiveIdx(-1);
                setDropdownMode((m) => (m === 'history' ? 'none' : 'history'));
              }}
              title={t('filter.historyTitle', { count: history.length })}
            >
              <Clock size={12} />
              {history.length > 0 && <span className="mono">{history.length}</span>}
            </button>
          </div>

          {dropdownMode === 'suggest' && suggestions.length > 0 && (
            <div className="dropdown-panel">
              <div className="dropdown-section-header">
                <span>{t('filter.autocompleteHeader')}</span>
                {history.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-xs"
                    style={{ border: 'none', background: 'transparent', color: 'var(--accent)' }}
                    onClick={() => {
                      setActiveIdx(-1);
                      setDropdownMode('history');
                    }}
                  >
                    {t('filter.showHistory', { count: history.length })}
                  </button>
                )}
              </div>
              {suggestions.map((s, idx) => (
                <div
                  key={`${s.label}-${idx}`}
                  className={`dropdown-item ${idx === activeIdx ? 'active' : ''}`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    acceptSuggestion(s);
                  }}
                >
                  <div className="dropdown-item-main">
                    <span className="dropdown-item-code">{s.label}</span>
                    <span className="dropdown-item-desc">{s.desc}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {dropdownMode === 'history' && (
            <div className="dropdown-panel">
              <div className="dropdown-section-header">
                <span>{t('filter.recentFilters')}</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-xs"
                    style={{ border: 'none', background: 'transparent', color: 'var(--accent)' }}
                    onClick={() => {
                      setActiveIdx(0);
                      setDropdownMode('suggest');
                    }}
                  >
                    {t('filter.showAutocomplete')}
                  </button>
                  {history.length > 0 && (
                    <button
                      type="button"
                      className="btn btn-xs"
                      style={{ border: 'none', background: 'transparent', color: 'var(--rose)' }}
                      onClick={clearHistory}
                    >
                      <Trash2 size={11} /> {t('filter.clearAll')}
                    </button>
                  )}
                </div>
              </div>
              {history.length === 0 ? (
                <div style={{ padding: '10px 8px', fontSize: 12, color: 'var(--text-3)' }}>
                  {t('filter.noHistory')}
                </div>
              ) : (
                history.map((item, idx) => (
                  <div
                    key={item}
                    className={`dropdown-item ${idx === activeIdx ? 'active' : ''}`}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      applyAndRecord(item);
                    }}
                  >
                    <div className="dropdown-item-main">
                      <Clock size={12} color="var(--text-3)" />
                      <span className="dropdown-item-code">{item}</span>
                    </div>
                    <button
                      type="button"
                      className="dropdown-delete-btn"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        removeHistoryItem(item);
                      }}
                      title={t('filter.deleteHistory')}
                    >
                      <X size={12} />
                    </button>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        <button type="submit" className="btn btn-primary">
          {t('filter.apply')}
        </button>
        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)', minWidth: 110, textAlign: 'right' }}>
          {matchedCount.toLocaleString()} / {totalCount.toLocaleString()} pkts
        </div>
        <button
          type="button"
          className={`btn btn-export-filtered ${hasActiveFilter && matchedCount > 0 ? 'active' : ''}`}
          disabled={matchedCount <= 0 || exporting}
          onClick={onExportFiltered}
          title={
            matchedCount <= 0
              ? t('filter.exportEmptyTitle')
              : hasActiveFilter
                ? t('filter.exportFilteredTitle', { count: matchedCount.toLocaleString() })
                : t('filter.exportAllTitle', { count: matchedCount.toLocaleString() })
          }
        >
          <Download size={13} />
          {hasActiveFilter ? t('filter.exportFilteredBtn') : t('filter.exportAllBtn')}
        </button>
      </form>

      {filterError && (
        <div style={{ fontSize: 11.5, color: 'var(--rose)', fontFamily: 'var(--mono)' }}>
          {t('filter.syntaxError', { err: filterError })}
        </div>
      )}

      <div className="filter-chips">
        <span style={{ fontSize: 11, color: 'var(--text-3)', marginRight: 2 }}>{t('filter.quickFilters')}</span>
        {QUICK_PROTOS.map((proto) => {
          const active = protocolFilter.toUpperCase() === proto;
          const col = protocolColor(proto);
          return (
            <button
              key={proto}
              className={`chip ${active ? 'active' : ''}`}
              style={active ? { borderColor: col, color: col, background: `${col}22` } : undefined}
              onClick={() => onProtocolFilter(active ? '' : proto)}
            >
              <span style={{ width: 6, height: 6, borderRadius: '50%', background: col }} />
              {proto}
            </button>
          );
        })}

        <button
          className={`chip chip-danger ${anomalyOnly ? 'active' : ''}`}
          onClick={onToggleAnomaly}
          title={t('filter.anomaliesTitle')}
        >
          <AlertTriangle size={11} />
          {t('filter.anomaliesOnly')}
        </button>

        <button
          className={`chip chip-amber ${markedOnly ? 'active' : ''}`}
          onClick={onToggleMarked}
          title={t('filter.markedTitle')}
        >
          <Bookmark size={11} fill={markedOnly || markedCount > 0 ? 'currentColor' : 'none'} />
          {t('filter.markedOnly')}
          {markedCount > 0 ? ` (${markedCount})` : ''}
        </button>

        {markedCount > 0 && (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 3 }}>
            <button className="btn btn-xs" onClick={onPrevMark} title={t('filter.prevMarkTitle')}>
              <ChevronLeft size={12} /> {t('filter.prevMark')}
            </button>
            <button className="btn btn-xs" onClick={onNextMark} title={t('filter.nextMarkTitle')}>
              {t('filter.nextMark')} <ChevronRight size={12} />
            </button>
          </div>
        )}

        {sessionFilter && (
          <button
            className="chip chip-session active"
            onClick={onClearSessionFilter}
            title={t('filter.unpinSessionTitle')}
          >
            {t('filter.pinnedSession', { id: sessionFilter })}
            <X size={11} />
          </button>
        )}
      </div>
    </div>
  );
};
