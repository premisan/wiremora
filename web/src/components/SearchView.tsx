import React, { useEffect, useRef, useState } from 'react';
import { Bookmark, Clock, GitBranch, MessageSquareText, Search, Trash2, X } from 'lucide-react';
import { api, protocolColor } from '../api';
import { useI18n } from '../i18n';
import type { SearchHistoryItem, SearchMode, SearchSpan, SearchState } from '../types';

interface SearchViewProps {
  state: SearchState;
  onChangeState: (updater: (prev: SearchState) => SearchState) => void;
  onJumpToHit: (packetId: number, spans: SearchSpan[], query: string) => void;
  onOpenSessionFlow: (sessionId: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
}

const SEARCH_HISTORY_KEY = 'wireremora.searchHistory.v1';
const MAX_HISTORY = 30;

function loadSearchHistory(): SearchHistoryItem[] {
  try {
    const raw = localStorage.getItem(SEARCH_HISTORY_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(arr)) return [];
    return arr.filter(
      (x): x is SearchHistoryItem =>
        Boolean(x) && typeof x.query === 'string' && typeof x.mode === 'string',
    );
  } catch {
    return [];
  }
}

function saveSearchHistory(items: SearchHistoryItem[]) {
  try {
    localStorage.setItem(SEARCH_HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)));
  } catch {
    // ignore storage errors
  }
}

export const SearchView: React.FC<SearchViewProps> = ({
  state,
  onChangeState,
  onJumpToHit,
  onOpenSessionFlow,
  onOpenFollowStream,
}) => {
  const { t } = useI18n();
  const [history, setHistory] = useState<SearchHistoryItem[]>(() => loadSearchHistory());
  const [showHistory, setShowHistory] = useState(false);
  const [activeHistIdx, setActiveHistIdx] = useState(-1);
  const anchorRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onMouseDown = (e: MouseEvent) => {
      if (anchorRef.current && !anchorRef.current.contains(e.target as Node)) {
        setShowHistory(false);
      }
    };
    window.addEventListener('mousedown', onMouseDown);
    return () => window.removeEventListener('mousedown', onMouseDown);
  }, []);

  const recordHistory = (item: Omit<SearchHistoryItem, 'timestamp'>) => {
    setHistory((prev) => {
      const next: SearchHistoryItem[] = [
        { ...item, timestamp: Date.now() },
        ...prev.filter((h) => !(h.query === item.query && h.mode === item.mode)),
      ].slice(0, MAX_HISTORY);
      saveSearchHistory(next);
      return next;
    });
  };

  const removeHistory = (item: SearchHistoryItem) => {
    setHistory((prev) => {
      const next = prev.filter((h) => !(h.query === item.query && h.mode === item.mode));
      saveSearchHistory(next);
      return next;
    });
  };

  const clearHistory = () => {
    setHistory([]);
    saveSearchHistory([]);
  };

  const runSearch = async (overrides?: {
    query?: string;
    mode?: SearchMode;
    caseSensitive?: boolean;
    scope?: 'all' | 'payload';
  }) => {
    const q = (overrides?.query ?? state.query).trim();
    const m = overrides?.mode ?? state.mode;
    const cs = overrides?.caseSensitive ?? state.caseSensitive;
    const sc = overrides?.scope ?? state.scope;
    if (!q) return;

    setShowHistory(false);
    recordHistory({ query: q, mode: m, caseSensitive: cs, scope: sc });

    onChangeState((prev) => ({
      ...prev,
      query: q,
      mode: m,
      caseSensitive: cs,
      scope: sc,
      loading: true,
      error: '',
    }));

    try {
      const res = await api.search({ q, mode: m, caseSensitive: cs, scope: sc });
      onChangeState((prev) => ({
        ...prev,
        hits: res.hits || [],
        searchedQuery: q,
        searchedMode: m,
        loading: false,
        error: '',
      }));
    } catch (e) {
      onChangeState((prev) => ({
        ...prev,
        hits: [],
        loading: false,
        error: e instanceof Error ? e.message : t('search.error'),
      }));
    }
  };

  const highlightSnippet = (snippet: string) => {
    if (!state.searchedQuery || state.searchedMode === 'hex') return snippet;
    try {
      const re =
        state.searchedMode === 'regex'
          ? new RegExp(`(${state.searchedQuery})`, state.caseSensitive ? 'g' : 'gi')
          : new RegExp(
              `(${state.searchedQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`,
              state.caseSensitive ? 'g' : 'gi',
            );
      const parts = snippet.split(re);
      return parts.map((p, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className="search-hl">
            {p}
          </mark>
        ) : (
          p
        ),
      );
    } catch {
      return snippet;
    }
  };

  const modeLabel = (m: SearchMode) => (m === 'text' ? 'TEXT' : m === 'regex' ? 'REGEX' : 'HEX');

  return (
    <div className="search-workspace">
      <form
        className="search-controls"
        onSubmit={(e) => {
          e.preventDefault();
          runSearch();
        }}
      >
        <div className="dropdown-anchor" ref={anchorRef} style={{ minWidth: 320 }}>
          <div className="filter-input-wrap">
            <Search size={15} color="#38bdf8" />
            <input
              className="filter-input"
              value={state.query}
              onFocus={() => {
                if (history.length > 0 && state.query.trim() === '') {
                  setActiveHistIdx(-1);
                  setShowHistory(true);
                }
              }}
              onChange={(e) => {
                setShowHistory(false);
                setActiveHistIdx(-1);
                onChangeState((prev) => ({
                  ...prev,
                  query: e.target.value,
                }));
              }}
              onKeyDown={(e) => {
                if (showHistory && history.length > 0) {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    setActiveHistIdx((i) => (i < 0 ? 0 : (i + 1) % history.length));
                    return;
                  }
                  if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    setActiveHistIdx((i) => (i <= 0 ? history.length - 1 : i - 1));
                    return;
                  }
                  if (e.key === 'Enter' && activeHistIdx >= 0 && history[activeHistIdx]) {
                    e.preventDefault();
                    const item = history[activeHistIdx];
                    runSearch({
                      query: item.query,
                      mode: item.mode,
                      caseSensitive: item.caseSensitive,
                      scope: item.scope,
                    });
                    return;
                  }
                  if (e.key === 'Escape') {
                    e.preventDefault();
                    setShowHistory(false);
                    setActiveHistIdx(-1);
                    return;
                  }
                } else if (e.key === 'ArrowUp' && state.query.trim() === '' && history.length > 0) {
                  e.preventDefault();
                  setActiveHistIdx(0);
                  setShowHistory(true);
                }
              }}
              placeholder={
                state.mode === 'hex'
                  ? t('search.placeholderHex')
                  : state.mode === 'regex'
                    ? t('search.placeholderRegex')
                    : t('search.placeholderText')
              }
            />
            {state.query && (
              <button
                type="button"
                onClick={() =>
                  onChangeState((prev) => ({
                    ...prev,
                    query: '',
                    hits: [],
                    searchedQuery: '',
                    error: '',
                  }))
                }
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-3)' }}
                title={t('search.clear')}
              >
                <X size={14} />
              </button>
            )}
            <button
              type="button"
              className="btn btn-xs"
              style={{
                border: 'none',
                background: showHistory ? 'var(--bg-3)' : 'transparent',
                color: history.length > 0 ? 'var(--text-2)' : 'var(--text-3)',
              }}
              onClick={() => {
                setActiveHistIdx(-1);
                setShowHistory((v) => !v);
              }}
              title={t('search.historyTitle', { count: history.length })}
            >
              <Clock size={12} />
              {history.length > 0 && <span className="mono">{history.length}</span>}
            </button>
          </div>

          {showHistory && (
            <div className="dropdown-panel">
              <div className="dropdown-section-header">
                <span>{t('search.recentHistory')}</span>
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
              {history.length === 0 ? (
                <div style={{ padding: '10px 8px', fontSize: 12, color: 'var(--text-3)' }}>
                  {t('search.noHistory')}
                </div>
              ) : (
                history.map((item, idx) => (
                  <div
                    key={`${item.mode}:${item.query}`}
                    className={`dropdown-item ${idx === activeHistIdx ? 'active' : ''}`}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      runSearch({
                        query: item.query,
                        mode: item.mode,
                        caseSensitive: item.caseSensitive,
                        scope: item.scope,
                      });
                    }}
                  >
                    <div className="dropdown-item-main">
                      <span className="badge badge-slate">{modeLabel(item.mode)}</span>
                      <span className="dropdown-item-code">{item.query}</span>
                      {item.scope === 'payload' && <span className="badge badge-muted">payload</span>}
                      {item.caseSensitive && <span className="badge badge-muted">Aa</span>}
                    </div>
                    <button
                      type="button"
                      className="dropdown-delete-btn"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        removeHistory(item);
                      }}
                      title={t('search.deleteHistory')}
                    >
                      <X size={12} />
                    </button>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        <div style={{ display: 'flex', gap: 4 }}>
          {(['text', 'regex', 'hex'] as const).map((m) => (
            <button
              type="button"
              key={m}
              className={`chip ${state.mode === m ? 'active' : ''}`}
              onClick={() => onChangeState((prev) => ({ ...prev, mode: m }))}
            >
              {m === 'text' ? t('search.modeText') : m === 'regex' ? t('search.modeRegex') : t('search.modeHex')}
            </button>
          ))}
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, color: 'var(--text-2)' }}>
          <input
            type="checkbox"
            checked={state.caseSensitive}
            onChange={(e) => onChangeState((prev) => ({ ...prev, caseSensitive: e.target.checked }))}
          />
          {t('search.caseSensitive')}
        </label>

        <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, color: 'var(--text-2)' }}>
          <input
            type="checkbox"
            checked={state.scope === 'payload'}
            onChange={(e) =>
              onChangeState((prev) => ({ ...prev, scope: e.target.checked ? 'payload' : 'all' }))
            }
          />
          {t('search.payloadOnly')}
        </label>

        <button type="submit" className="btn btn-primary" disabled={state.loading}>
          {state.loading ? t('search.searching') : t('search.submit')}
        </button>

        <div style={{ width: '100%', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          {history.length > 0 ? (
            <>
              <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{t('search.recentChips')}</span>
              {history.slice(0, 6).map((item) => (
                <button
                  key={`${item.mode}:${item.query}`}
                  type="button"
                  className="chip"
                  onClick={() =>
                    runSearch({
                      query: item.query,
                      mode: item.mode,
                      caseSensitive: item.caseSensitive,
                      scope: item.scope,
                    })
                  }
                >
                  <Clock size={10} />
                  <span>{item.query}</span>
                  <span style={{ color: 'var(--text-3)', fontSize: 10 }}>({modeLabel(item.mode)})</span>
                </button>
              ))}
            </>
          ) : (
            <>
              <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{t('search.suggestedChips')}</span>
              {[
                { label: 'HTTP/1.1', m: 'text' as const },
                { label: 'Authorization', m: 'text' as const },
                { label: 'error|timeout', m: 'regex' as const },
                { label: '48 54 54 50 2f 31 2e 31', m: 'hex' as const },
              ].map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  className="chip"
                  onClick={() => runSearch({ query: ex.label, mode: ex.m })}
                >
                  {ex.label}
                </button>
              ))}
            </>
          )}
        </div>
      </form>

      {state.error && (
        <div style={{ padding: '10px 18px', color: 'var(--rose)', fontFamily: 'var(--mono)', fontSize: 12 }}>
          {state.error}
        </div>
      )}

      <div className="search-results">
        {state.searchedQuery && (
          <div style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 4 }}>
            {t('search.resultSummary', { query: state.searchedQuery, count: state.hits.length })}
          </div>
        )}

        {!state.searchedQuery && (
          <div className="empty-state">
            <Search size={28} color="var(--text-3)" />
            <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>
              {t('search.emptyTitle')}
            </div>
            <div style={{ fontSize: 12.5, maxWidth: 480 }}>{t('search.emptyDesc')}</div>
          </div>
        )}

        {state.searchedQuery && state.hits.length === 0 && !state.loading && (
          <div className="empty-state">{t('search.noHits')}</div>
        )}

        {state.hits.map((h) => {
          const pCol = protocolColor(h.protocol);
          return (
            <div
              key={h.packetId}
              className="hit-card"
              style={{ borderLeftColor: h.sessionColor || pCol }}
              onClick={() =>
                onJumpToHit(
                  h.packetId,
                  h.spans || [],
                  state.searchedMode === 'hex' ? '' : state.searchedQuery,
                )
              }
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="mono" style={{ fontWeight: 700, color: 'var(--text-0)' }}>
                    Packet #{h.packetId}
                  </span>
                  {h.marked && (
                    <span className="badge badge-amber" title={h.markNote || t('tree.markedBtn')}>
                      <Bookmark size={10} fill="currentColor" />
                      {h.markNote || 'MARK'}
                    </span>
                  )}
                  {h.sessionId && (
                    <span
                      className="session-pill"
                      style={{
                        color: h.sessionColor || '#38bdf8',
                        background: `${h.sessionColor || '#38bdf8'}20`,
                      }}
                    >
                      #S{h.sessionId}
                    </span>
                  )}
                  <span className="proto-pill" style={{ color: pCol, background: `${pCol}20` }}>
                    {h.protocol}
                  </span>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)' }}>
                    {h.srcIp} → {h.dstIp}
                  </span>
                  <span className="badge badge-amber">{t('search.matchCount', { count: h.matchCount })}</span>
                  <span className="badge badge-slate">{h.location}</span>
                </div>
                {h.sessionId ? (
                  <div style={{ display: 'inline-flex', gap: 4, flexShrink: 0 }}>
                    <button
                      type="button"
                      className="btn btn-xs"
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenSessionFlow(h.sessionId!);
                      }}
                      title={t('table.openFlowTitle')}
                      aria-label={t('table.openFlowTitle')}
                    >
                      <GitBranch size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-xs"
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenFollowStream(h.sessionId!);
                      }}
                      title={t('table.followStreamTitle')}
                      aria-label={t('table.followStreamTitle')}
                    >
                      <MessageSquareText size={11} />
                    </button>
                  </div>
                ) : null}
              </div>

              <div style={{ fontSize: 11.5, color: 'var(--text-2)', marginTop: 4 }}>{h.info}</div>
              <div className="hit-snippet">{highlightSnippet(h.snippet)}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
