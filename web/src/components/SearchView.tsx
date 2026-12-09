import React, { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Bookmark, Clock, Search, Trash2, X } from 'lucide-react';
import { api, protocolColor } from '../api';
import type { SearchHistoryItem, SearchMode, SearchSpan, SearchState } from '../types';

interface SearchViewProps {
  state: SearchState;
  onChangeState: (updater: (prev: SearchState) => SearchState) => void;
  onJumpToHit: (packetId: number, spans: SearchSpan[], query: string) => void;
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
}) => {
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
        error: e instanceof Error ? e.message : '검색 실패',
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
                  ? 'Hex 바이트 검색 (예: 48 54 54 50 2f 31 2e 31)'
                  : state.mode === 'regex'
                    ? '정규식 검색 (예: error|timeout|ORD-\\d{4})'
                    : '패킷 메시지/페이로드 검색 (히스토리 ↑)'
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
                title="검색어 및 결과 지우기"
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
              title={`검색 히스토리 (${history.length})`}
            >
              <Clock size={12} />
              {history.length > 0 && <span className="mono">{history.length}</span>}
            </button>
          </div>

          {showHistory && (
            <div className="dropdown-panel">
              <div className="dropdown-section-header">
                <span>최근 검색 히스토리</span>
                {history.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-xs"
                    style={{ border: 'none', background: 'transparent', color: 'var(--rose)' }}
                    onClick={clearHistory}
                  >
                    <Trash2 size={11} /> 전체 삭제
                  </button>
                )}
              </div>
              {history.length === 0 ? (
                <div style={{ padding: '10px 8px', fontSize: 12, color: 'var(--text-3)' }}>
                  저장된 검색 기록이 없습니다.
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
                      title="기록 삭제"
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
              {m === 'text' ? '텍스트' : m === 'regex' ? '정규식 (Regex)' : 'Hex 바이트'}
            </button>
          ))}
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, color: 'var(--text-2)' }}>
          <input
            type="checkbox"
            checked={state.caseSensitive}
            onChange={(e) => onChangeState((prev) => ({ ...prev, caseSensitive: e.target.checked }))}
          />
          대소문자 구분
        </label>

        <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, color: 'var(--text-2)' }}>
          <input
            type="checkbox"
            checked={state.scope === 'payload'}
            onChange={(e) =>
              onChangeState((prev) => ({ ...prev, scope: e.target.checked ? 'payload' : 'all' }))
            }
          />
          Payload만 검색
        </label>

        <button type="submit" className="btn btn-primary" disabled={state.loading}>
          {state.loading ? '검색 중...' : '전체 패킷 검색'}
        </button>

        <div style={{ width: '100%', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          {history.length > 0 ? (
            <>
              <span style={{ fontSize: 11, color: 'var(--text-3)' }}>최근 검색:</span>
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
              <span style={{ fontSize: 11, color: 'var(--text-3)' }}>추천 검색어:</span>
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
            <b style={{ color: 'var(--text-0)' }}>"{state.searchedQuery}"</b> 검색 결과:{' '}
            <b style={{ color: 'var(--accent)' }}>{state.hits.length}개 패킷</b> 일치 (클릭 시 해당 패킷과 일치 바이트로 이동)
          </div>
        )}

        {!state.searchedQuery && (
          <div className="empty-state">
            <Search size={28} color="#64748b" />
            <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>
              패킷 내부 메시지 · 페이로드 전문 검색
            </div>
            <div style={{ fontSize: 12.5, maxWidth: 480 }}>
              HTTP JSON 본문, 헤더, WebSocket 텍스트, DNS 도메인, Syslog 메시지, Raw Hex 바이트까지
              모든 패킷을 즉시 검색하고 정확한 바이트 오프셋으로 점프할 수 있습니다.
            </div>
          </div>
        )}

        {state.searchedQuery && state.hits.length === 0 && !state.loading && (
          <div className="empty-state">일치하는 패킷이 없습니다.</div>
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
                    <span className="badge badge-amber" title={h.markNote || '마커된 패킷'}>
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
                  <span className="badge badge-amber">{h.matchCount}건 일치</span>
                  <span className="badge badge-slate">{h.location}</span>
                </div>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5, color: 'var(--accent)' }}>
                  패킷 열기 <ArrowUpRight size={13} />
                </span>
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
