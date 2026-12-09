import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Clock,
  Filter,
  Trash2,
  X,
} from 'lucide-react';
import { protocolColor } from '../api';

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
  filterError: string;
  dynamicHints: FilterDynamicHints;
}

interface Suggestion {
  insert: string;
  label: string;
  desc: string;
  replaceStart: number;
}

const HISTORY_KEY = 'wireremora.filterHistory.v1';
const MAX_HISTORY = 30;
const QUICK_PROTOS = ['HTTP', 'TLS', 'WS', 'DNS', 'TCP', 'UDP', 'ICMP', 'ARP', 'SYSLOG'];

const STATIC_SUGGESTIONS: { insert: string; label: string; desc: string }[] = [
  { insert: 'http', label: 'http', desc: 'HTTP 프로토콜 패킷' },
  { insert: 'tls', label: 'tls', desc: 'TLS/HTTPS 프로토콜 패킷' },
  { insert: 'dns', label: 'dns', desc: 'DNS 질의 및 응답' },
  { insert: 'ws', label: 'ws', desc: 'WebSocket 프레임' },
  { insert: 'tcp', label: 'tcp', desc: 'TCP 세그먼트' },
  { insert: 'udp', label: 'udp', desc: 'UDP 데이터그램' },
  { insert: 'icmp', label: 'icmp', desc: 'ICMP / Ping 패킷' },
  { insert: 'arp', label: 'arp', desc: 'ARP 요청 / 응답' },
  { insert: 'marked', label: 'marked', desc: '마커(북마크)가 표시된 패킷' },
  { insert: 'anomaly', label: 'anomaly', desc: '이상 패킷 (재전송, RST, HTTP/DNS 오류)' },
  { insert: 'retrans', label: 'retrans', desc: 'TCP 재전송 패킷' },
  { insert: 'ip == ', label: 'ip == <addr>', desc: '출발지 또는 목적지 IP 일치' },
  { insert: 'ip.src == ', label: 'ip.src == <addr>', desc: '출발지 IP 일치' },
  { insert: 'ip.dst == ', label: 'ip.dst == <addr>', desc: '목적지 IP 일치' },
  { insert: 'port == ', label: 'port == <num>', desc: '출발지 또는 목적지 포트 일치' },
  { insert: 'tcp.port == ', label: 'tcp.port == <num>', desc: 'TCP 포트 일치' },
  { insert: 'udp.port == ', label: 'udp.port == <num>', desc: 'UDP 포트 일치' },
  { insert: 'session == ', label: 'session == <id>', desc: '특정 세션 번호(#S) 패킷' },
  { insert: 'state == ', label: 'state == <state>', desc: '세션 상태 (ESTABLISHED, CLOSED, RESET...)' },
  { insert: 'phase == ', label: 'phase == <phase>', desc: '패킷 단계 (HANDSHAKE, REQ, RES, RESET...)' },
  { insert: 'http.status >= ', label: 'http.status >= <code>', desc: 'HTTP 응답 상태 코드 비교 (예: 400, 500)' },
  { insert: 'http.method == ', label: 'http.method == <GET|POST>', desc: 'HTTP 요청 메서드 일치' },
  { insert: 'http.uri contains ', label: 'http.uri contains "<path>"', desc: 'HTTP URI 경로 포함 검색' },
  { insert: 'http.host contains ', label: 'http.host contains "<host>"', desc: 'HTTP Host 헤더 포함 검색' },
  { insert: 'dns.qry contains ', label: 'dns.qry contains "<domain>"', desc: 'DNS 질의 도메인 포함 검색' },
  { insert: 'tls.sni contains ', label: 'tls.sni contains "<sni>"', desc: 'TLS SNI 호스트명 포함 검색' },
  { insert: 'tcp.flags.syn == 1', label: 'tcp.flags.syn == 1', desc: 'TCP SYN 플래그 설정 패킷' },
  { insert: 'tcp.flags.rst == 1', label: 'tcp.flags.rst == 1', desc: 'TCP RST(강제 종료) 패킷' },
  { insert: 'tcp.flags.fin == 1', label: 'tcp.flags.fin == 1', desc: 'TCP FIN(연결 종료) 패킷' },
  { insert: 'len > ', label: 'len > <bytes>', desc: '패킷 전체 바이트 길이 비교' },
  { insert: 'payload.len > ', label: 'payload.len > <bytes>', desc: '페이로드 길이 비교' },
  { insert: 'contains ""', label: 'contains "<text>"', desc: '패킷 정보/페이로드 문자열 포함 검색' },
  { insert: 'payload contains ""', label: 'payload contains "<text>"', desc: '페이로드 본문 문자열 포함 검색' },
  { insert: 'info contains ""', label: 'info contains "<text>"', desc: 'Info 요약 컬럼 문자열 포함 검색' },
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

function buildSuggestions(text: string, hints: FilterDynamicHints): Suggestion[] {
  // Check if user just typed `<field> <op> <partialValue>`
  const cmpMatch = text.match(/([a-zA-Z0-9_.]+)\s*(==|!=|>=|<=|>|<|contains)\s*([^\s()]*)$/);
  if (cmpMatch) {
    const field = cmpMatch[1].toLowerCase();
    const op = cmpMatch[2].toLowerCase();
    const partial = cmpMatch[3].replace(/^["']/, '').toLowerCase();
    const replaceStart = text.length - cmpMatch[3].length;

    let candidates: { val: string; desc: string }[] = [];
    if (field === 'ip' || field === 'ip.addr' || field === 'ip.src' || field === 'ip.dst' || field === 'src' || field === 'dst') {
      candidates = hints.ips.map((ip) => ({ val: ip, desc: '캡처 내 IP 주소' }));
    } else if (field === 'port' || field === 'tcp.port' || field === 'udp.port' || field === 'src.port' || field === 'dst.port') {
      candidates = hints.ports.map((p) => ({ val: String(p), desc: '캡처 내 포트 번호' }));
    } else if (field === 'session' || field === 'stream' || field === 'tcp.stream') {
      candidates = hints.sessionIds.slice(0, 15).map((id) => ({ val: String(id), desc: `Session #S${id}` }));
    } else if (field === 'state' || field === 'session.state') {
      candidates = ['ESTABLISHED', 'CLOSED', 'RESET', 'SYN_SENT', 'CLOSING', 'ACTIVE', 'COMPLETE'].map((v) => ({
        val: v,
        desc: '세션 상태',
      }));
    } else if (field === 'phase' || field === 'session.phase') {
      candidates = ['HANDSHAKE', 'ESTABLISHED', 'DATA', 'REQ', 'RES', 'CLOSING', 'CLOSED', 'RESET', 'RETRANS'].map((v) => ({
        val: v,
        desc: '패킷 단계',
      }));
    } else if (field === 'http.method' || field === 'http.request.method') {
      candidates = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map((v) => ({
        val: v,
        desc: 'HTTP 메서드',
      }));
    } else if (field === 'http.status' || field === 'http.response.code') {
      candidates = ['200', '201', '204', '301', '302', '400', '401', '403', '404', '500', '502', '503'].map((v) => ({
        val: v,
        desc: 'HTTP 상태 코드',
      }));
    } else if (field === 'tls.sni' || field === 'http.host' || field === 'host' || field === 'dns.qry') {
      candidates = hints.hosts.map((h) => ({
        val: op === 'contains' ? `"${h}"` : h,
        desc: '캡처 내 호스트 / 도메인',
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

  // If user ended with space after a complete token (and not an operator), offer logical connectors + fields
  if (/\S\s+$/.test(text) && !/(&&|\|\||!|\(|and|or|not|==|!=|>=|<=|>|<|contains)\s+$/i.test(text)) {
    const start = text.length;
    return [
      { insert: '&& ', label: '&&', desc: 'AND 조건 연결', replaceStart: start },
      { insert: '|| ', label: '||', desc: 'OR 조건 연결', replaceStart: start },
      { insert: '&& !', label: '&& !', desc: 'AND NOT 제외 조건', replaceStart: start },
    ];
  }

  // Extract trailing word token for field/protocol matching
  const tokMatch = text.match(/([a-zA-Z0-9_.]*)$/);
  const partial = (tokMatch?.[1] || '').toLowerCase();
  const replaceStart = text.length - partial.length;

  return STATIC_SUGGESTIONS.filter(
    (s) =>
      partial === '' ||
      s.label.toLowerCase().includes(partial) ||
      s.insert.toLowerCase().includes(partial) ||
      s.desc.toLowerCase().includes(partial),
  )
    .slice(0, 12)
    .map((s) => ({ ...s, replaceStart }));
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
  filterError,
  dynamicHints,
}) => {
  const [draft, setDraft] = useState(filterExpr);
  const [history, setHistory] = useState<string[]>(() => loadFilterHistory());
  const [dropdownMode, setDropdownMode] = useState<'none' | 'suggest' | 'history'>('none');
  const [activeIdx, setActiveIdx] = useState(0);
  const anchorRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setDraft(filterExpr);
  }, [filterExpr]);

  // Close dropdown when clicking outside
  useEffect(() => {
    const onMouseDown = (e: MouseEvent) => {
      if (anchorRef.current && !anchorRef.current.contains(e.target as Node)) {
        setDropdownMode('none');
      }
    };
    window.addEventListener('mousedown', onMouseDown);
    return () => window.removeEventListener('mousedown', onMouseDown);
  }, []);

  const suggestions = useMemo(() => buildSuggestions(draft, dynamicHints), [draft, dynamicHints]);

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
    // Place cursor inside quotes if suggestion ends with ""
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
            <Filter size={14} color={filterError ? '#fb7185' : '#64748b'} />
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
              placeholder='Display Filter (자동 완성 Tab / 히스토리 ↑) — 예: http && http.status >= 400 | marked | ip == ...'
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
                title="필터 지우기"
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
              title={`필터 히스토리 (${history.length})`}
            >
              <Clock size={12} />
              {history.length > 0 && <span className="mono">{history.length}</span>}
            </button>
          </div>

          {dropdownMode === 'suggest' && suggestions.length > 0 && (
            <div className="dropdown-panel">
              <div className="dropdown-section-header">
                <span>필터 자동 완성 (Tab 선택 · Enter 적용)</span>
                {history.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-xs"
                    style={{ border: 'none', background: 'transparent', color: 'var(--accent)' }}
                    onClick={() => {
                      setActiveIdx(0);
                      setDropdownMode('history');
                    }}
                  >
                    히스토리 보기 ({history.length})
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
                <span>최근 사용한 디스플레이 필터</span>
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
                    자동 완성 보기
                  </button>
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
              </div>
              {history.length === 0 ? (
                <div style={{ padding: '10px 8px', fontSize: 12, color: 'var(--text-3)' }}>
                  저장된 필터 히스토리가 없습니다.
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
                      <Clock size={12} color="#64748b" />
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
                      title="히스토리에서 삭제"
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
          적용
        </button>
        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)', minWidth: 110, textAlign: 'right' }}>
          {matchedCount.toLocaleString()} / {totalCount.toLocaleString()} pkts
        </div>
      </form>

      {filterError && (
        <div style={{ fontSize: 11.5, color: 'var(--rose)', fontFamily: 'var(--mono)' }}>
          필터 문법 오류: {filterError}
        </div>
      )}

      <div className="filter-chips">
        <span style={{ fontSize: 11, color: 'var(--text-3)', marginRight: 2 }}>빠른 필터:</span>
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
          title="재전송, RST, HTTP 4xx/5xx, DNS 오류 패킷만 표시"
        >
          <AlertTriangle size={11} />
          이상 패킷만
        </button>

        <button
          className={`chip chip-amber ${markedOnly ? 'active' : ''}`}
          onClick={onToggleMarked}
          title="마커가 표시된 패킷만 필터링 (단축키 M으로 마커 토글)"
        >
          <Bookmark size={11} fill={markedOnly || markedCount > 0 ? 'currentColor' : 'none'} />
          마커만{markedCount > 0 ? ` (${markedCount})` : ''}
        </button>

        {markedCount > 0 && (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 3 }}>
            <button className="btn btn-xs" onClick={onPrevMark} title="이전 마커 패킷으로 이동">
              <ChevronLeft size={12} /> 이전 마커
            </button>
            <button className="btn btn-xs" onClick={onNextMark} title="다음 마커 패킷으로 이동">
              다음 마커 <ChevronRight size={12} />
            </button>
          </div>
        )}

        {sessionFilter && (
          <button
            className="chip chip-session active"
            onClick={onClearSessionFilter}
            title="클릭하여 세션 필터 해제"
          >
            Session #S{sessionFilter} 고정 중
            <X size={11} />
          </button>
        )}
      </div>
    </div>
  );
};
