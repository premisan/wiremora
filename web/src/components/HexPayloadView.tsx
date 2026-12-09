import React, { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Binary,
  ChevronDown,
  Copy,
  FileCode2,
  GitBranch,
  Link2,
  MessageSquareText,
} from 'lucide-react';
import { relationBadgeInfo, stateBadgeClass } from '../api';
import type { PacketDetail, SearchSpan } from '../types';

interface HexPayloadViewProps {
  packet: PacketDetail | null;
  highlightRange: { offset: number; length: number } | null;
  searchSpans: SearchSpan[];
  searchHighlightQuery: string;
  onJumpPacket: (id: number) => void;
  onOpenFollowStream: (sessionId: number) => void;
  onOpenSessionFlow: (sessionId: number) => void;
  onMinimize?: () => void;
}

export const HexPayloadView: React.FC<HexPayloadViewProps> = ({
  packet,
  highlightRange,
  searchSpans,
  searchHighlightQuery,
  onJumpPacket,
  onOpenFollowStream,
  onOpenSessionFlow,
  onMinimize,
}) => {
  const [mode, setMode] = useState<'payload' | 'hex' | 'connectivity'>('payload');
  const [copied, setCopied] = useState(false);

  const formattedPayload = useMemo(() => {
    if (!packet) return '';
    if (packet.http?.bodyPreview) {
      const body = packet.http.bodyPreview.trim();
      if (body.startsWith('{') || body.startsWith('[')) {
        try {
          const pretty = JSON.stringify(JSON.parse(body), null, 2);
          const hdrs = Object.entries(packet.http.headers || {})
            .map(([k, v]) => `${k}: ${v}`)
            .join('\n');
          return `${packet.info}\n${hdrs}\n\n--- Formatted JSON Body ---\n${pretty}`;
        } catch {
          // fallback to raw payload text
        }
      }
    }
    const txt = packet.payloadText || '';
    if (txt.trim().startsWith('{') || txt.trim().startsWith('[')) {
      try {
        return JSON.stringify(JSON.parse(txt), null, 2);
      } catch {
        return txt;
      }
    }
    return txt;
  }, [packet]);

  if (!packet) {
    return (
      <div className="inspector-col" style={{ flex: 1 }}>
        <div className="pane-header">
          <div className="pane-title">
            <FileCode2 size={13} /> 메시지 / Hex / 연결성
          </div>
          {onMinimize && (
            <button className="btn btn-xs" onClick={onMinimize} title="하단 상세 창 최소화">
              <ChevronDown size={13} /> 최소화
            </button>
          )}
        </div>
        <div className="empty-state" style={{ fontSize: 12 }}>
          패킷을 선택하면 Raw Hex, 디코딩된 메시지, 세션 연결 정보가 표시됩니다.
        </div>
      </div>
    );
  }

  const isInRange = (idx: number, range: { offset: number; length: number } | null) =>
    range !== null && idx >= range.offset && idx < range.offset + range.length;

  const isInSearchSpan = (idx: number) =>
    searchSpans.some((s) => idx >= s.offset && idx < s.offset + s.length);

  const bytes = packet.rawBytes || [];
  const rows: number[][] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push(bytes.slice(i, i + 16));
  }

  const handleCopy = () => {
    const content =
      mode === 'payload'
        ? formattedPayload
        : bytes.map((b) => b.toString(16).padStart(2, '0')).join(' ');
    navigator.clipboard?.writeText(content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };

  const renderHighlightedText = (text: string, q: string) => {
    if (!q.trim()) return text;
    try {
      const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const parts = text.split(new RegExp(`(${escaped})`, 'gi'));
      return parts.map((part, i) =>
        part.toLowerCase() === q.toLowerCase() ? (
          <mark key={i} className="search-hl">
            {part}
          </mark>
        ) : (
          part
        ),
      );
    } catch {
      return text;
    }
  };

  return (
    <div className="inspector-col" style={{ flex: 1 }}>
      <div className="pane-header">
        <div className="hex-tabs">
          <button className={`hex-tab ${mode === 'payload' ? 'active' : ''}`} onClick={() => setMode('payload')}>
            <FileCode2 size={12} style={{ display: 'inline', marginRight: 4 }} />
            메시지 / Payload
          </button>
          <button className={`hex-tab ${mode === 'hex' ? 'active' : ''}`} onClick={() => setMode('hex')}>
            <Binary size={12} style={{ display: 'inline', marginRight: 4 }} />
            Hex + ASCII ({bytes.length}B)
          </button>
          <button
            className={`hex-tab ${mode === 'connectivity' ? 'active' : ''}`}
            onClick={() => setMode('connectivity')}
          >
            <Link2 size={12} style={{ display: 'inline', marginRight: 4 }} />
            세션 연결성
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
          {packet.prevInSession ? (
            <button
              className="btn btn-xs"
              onClick={() => onJumpPacket(packet.prevInSession!)}
              title={`같은 세션 이전 패킷 #${packet.prevInSession}`}
            >
              <ArrowLeft size={11} /> #{packet.prevInSession}
            </button>
          ) : null}
          {packet.nextInSession ? (
            <button
              className="btn btn-xs"
              onClick={() => onJumpPacket(packet.nextInSession!)}
              title={`같은 세션 다음 패킷 #${packet.nextInSession}`}
            >
              #{packet.nextInSession} <ArrowRight size={11} />
            </button>
          ) : null}
          {mode !== 'connectivity' && (
            <button className="btn btn-xs" onClick={handleCopy}>
              <Copy size={11} /> {copied ? '복사됨' : '복사'}
            </button>
          )}
          {onMinimize && (
            <button className="btn btn-xs" onClick={onMinimize} title="하단 상세 창 최소화">
              <ChevronDown size={13} />
            </button>
          )}
        </div>
      </div>

      <div className="hex-scroll">
        {mode === 'hex' && (
          <div>
            {rows.map((row, rIdx) => {
              const base = rIdx * 16;
              return (
                <div key={base} className="hex-line">
                  <span className="hex-offset">{base.toString(16).padStart(4, '0')}</span>
                  <span className="hex-bytes">
                    {Array.from({ length: 16 }).map((_, cIdx) => {
                      const idx = base + cIdx;
                      if (cIdx >= row.length) {
                        return (
                          <span key={cIdx} className="hex-byte" style={{ opacity: 0 }}>
                            00
                          </span>
                        );
                      }
                      const b = row[cIdx];
                      const cls = isInSearchSpan(idx)
                        ? 'hex-byte hl-search'
                        : isInRange(idx, highlightRange)
                          ? 'hex-byte hl-field'
                          : 'hex-byte';
                      return (
                        <span key={cIdx} className={cls} style={cIdx === 7 ? { marginRight: 6 } : undefined}>
                          {b.toString(16).padStart(2, '0')}
                        </span>
                      );
                    })}
                  </span>
                  <span className="hex-ascii">
                    {row.map((b, cIdx) => {
                      const idx = base + cIdx;
                      const ch = b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
                      const cls = isInSearchSpan(idx)
                        ? 'hl-search'
                        : isInRange(idx, highlightRange)
                          ? 'hl-field'
                          : '';
                      return (
                        <span key={cIdx} className={cls}>
                          {ch}
                        </span>
                      );
                    })}
                  </span>
                </div>
              );
            })}
          </div>
        )}

        {mode === 'payload' && (
          <div>
            {formattedPayload ? (
              <pre className="payload-pre">{renderHighlightedText(formattedPayload, searchHighlightQuery)}</pre>
            ) : (
              <div className="empty-state" style={{ padding: 24 }}>
                <div className="mono" style={{ color: 'var(--text-1)', fontSize: 12 }}>
                  {packet.info}
                </div>
                <div style={{ fontSize: 12 }}>
                  텍스트로 디코딩 가능한 애플리케이션 페이로드가 없거나 암호화된(TLS 등) 패킷입니다.
                </div>
                <button className="btn btn-xs" onClick={() => setMode('hex')}>
                  <Binary size={12} /> Hex + ASCII 보기
                </button>
              </div>
            )}
          </div>
        )}

        {mode === 'connectivity' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontFamily: 'var(--sans)' }}>
            {packet.sessionId ? (
              <>
                <div
                  style={{
                    background: 'var(--bg-1)',
                    border: '1px solid var(--border)',
                    borderLeft: `4px solid ${packet.sessionColor || '#38bdf8'}`,
                    borderRadius: 8,
                    padding: 12,
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 10,
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className="mono" style={{ fontWeight: 700, color: packet.sessionColor }}>
                        Session #S{packet.sessionId}
                      </span>
                      {packet.sessionState && (
                        <span className={`badge ${stateBadgeClass(packet.sessionState)}`}>
                          {packet.sessionState}
                        </span>
                      )}
                      {packet.sessionHost && (
                        <span className="mono" style={{ fontSize: 12, color: 'var(--text-1)' }}>
                          {packet.sessionHost}
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 4 }}>
                      총 {packet.sessionPackets}개 패킷 · 방향:{' '}
                      <b>{packet.direction === 'c2s' ? 'Client → Server' : 'Server → Client'}</b> · 단계:{' '}
                      <b>{packet.sessionPhase || '—'}</b>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button className="btn btn-xs" onClick={() => onOpenSessionFlow(packet.sessionId!)}>
                      <GitBranch size={12} /> 흐름도 보기
                    </button>
                    <button
                      className="btn btn-xs btn-primary"
                      onClick={() => onOpenFollowStream(packet.sessionId!)}
                    >
                      <MessageSquareText size={12} /> Follow Stream
                    </button>
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                  <div style={{ background: 'var(--bg-1)', border: '1px solid var(--border)', borderRadius: 8, padding: 10 }}>
                    <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 4 }}>요청 · 응답 / 원본 페어링</div>
                    {packet.relatedPacket ? (
                      <button
                        className="btn btn-xs"
                        onClick={() => onJumpPacket(packet.relatedPacket!)}
                        title={relationBadgeInfo(packet.relationType, packet.id).tooltip}
                      >
                        <Link2 size={12} /> {relationBadgeInfo(packet.relationType, packet.id).label} (#{packet.relatedPacket})로 이동
                      </button>
                    ) : (
                      <span style={{ color: 'var(--text-2)', fontSize: 12 }}>
                        1:1 요청·응답 페어 없음 (상단 이전/다음 버튼으로 세션 이동 가능)
                      </span>
                    )}
                  </div>

                  <div style={{ background: 'var(--bg-1)', border: '1px solid var(--border)', borderRadius: 8, padding: 10 }}>
                    <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 4 }}>TCP 시퀀스 (상대값)</div>
                    {packet.tcp ? (
                      <div className="mono" style={{ fontSize: 12 }}>
                        RelSeq={packet.tcp.relSeq} · RelAck={packet.tcp.relAck} · Win={packet.tcp.window}
                      </div>
                    ) : (
                      <span style={{ color: 'var(--text-2)', fontSize: 12 }}>Non-TCP ({packet.transport})</span>
                    )}
                  </div>
                </div>
              </>
            ) : (
              <div className="empty-state" style={{ padding: 24 }}>
                이 패킷에는 연결된 세션 정보가 없습니다.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
