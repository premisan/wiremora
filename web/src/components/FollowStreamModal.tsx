import React, { useCallback, useEffect, useState } from 'react';
import { Copy, MessageSquareText, Search, X } from 'lucide-react';
import { api, formatBytes, stateBadgeClass } from '../api';
import { useI18n } from '../i18n';
import type { SessionDetail, StreamChunk } from '../types';

interface FollowStreamModalProps {
  sessionId: number | null;
  onClose: () => void;
  onJumpToPacket: (packetId: number) => void;
}

const CHUNK_PAGE_SIZE = 200;

export const FollowStreamModal: React.FC<FollowStreamModalProps> = ({
  sessionId,
  onClose,
  onJumpToPacket,
}) => {
  const { t } = useI18n();
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [allChunks, setAllChunks] = useState<StreamChunk[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [viewMode, setViewMode] = useState<'text' | 'raw' | 'hex'>('text');
  const [dirFilter, setDirFilter] = useState<'all' | 'c2s' | 's2c'>('all');
  const [findQuery, setFindQuery] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!sessionId) {
      setDetail(null);
      setAllChunks([]);
      return;
    }
    let cancelled = false;
    api
      .getSessionDetail(sessionId, { eventLimit: 1, chunkOffset: 0, chunkLimit: CHUNK_PAGE_SIZE })
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        setAllChunks(d.chunks || []);
      })
      .catch(() => {
        if (!cancelled) {
          setDetail(null);
          setAllChunks([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [sessionId]);

  useEffect(() => {
    if (!sessionId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [sessionId, onClose]);

  const handleLoadMoreChunks = useCallback(async () => {
    if (!sessionId || !detail || loadingMore) return;
    const total = detail.totalChunks ?? allChunks.length;
    if (allChunks.length >= total) return;
    setLoadingMore(true);
    try {
      const next = await api.getSessionDetail(sessionId, {
        eventLimit: 1,
        chunkOffset: allChunks.length,
        chunkLimit: CHUNK_PAGE_SIZE,
      });
      setDetail(next);
      setAllChunks((prev) => [...prev, ...(next.chunks || [])]);
    } catch {
      // ignore
    } finally {
      setLoadingMore(false);
    }
  }, [sessionId, detail, loadingMore, allChunks.length]);

  if (!sessionId) return null;

  const totalChunks = detail?.totalChunks ?? allChunks.length;
  const remainingChunks = Math.max(0, totalChunks - allChunks.length);

  const hasDecodedChunks = allChunks.some((c) => c.decoded);

  const getChunkBody = (c: StreamChunk) => {
    if (viewMode === 'hex') return c.hex;
    if (viewMode === 'raw') return c.rawText ?? c.text;
    return c.text;
  };

  const chunks = allChunks.filter((c) => {
    if (dirFilter !== 'all' && c.direction !== dirFilter) return false;
    if (findQuery.trim()) {
      const q = findQuery.toLowerCase();
      return getChunkBody(c).toLowerCase().includes(q);
    }
    return true;
  });

  const highlight = (text: string) => {
    if (!findQuery.trim()) return text;
    try {
      const esc = findQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const parts = text.split(new RegExp(`(${esc})`, 'gi'));
      return parts.map((p, i) =>
        p.toLowerCase() === findQuery.toLowerCase() ? (
          <mark key={i} className="search-hl">
            {p}
          </mark>
        ) : (
          p
        ),
      );
    } catch {
      return text;
    }
  };

  const copyAll = () => {
    const out = chunks
      .map((c) => {
        const encTag = viewMode === 'text' && c.decoded && c.encoding ? ` | decoded:${c.encoding}` : '';
        const pktTag =
          c.packetIds && c.packetIds.length > 1
            ? `Packet #${c.packetId} (+${c.packetIds.length - 1})`
            : `Packet #${c.packetId}`;
        return `=== [${c.direction === 'c2s' ? 'CLIENT → SERVER' : 'SERVER → CLIENT'} | ${pktTag} | ${c.size}B${encTag}] ===\n${getChunkBody(c)}`;
      })
      .join('\n\n');
    navigator.clipboard?.writeText(out);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <MessageSquareText size={16} color={detail?.color || '#38bdf8'} />
            <span style={{ fontWeight: 700 }}>
              {t('stream.title', { id: sessionId })}
            </span>
            {detail && (
              <>
                <span className={`badge ${stateBadgeClass(detail.state)}`}>{detail.state}</span>
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-2)' }}>
                  {detail.clientIp}:{detail.clientPort} ↔ {detail.serverIp}:{detail.serverPort}
                </span>
                {remainingChunks > 0 && (
                  <span className="badge badge-blue">
                    {t('stream.showingChunks', {
                      loaded: allChunks.length.toLocaleString(),
                      total: totalChunks.toLocaleString(),
                    })}
                  </span>
                )}
              </>
            )}
          </div>
          <button className="btn btn-xs" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <div
          style={{
            padding: '10px 16px',
            borderBottom: '1px solid var(--border)',
            background: 'var(--bg-1)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <div className="filter-input-wrap" style={{ maxWidth: 320 }}>
            <Search size={13} color="#64748b" />
            <input
              className="filter-input"
              value={findQuery}
              onChange={(e) => setFindQuery(e.target.value)}
              placeholder={t('stream.searchPlaceholder')}
            />
          </div>

          <div style={{ display: 'flex', gap: 4 }}>
            {(['all', 'c2s', 's2c'] as const).map((d) => (
              <button
                key={d}
                className={`chip ${dirFilter === d ? 'active' : ''}`}
                onClick={() => setDirFilter(d)}
              >
                {d === 'all' ? t('stream.dirAll') : d === 'c2s' ? 'Client → Server' : 'Server → Client'}
              </button>
            ))}
          </div>

          <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
            <button className={`btn btn-xs ${viewMode === 'text' ? 'btn-primary' : ''}`} onClick={() => setViewMode('text')}>
              {hasDecodedChunks ? t('stream.decodedMode') : 'UTF-8 / Text'}
            </button>
            {hasDecodedChunks && (
              <button className={`btn btn-xs ${viewMode === 'raw' ? 'btn-primary' : ''}`} onClick={() => setViewMode('raw')}>
                {t('stream.rawMode')}
              </button>
            )}
            <button className={`btn btn-xs ${viewMode === 'hex' ? 'btn-primary' : ''}`} onClick={() => setViewMode('hex')}>
              Hex
            </button>
            <button className="btn btn-xs" onClick={copyAll}>
              <Copy size={12} /> {copied ? t('hex.copied') : t('stream.copyAll')}
            </button>
          </div>
        </div>

        <div className="modal-body" style={{ background: 'var(--bg-0)' }}>
          {chunks.length === 0 ? (
            <div className="empty-state">{t('stream.empty')}</div>
          ) : (
            <>
              {chunks.map((c, idx) => (
                <div key={`${c.packetId}-${idx}`} className={`stream-bubble ${c.direction}`}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 6,
                      fontSize: 11.5,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span
                        style={{
                          fontWeight: 700,
                          color: c.direction === 'c2s' ? '#38bdf8' : '#34d399',
                        }}
                      >
                        {c.direction === 'c2s' ? 'CLIENT → SERVER' : 'SERVER → CLIENT'}
                      </span>
                      <button
                        className="btn btn-xs"
                        onClick={() => {
                          onClose();
                          onJumpToPacket(c.packetId);
                        }}
                        title={
                          c.packetIds && c.packetIds.length > 1
                            ? t('stream.reassembledTitle', {
                                packets: c.packetIds.map((id) => `#${id}`).join(', '),
                              })
                            : undefined
                        }
                      >
                        Packet #{c.packetId}
                        {c.packetIds && c.packetIds.length > 1 ? ` (+${c.packetIds.length - 1})` : ''}
                      </button>
                      {c.decoded && c.encoding && viewMode === 'text' && (
                        <span className="badge badge-blue">
                          {t('stream.decodedBadge', { encoding: c.encoding })}
                        </span>
                      )}
                      <span className="mono" style={{ color: 'var(--text-3)' }}>
                        {c.protocol} ·{' '}
                        {c.decoded && c.decodedSize && viewMode === 'text'
                          ? `${formatBytes(c.size)} → ${formatBytes(c.decodedSize)}`
                          : formatBytes(c.size)}{' '}
                        · {c.relSec.toFixed(3)}s
                      </span>
                    </div>
                  </div>
                  <pre
                    style={{
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                      fontFamily: 'var(--mono)',
                      fontSize: 12,
                      color: 'var(--text-0)',
                      margin: 0,
                    }}
                  >
                    {highlight(getChunkBody(c))}
                  </pre>
                </div>
              ))}

              {remainingChunks > 0 && (
                <div style={{ display: 'flex', justifyContent: 'center', padding: '12px 0' }}>
                  <button
                    className="btn"
                    onClick={handleLoadMoreChunks}
                    disabled={loadingMore}
                  >
                    {loadingMore
                      ? t('sessions.loadingMore')
                      : t('stream.loadMoreChunks', { remaining: remainingChunks.toLocaleString() })}
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
