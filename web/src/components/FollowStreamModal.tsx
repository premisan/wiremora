import React, { useEffect, useState } from 'react';
import { Copy, MessageSquareText, Search, X } from 'lucide-react';
import { api, formatBytes, stateBadgeClass } from '../api';
import { useI18n } from '../i18n';
import type { SessionDetail } from '../types';

interface FollowStreamModalProps {
  sessionId: number | null;
  onClose: () => void;
  onJumpToPacket: (packetId: number) => void;
}

export const FollowStreamModal: React.FC<FollowStreamModalProps> = ({
  sessionId,
  onClose,
  onJumpToPacket,
}) => {
  const { t } = useI18n();
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [viewMode, setViewMode] = useState<'text' | 'hex'>('text');
  const [dirFilter, setDirFilter] = useState<'all' | 'c2s' | 's2c'>('all');
  const [findQuery, setFindQuery] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!sessionId) return;
    api.getSessionDetail(sessionId).then(setDetail).catch(() => setDetail(null));
  }, [sessionId]);

  if (!sessionId) return null;

  const chunks = (detail?.chunks || []).filter((c) => {
    if (dirFilter !== 'all' && c.direction !== dirFilter) return false;
    if (findQuery.trim()) {
      const q = findQuery.toLowerCase();
      const body = viewMode === 'hex' ? c.hex : c.text;
      return body.toLowerCase().includes(q);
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
      .map(
        (c) =>
          `=== [${c.direction === 'c2s' ? 'CLIENT → SERVER' : 'SERVER → CLIENT'} | Packet #${c.packetId} | ${c.size}B] ===\n${viewMode === 'hex' ? c.hex : c.text}`,
      )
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
              UTF-8 / Text
            </button>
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
            chunks.map((c, idx) => (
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
                    >
                      Packet #{c.packetId}
                    </button>
                    <span className="mono" style={{ color: 'var(--text-3)' }}>
                      {c.protocol} · {formatBytes(c.size)} · {c.relSec.toFixed(3)}s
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
                  {highlight(viewMode === 'hex' ? c.hex : c.text)}
                </pre>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
