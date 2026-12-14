import React, { useState } from 'react';
import { Activity, AlertTriangle, BarChart3, Network } from 'lucide-react';
import { formatBytes, protocolColor, stateBadgeClass } from '../api';
import { useI18n } from '../i18n';
import type { AnalyticsData } from '../types';

interface AnalyticsViewProps {
  analytics: AnalyticsData | null;
  onApplyFilter: (expr: string) => void;
}

function formatCompactCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${Math.round(n / 1_000)}k`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function formatClockTime(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (v: number) => String(v).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatRelTime(sec: number): string {
  if (sec >= 3600) {
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    return `${h}h${String(m).padStart(2, '0')}m${String(s).padStart(2, '0')}s`;
  }
  if (sec >= 60) {
    const m = Math.floor(sec / 60);
    const s = (sec % 60).toFixed(1);
    return `${m}m${s}s`;
  }
  return `${sec.toFixed(sec < 10 ? 2 : 1)}s`;
}

function formatFilterSec(sec: number, bucketWidth: number): string {
  const digits = bucketWidth > 0 && bucketWidth < 0.01 ? 6 : bucketWidth > 0 && bucketWidth < 1 ? 4 : 3;
  return Number(sec.toFixed(digits)).toString();
}

function formatPercent(part: number, total: number): string {
  if (total <= 0 || part <= 0) return '0.0%';
  const pct = (part / total) * 100;
  if (pct > 0 && pct < 0.1) return '<0.1%';
  return `${pct.toFixed(1)}%`;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({ analytics, onApplyFilter }) => {
  const { t } = useI18n();
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  if (!analytics || analytics.totalPackets === 0) {
    return (
      <div className="empty-state">
        <BarChart3 size={28} color="var(--text-3)" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('analytics.emptyTitle')}</div>
        <div style={{ fontSize: 12.5 }}>{t('analytics.emptyDesc')}</div>
      </div>
    );
  }

  const timeline = analytics.timeline || [];
  const totalAnomalies = (analytics.anomalies || []).reduce((acc, a) => acc + a.count, 0);
  const maxBucketPkts = Math.max(1, ...timeline.map((b) => b.packets));

  // Y-axis ticks (top to bottom: 100%, 50%, 0%)
  const yTicks = [maxBucketPkts, Math.round(maxBucketPkts / 2), 0];

  // X-axis evenly spaced tick indices (up to 6 ticks including first and last)
  const xTickIndices: number[] = [];
  if (timeline.length > 0) {
    const tickCount = Math.min(6, timeline.length);
    for (let i = 0; i < tickCount; i++) {
      const idx =
        tickCount === 1 ? 0 : Math.round((i * (timeline.length - 1)) / (tickCount - 1));
      if (!xTickIndices.includes(idx)) xTickIndices.push(idx);
    }
  }

  const hoveredBucket = hoveredIdx !== null ? timeline[hoveredIdx] ?? null : null;
  const firstClock = formatClockTime(timeline[0]?.timestamp);
  const lastClock = formatClockTime(timeline[timeline.length - 1]?.timestamp);

  const handleBucketClick = (bucket: (typeof timeline)[number], idx: number) => {
    if (bucket.packets <= 0) return;
    const startSec = bucket.relSec;
    const endSec = bucket.endRelSec ?? timeline[idx + 1]?.relSec ?? analytics.durationSec;
    const width = Math.max(0, endSec - startSec);
    const startStr = formatFilterSec(startSec, width);
    if (endSec > startSec) {
      const endStr = formatFilterSec(endSec, width);
      const upperOp = idx === timeline.length - 1 ? '<=' : '<';
      onApplyFilter(`time >= ${startStr} && time ${upperOp} ${endStr}`);
    } else {
      onApplyFilter(`time >= ${startStr}`);
    }
  };

  return (
    <div className="analytics-workspace">
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">{t('analytics.totalPackets')}</div>
          <div className="kpi-value">{analytics.totalPackets.toLocaleString()}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {t('analytics.captureDuration', { sec: analytics.durationSec.toFixed(2) })}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">{t('analytics.totalVolume')}</div>
          <div className="kpi-value">{formatBytes(analytics.totalBytes)}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {t('analytics.avgSize', { bytes: Math.round(analytics.totalBytes / Math.max(1, analytics.totalPackets)) })}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">{t('analytics.trackedSessions')}</div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>
            {analytics.totalSessions.toLocaleString()}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {t('analytics.trackedSessionsSub')}
          </div>
        </div>
        <div
          className="kpi-card"
          style={{ cursor: totalAnomalies > 0 ? 'pointer' : 'default' }}
          onClick={() => totalAnomalies > 0 && onApplyFilter('anomaly')}
        >
          <div className="kpi-label">{t('analytics.anomalies')}</div>
          <div className="kpi-value" style={{ color: totalAnomalies > 0 ? 'var(--rose)' : 'var(--emerald)' }}>
            {totalAnomalies.toLocaleString()}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {totalAnomalies > 0 ? t('analytics.clickFilterAnomalies') : t('analytics.healthyTraffic')}
          </div>
        </div>
      </div>

      {/* Time-Series Packet I/O Distribution with Time Axis & Counts */}
      <div className="panel-card">
        <div className="panel-card-title" style={{ flexWrap: 'wrap', gap: 8 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
              <Activity size={14} color="var(--accent)" /> {t('analytics.ioTitle')}
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 11, color: 'var(--text-3)', fontWeight: 500 }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--accent)', opacity: 0.85 }} />
                {t('analytics.ioLegendPackets')}
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--rose)' }} />
                {t('analytics.ioLegendAnomalies')}
              </span>
            </span>
          </span>

          <span className="mono" style={{ fontSize: 11.5, color: hoveredBucket ? 'var(--text-0)' : 'var(--text-3)' }}>
            {hoveredBucket ? (
              <>
                {formatClockTime(hoveredBucket.timestamp) ? `${formatClockTime(hoveredBucket.timestamp)} · ` : ''}
                {formatRelTime(hoveredBucket.relSec)}
                {hoveredBucket.endRelSec != null ? `–${formatRelTime(hoveredBucket.endRelSec)}` : ''}
                {' · '}
                <strong style={{ color: 'var(--accent)' }}>{hoveredBucket.packets.toLocaleString()} pkts</strong>
                {` (${formatBytes(hoveredBucket.bytes)})`}
                {hoveredBucket.anomalies > 0 && (
                  <strong style={{ color: 'var(--rose)', marginLeft: 6 }}>
                    · {t('analytics.ioLegendAnomalies')} {hoveredBucket.anomalies.toLocaleString()}
                  </strong>
                )}
              </>
            ) : (
              <>
                {firstClock && lastClock ? `${firstClock} — ${lastClock} · ` : ''}
                0.00s — {analytics.durationSec.toFixed(2)}s ·{' '}
                {t('analytics.ioPeak', { count: maxBucketPkts.toLocaleString() })}
              </>
            )}
          </span>
        </div>

        <div style={{ display: 'flex', gap: 8, alignItems: 'stretch', marginTop: 4 }}>
          {/* Y-axis count ticks */}
          <div
            className="mono"
            style={{
              width: 44,
              flexShrink: 0,
              height: 170,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              alignItems: 'flex-end',
              paddingTop: 14,
              paddingBottom: 2,
              fontSize: 10.5,
              color: 'var(--text-3)',
              userSelect: 'none',
            }}
          >
            {yTicks.map((val, i) => (
              <span key={i}>{formatCompactCount(val)}</span>
            ))}
          </div>

          {/* Plot + X-axis */}
          <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
            <div
              style={{
                position: 'relative',
                height: 170,
                display: 'flex',
                alignItems: 'flex-end',
                gap: 3,
                paddingTop: 18,
                borderBottom: '1px solid var(--border)',
                borderLeft: '1px solid var(--border)',
                paddingLeft: 4,
                paddingRight: 4,
              }}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              {/* Horizontal reference grid lines */}
              <div
                style={{
                  position: 'absolute',
                  left: 0,
                  right: 0,
                  top: 18,
                  borderTop: '1px dashed var(--border-subtle)',
                  pointerEvents: 'none',
                }}
              />
              <div
                style={{
                  position: 'absolute',
                  left: 0,
                  right: 0,
                  top: 'calc(18px + (100% - 18px) * 0.5)',
                  borderTop: '1px dashed var(--border-subtle)',
                  pointerEvents: 'none',
                }}
              />

              {timeline.map((b, idx) => {
                const isHovered = hoveredIdx === idx;
                const isClickable = b.packets > 0;
                const heightPct = b.packets > 0 ? Math.max(2, (b.packets / maxBucketPkts) * 100) : 0;
                const anomPct = b.anomalies > 0 ? Math.max(3, (b.anomalies / maxBucketPkts) * 100) : 0;
                const clockStr = formatClockTime(b.timestamp);
                const baseTip = `${clockStr ? `${clockStr} (` : ''}${formatRelTime(b.relSec)}${b.endRelSec != null ? `–${formatRelTime(b.endRelSec)}` : ''}${clockStr ? ')' : ''}: ${b.packets.toLocaleString()} pkts (${formatBytes(b.bytes)}), ${t('analytics.ioLegendAnomalies')} ${b.anomalies.toLocaleString()}`;
                const tip = isClickable ? `${baseTip} — ${t('analytics.ioClickHint')}` : baseTip;

                return (
                  <div
                    key={idx}
                    title={tip}
                    role={isClickable ? 'button' : undefined}
                    tabIndex={isClickable ? 0 : undefined}
                    onMouseEnter={() => setHoveredIdx(idx)}
                    onClick={() => handleBucketClick(b, idx)}
                    onKeyDown={(e) => {
                      if (isClickable && (e.key === 'Enter' || e.key === ' ')) {
                        e.preventDefault();
                        handleBucketClick(b, idx);
                      }
                    }}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      height: '100%',
                      display: 'flex',
                      flexDirection: 'column',
                      justifyContent: 'flex-end',
                      alignItems: 'center',
                      position: 'relative',
                      background: isHovered ? 'var(--bg-hover)' : 'transparent',
                      borderRadius: '4px 4px 0 0',
                      cursor: isClickable ? 'pointer' : 'default',
                    }}
                  >
                    {/* Bar container sized accurately to plot area height */}
                    <div
                      style={{
                        width: '100%',
                        maxWidth: 26,
                        height: `${heightPct}%`,
                        position: 'relative',
                      }}
                    >
                      {b.packets > 0 && (
                        <span
                          className="mono"
                          style={{
                            position: 'absolute',
                            bottom: 'calc(100% + 3px)',
                            left: '50%',
                            transform: 'translateX(-50%)',
                            fontSize: 9.5,
                            lineHeight: 1,
                            color: isHovered ? 'var(--text-0)' : 'var(--text-3)',
                            fontWeight: isHovered ? 700 : 500,
                            whiteSpace: 'nowrap',
                            userSelect: 'none',
                            pointerEvents: 'none',
                          }}
                        >
                          {formatCompactCount(b.packets)}
                        </span>
                      )}
                      <div
                        style={{
                          width: '100%',
                          height: '100%',
                          position: 'relative',
                          borderRadius: '3px 3px 0 0',
                          background: 'var(--accent)',
                          opacity: isHovered ? 1 : 0.8,
                          transition: 'opacity 0.1s',
                          overflow: 'hidden',
                        }}
                      >
                        {b.anomalies > 0 && (
                          <div
                            style={{
                              position: 'absolute',
                              left: 0,
                              right: 0,
                              bottom: 0,
                              height: `${Math.min(100, (anomPct / Math.max(1, heightPct)) * 100)}%`,
                              minHeight: 3,
                              background: 'var(--rose)',
                            }}
                          />
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* X-axis time ticks */}
            <div
              className="mono"
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'flex-start',
                paddingTop: 6,
                paddingLeft: 4,
                paddingRight: 4,
                fontSize: 10.5,
                color: 'var(--text-3)',
                userSelect: 'none',
              }}
            >
              {xTickIndices.map((idx, pos) => {
                const b = timeline[idx];
                const clockStr = formatClockTime(b?.timestamp);
                const relStr = formatRelTime(b?.relSec ?? 0);
                const align =
                  pos === 0 ? 'left' : pos === xTickIndices.length - 1 ? 'right' : 'center';
                return (
                  <div key={idx} style={{ textAlign: align, lineHeight: 1.25 }}>
                    <div style={{ color: 'var(--text-2)' }}>{clockStr || relStr}</div>
                    {clockStr && <div style={{ fontSize: 9.5, color: 'var(--text-3)' }}>+{relStr}</div>}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      <div className="chart-grid">
        <div className="panel-card">
          <div className="panel-card-title">
            <span>{t('analytics.protoTitle')}</span>
            <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{t('analytics.protoHeaderMeta')}</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            {(analytics.protocols || []).map((p) => {
              const sharePct = (p.count / Math.max(1, analytics.totalPackets)) * 100;
              const barPct = p.count > 0 ? Math.max(1.5, sharePct) : 0;
              const col = protocolColor(p.name);
              return (
                <div
                  key={p.name}
                  style={{ cursor: 'pointer' }}
                  onClick={() => onApplyFilter(p.name.toLowerCase())}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, marginBottom: 4, gap: 8 }}>
                    <span className="mono" style={{ fontWeight: 600, color: col }}>
                      {p.name}
                    </span>
                    <span className="mono" style={{ color: 'var(--text-2)', display: 'flex', alignItems: 'center', gap: 6 }}>
                      <strong style={{ color: 'var(--text-0)', minWidth: 44, textAlign: 'right' }}>
                        {formatPercent(p.count, analytics.totalPackets)}
                      </strong>
                      <span style={{ color: 'var(--text-3)' }}>·</span>
                      <span>{p.count.toLocaleString()} pkts</span>
                      <span style={{ color: 'var(--text-3)' }}>·</span>
                      <span>{formatBytes(p.bytes || 0)}</span>
                    </span>
                  </div>
                  <div style={{ height: 7, background: 'var(--bg-0)', borderRadius: 99, overflow: 'hidden' }}>
                    <div style={{ width: `${barPct}%`, height: '100%', background: col, borderRadius: 99 }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="panel-card">
            <div className="panel-card-title">
              <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Network size={14} color="var(--emerald)" /> {t('analytics.topTalkersTitle')}
              </span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {(analytics.topTalkers || []).slice(0, 6).map((tk) => (
                <div
                  key={tk.ip}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    padding: '5px 8px',
                    borderRadius: 6,
                    background: 'var(--bg-0)',
                    cursor: 'pointer',
                  }}
                  onClick={() => onApplyFilter(`ip == ${tk.ip}`)}
                >
                  <span className="mono" style={{ fontWeight: 600 }}>
                    {tk.ip}
                  </span>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)' }}>
                    {tk.packets.toLocaleString()} pkts · {formatBytes(tk.bytes)}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-card-title">
              <span>{t('analytics.statesAnomaliesTitle')}</span>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {(analytics.sessionStates || []).map((st) => (
                <button
                  key={st.name}
                  className={`badge ${stateBadgeClass(st.name)}`}
                  style={{ border: 'none', cursor: 'pointer', padding: '4px 9px', fontSize: 11.5 }}
                  onClick={() => onApplyFilter(`state == ${st.name}`)}
                >
                  {st.name}: {st.count.toLocaleString()}
                </button>
              ))}
            </div>
            {(analytics.anomalies || []).length > 0 && (
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
                {analytics.anomalies.map((a) => (
                  <button
                    key={a.name}
                    className="badge badge-red"
                    style={{ border: 'none', cursor: 'pointer', padding: '4px 9px', fontSize: 11.5 }}
                    onClick={() => onApplyFilter('anomaly')}
                  >
                    <AlertTriangle size={11} /> {a.name}: {a.count.toLocaleString()}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
