import React from 'react';
import { Activity, AlertTriangle, BarChart3, Network } from 'lucide-react';
import { formatBytes, protocolColor, stateBadgeClass } from '../api';
import { useI18n } from '../i18n';
import type { AnalyticsData } from '../types';

interface AnalyticsViewProps {
  analytics: AnalyticsData | null;
  onApplyFilter: (expr: string) => void;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({ analytics, onApplyFilter }) => {
  const { t } = useI18n();

  if (!analytics || analytics.totalPackets === 0) {
    return (
      <div className="empty-state">
        <BarChart3 size={28} color="var(--text-3)" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>{t('analytics.emptyTitle')}</div>
        <div style={{ fontSize: 12.5 }}>{t('analytics.emptyDesc')}</div>
      </div>
    );
  }

  const totalAnomalies = (analytics.anomalies || []).reduce((acc, a) => acc + a.count, 0);
  const maxBucketPkts = Math.max(1, ...(analytics.timeline || []).map((b) => b.packets));
  const maxProtoCount = Math.max(1, ...(analytics.protocols || []).map((p) => p.count));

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
            {totalAnomalies}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {totalAnomalies > 0 ? t('analytics.clickFilterAnomalies') : t('analytics.healthyTraffic')}
          </div>
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Activity size={14} color="var(--accent)" /> {t('analytics.ioTitle')}
          </span>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
            0.00s — {analytics.durationSec.toFixed(2)}s
          </span>
        </div>
        <div style={{ width: '100%', height: 170 }}>
          <svg width="100%" height="100%" viewBox="0 0 900 160" preserveAspectRatio="none">
            {(analytics.timeline || []).map((b, idx) => {
              const barW = 900 / Math.max(1, analytics.timeline.length);
              const h = (b.packets / maxBucketPkts) * 130;
              const anomH = (b.anomalies / maxBucketPkts) * 130;
              const x = idx * barW + 3;
              const w = Math.max(4, barW - 6);
              return (
                <g key={idx}>
                  <rect
                    x={x}
                    y={145 - h}
                    width={w}
                    height={Math.max(2, h)}
                    rx={3}
                    fill="var(--accent)"
                    opacity={0.78}
                  >
                    <title>{`${b.relSec.toFixed(2)}s: ${b.packets} pkts (${formatBytes(b.bytes)}), anomalies ${b.anomalies}`}</title>
                  </rect>
                  {b.anomalies > 0 && (
                    <rect
                      x={x}
                      y={145 - anomH}
                      width={w}
                      height={Math.max(4, anomH)}
                      rx={3}
                      fill="var(--rose)"
                    />
                  )}
                </g>
              );
            })}
            <line x1="0" y1="146" x2="900" y2="146" stroke="var(--border)" strokeWidth="1" />
          </svg>
        </div>
      </div>

      <div className="chart-grid">
        <div className="panel-card">
          <div className="panel-card-title">
            <span>{t('analytics.protoTitle')}</span>
            <span style={{ fontSize: 11, color: 'var(--text-3)' }}>Packets / Volume</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            {(analytics.protocols || []).map((p) => {
              const pct = Math.round((p.count / maxProtoCount) * 100);
              const col = protocolColor(p.name);
              return (
                <div
                  key={p.name}
                  style={{ cursor: 'pointer' }}
                  onClick={() => onApplyFilter(p.name.toLowerCase())}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span className="mono" style={{ fontWeight: 600, color: col }}>
                      {p.name}
                    </span>
                    <span className="mono" style={{ color: 'var(--text-2)' }}>
                      {p.count} pkts · {formatBytes(p.bytes || 0)}
                    </span>
                  </div>
                  <div style={{ height: 7, background: 'var(--bg-0)', borderRadius: 99, overflow: 'hidden' }}>
                    <div style={{ width: `${pct}%`, height: '100%', background: col, borderRadius: 99 }} />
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
                    {tk.packets} pkts · {formatBytes(tk.bytes)}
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
                  {st.name}: {st.count}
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
                    <AlertTriangle size={11} /> {a.name}: {a.count}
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
