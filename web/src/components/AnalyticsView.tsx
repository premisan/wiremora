import React from 'react';
import { Activity, AlertTriangle, BarChart3, Network } from 'lucide-react';
import { formatBytes, protocolColor, stateBadgeClass } from '../api';
import type { AnalyticsData } from '../types';

interface AnalyticsViewProps {
  analytics: AnalyticsData | null;
  onApplyFilter: (expr: string) => void;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({ analytics, onApplyFilter }) => {
  if (!analytics || analytics.totalPackets === 0) {
    return (
      <div className="empty-state">
        <BarChart3 size={28} color="#64748b" />
        <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-0)' }}>통계 데이터가 없습니다</div>
        <div style={{ fontSize: 12.5 }}>패킷을 캡처하거나 PCAP 파일을 열면 실시간 I/O 그래프와 프로토콜 분포가 표시됩니다.</div>
      </div>
    );
  }

  const totalAnomalies = (analytics.anomalies || []).reduce((acc, a) => acc + a.count, 0);
  const maxBucketPkts = Math.max(1, ...(analytics.timeline || []).map((b) => b.packets));
  const maxProtoCount = Math.max(1, ...(analytics.protocols || []).map((p) => p.count));

  return (
    <div className="analytics-workspace">
      {/* KPI Cards */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">총 패킷 수</div>
          <div className="kpi-value">{analytics.totalPackets.toLocaleString()}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            캡처 시간 {analytics.durationSec.toFixed(2)}초
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">총 트래픽 볼륨</div>
          <div className="kpi-value">{formatBytes(analytics.totalBytes)}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            평균 {Math.round(analytics.totalBytes / Math.max(1, analytics.totalPackets))} B / pkt
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">추적된 세션 / 커넥션</div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>
            {analytics.totalSessions.toLocaleString()}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            TCP / UDP / ICMP / ARP 통합 추적
          </div>
        </div>
        <div
          className="kpi-card"
          style={{ cursor: totalAnomalies > 0 ? 'pointer' : 'default' }}
          onClick={() => totalAnomalies > 0 && onApplyFilter('anomaly')}
        >
          <div className="kpi-label">탐지된 이상 이벤트</div>
          <div className="kpi-value" style={{ color: totalAnomalies > 0 ? 'var(--rose)' : 'var(--emerald)' }}>
            {totalAnomalies}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {totalAnomalies > 0 ? '클릭하여 이상 패킷 필터링' : '정상 트래픽'}
          </div>
        </div>
      </div>

      {/* I/O Timeline Chart */}
      <div className="panel-card">
        <div className="panel-card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Activity size={14} color="#38bdf8" /> 시간별 패킷 I/O 분포 (이상 패킷 스파이크 표시)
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
                    <title>{`${b.relSec.toFixed(2)}s: ${b.packets} pkts (${formatBytes(b.bytes)}), 이상 ${b.anomalies}`}</title>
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

      {/* Bottom Grid: Protocols + Talkers & States/Anomalies */}
      <div className="chart-grid">
        <div className="panel-card">
          <div className="panel-card-title">
            <span>프로토콜 분포 (클릭하여 필터링)</span>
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
                <Network size={14} color="#34d399" /> Top Talkers (IP 클릭 시 필터링)
              </span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {(analytics.topTalkers || []).slice(0, 6).map((t) => (
                <div
                  key={t.ip}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    padding: '5px 8px',
                    borderRadius: 6,
                    background: 'var(--bg-0)',
                    cursor: 'pointer',
                  }}
                  onClick={() => onApplyFilter(`ip == ${t.ip}`)}
                >
                  <span className="mono" style={{ fontWeight: 600 }}>
                    {t.ip}
                  </span>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)' }}>
                    {t.packets} pkts · {formatBytes(t.bytes)}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-card-title">
              <span>세션 상태 & 이상 패킷 요약</span>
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
