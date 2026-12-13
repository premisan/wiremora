import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  FileX2,
  FolderOpen,
  GitBranch,
  Layers,
  Moon,
  Network,
  Play,
  Radio,
  RotateCcw,
  Save,
  Search,
  Square,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import { api, defaultSaveFilename, formatBytes } from '../api';
import { useI18n } from '../i18n';
import type { ActiveTab, EngineStatus, InterfaceInfo } from '../types';

interface TopBarProps {
  status: EngineStatus | null;
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  onRefresh: () => void;
  onOpenLocalFile: () => void;
  pickingLocalFile?: boolean;
  onNotify: (msg: string) => void;
  filterExpr: string;
  sessionFilter: number | null;
  liveModalSignal: number;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  status,
  activeTab,
  onTabChange,
  onRefresh,
  onOpenLocalFile,
  pickingLocalFile = false,
  onNotify,
  filterExpr,
  sessionFilter,
  liveModalSignal,
  theme,
  onToggleTheme,
}) => {
  const { lang, toggleLang, t } = useI18n();
  const saveMenuRef = useRef<HTMLDivElement>(null);
  const [showSaveMenu, setShowSaveMenu] = useState(false);
  const [showLiveModal, setShowLiveModal] = useState(false);
  const [ifaces, setIfaces] = useState<InterfaceInfo[]>([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [bpf, setBpf] = useState('');
  const [resetBeforeLive, setResetBeforeLive] = useState(true);
  const [liveErr, setLiveErr] = useState('');
  const [busy, setBusy] = useState(false);

  const openLiveModal = async () => {
    setLiveErr('');
    setShowLiveModal(true);
    try {
      const list = await api.getInterfaces();
      setIfaces(list);
      const preferred =
        list.find((i) => i.up && !i.loopback && (i.addresses?.length ?? 0) > 0) ||
        list.find((i) => i.up) ||
        list[0];
      if (preferred && !selectedIface) {
        setSelectedIface(preferred.name);
      }
    } catch (e) {
      setLiveErr(e instanceof Error ? e.message : t('live.ifaceFetchError'));
    }
  };

  useEffect(() => {
    if (liveModalSignal > 0) {
      openLiveModal();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveModalSignal]);

  useEffect(() => {
    if (!showSaveMenu) return;
    const onMouseDown = (e: MouseEvent) => {
      if (saveMenuRef.current && !saveMenuRef.current.contains(e.target as Node)) {
        setShowSaveMenu(false);
      }
    };
    window.addEventListener('mousedown', onMouseDown);
    return () => window.removeEventListener('mousedown', onMouseDown);
  }, [showSaveMenu]);

  const handleStartLive = async () => {
    if (!selectedIface) return;
    setBusy(true);
    setLiveErr('');
    try {
      await api.startCapture(selectedIface, bpf, resetBeforeLive);
      setShowLiveModal(false);
      onRefresh();
    } catch (e) {
      setLiveErr(e instanceof Error ? e.message : t('live.startError'));
    } finally {
      setBusy(false);
    }
  };

  const handleStopLive = async () => {
    await api.stopCapture();
    onRefresh();
  };

  const isLive = Boolean(status?.live.running);
  const isFileLoaded = !isLive && status?.sourceKind === 'file';
  const hasPackets = (status?.packetCount ?? 0) > 0;
  const showResetAction = isLive || isFileLoaded || hasPackets;

  const handleContextClear = async () => {
    if (isLive) {
      await api.clear(true);
      onNotify(t('toast.bufferCleared'));
    } else if (isFileLoaded) {
      await api.clear(false);
      onNotify(t('toast.fileClosed'));
    } else {
      await api.clear(false);
      onNotify(t('toast.captureCleared'));
    }
    onRefresh();
  };

  const handleSavePcap = async (format: 'pcapng' | 'pcap') => {
    setShowSaveMenu(false);
    const filename = defaultSaveFilename('wiremora', format);

    const savePicker = (
      window as Window & {
        showSaveFilePicker?: (opts: {
          suggestedName?: string;
        }) => Promise<{
          createWritable: () => Promise<
            WritableStream<Uint8Array> & {
              write: (data: Blob) => Promise<void>;
              close: () => Promise<void>;
            }
          >;
          name?: string;
        }>;
      }
    ).showSaveFilePicker;

    if (savePicker) {
      try {
        const handle = await savePicker({ suggestedName: filename });
        const chosenName = handle.name || filename;
        const lower = chosenName.toLowerCase();
        const actualFmt: 'pcapng' | 'pcap' = lower.endsWith('.pcap')
          ? 'pcap'
          : lower.endsWith('.pcapng')
            ? 'pcapng'
            : format;
        const url = api.exportUrl(filterExpr, sessionFilter, chosenName, actualFmt);
        const res = await fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const writable = await handle.createWritable();
        if (res.body && typeof res.body.pipeTo === 'function') {
          await res.body.pipeTo(writable);
        } else {
          const blob = await res.blob();
          await writable.write(blob);
          await writable.close();
        }
        onNotify(
          t('toast.saved', {
            name: chosenName,
            format: actualFmt === 'pcapng' ? t('toast.savedPcapng') : t('toast.savedPcap'),
          }),
        );
      } catch (e) {
        if (e instanceof DOMException && e.name === 'AbortError') return;
        onNotify(t('toast.saveFailed', { err: e instanceof Error ? e.message : t('toast.unknownError') }));
      }
      return;
    }

    const url = api.exportUrl(filterExpr, sessionFilter, filename, format);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const resetTitle = isLive
    ? t('topbar.clearBufferTitle')
    : isFileLoaded
      ? t('topbar.closeFileTitle')
      : t('topbar.clearCaptureTitle');

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <div className="brand-logo" title="WireMora">
            <Activity size={17} />
          </div>
          <div>
            <div className="brand-title">
              WireMora
              {isLive && (
                <span className="badge badge-red" style={{ marginLeft: 4 }}>
                  <span className="live-dot" /> LIVE {status?.live.interface}
                </span>
              )}
              {status?.truncated && (
                <span
                  className="badge badge-amber"
                  style={{ marginLeft: 4 }}
                  title={t('topbar.truncatedTitle', { max: (status.maxPackets ?? 0).toLocaleString() })}
                >
                  {t('topbar.truncatedBadge')}
                </span>
              )}
            </div>
            <div className="brand-sub" title={status?.sourceName || ''}>
              {status ? `${status.sourceName} · ${formatBytes(status.totalBytes)}` : t('topbar.connecting')}
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Main views">
          <button
            className={`nav-tab ${activeTab === 'packets' ? 'active' : ''}`}
            onClick={() => onTabChange('packets')}
          >
            <Layers size={14} />
            {t('nav.packets')}
            <span className="nav-count">{status?.packetCount ?? 0}</span>
          </button>
          <button
            className={`nav-tab ${activeTab === 'sessions' ? 'active' : ''}`}
            onClick={() => onTabChange('sessions')}
          >
            <GitBranch size={14} />
            {t('nav.sessions')}
            <span className="nav-count">{status?.sessionCount ?? 0}</span>
          </button>
          <button
            className={`nav-tab ${activeTab === 'topology' ? 'active' : ''}`}
            onClick={() => onTabChange('topology')}
          >
            <Network size={14} />
            {t('nav.topology')}
          </button>
          <button
            className={`nav-tab ${activeTab === 'search' ? 'active' : ''}`}
            onClick={() => onTabChange('search')}
          >
            <Search size={14} />
            {t('nav.search')}
          </button>
          <button
            className={`nav-tab ${activeTab === 'analytics' ? 'active' : ''}`}
            onClick={() => onTabChange('analytics')}
          >
            <BarChart3 size={14} />
            {t('nav.analytics')}
          </button>
        </nav>

        <div className="topbar-actions">
          {isLive ? (
            <button
              className="btn btn-icon btn-danger"
              onClick={handleStopLive}
              title={t('topbar.stopCapture')}
              aria-label={t('topbar.stopCapture')}
            >
              <Square size={14} fill="currentColor" />
            </button>
          ) : (
            <button
              className="btn btn-icon btn-primary"
              onClick={openLiveModal}
              title={t('topbar.startCapture')}
              aria-label={t('topbar.startCapture')}
            >
              <Radio size={15} />
            </button>
          )}

          <button
            className="btn btn-icon"
            onClick={onOpenLocalFile}
            disabled={pickingLocalFile}
            title={t('topbar.openFile')}
            aria-label={t('topbar.openFile')}
          >
            <FolderOpen size={15} />
          </button>

          {hasPackets && (
            <div ref={saveMenuRef} style={{ position: 'relative' }}>
              <button
                className="btn btn-icon"
                onClick={() => setShowSaveMenu((v) => !v)}
                title={t('topbar.save')}
                aria-label={t('topbar.save')}
              >
                <Save size={15} />
              </button>
              {showSaveMenu && (
                <div className="dropdown-panel" style={{ left: 'auto', right: 0, width: 255, padding: 6 }}>
                  <div className="dropdown-section-header">{t('topbar.saveFormatTitle')}</div>
                  <div className="dropdown-item" onClick={() => handleSavePcap('pcapng')}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                      <span className="dropdown-item-code">{t('topbar.savePcapng')}</span>
                      <span className="dropdown-item-desc">{t('topbar.savePcapngDesc')}</span>
                    </div>
                  </div>
                  <div className="dropdown-item" onClick={() => handleSavePcap('pcap')}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                      <span className="dropdown-item-code">{t('topbar.savePcap')}</span>
                      <span className="dropdown-item-desc">{t('topbar.savePcapDesc')}</span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {showResetAction && (
            <button
              className="btn btn-icon"
              onClick={handleContextClear}
              title={resetTitle}
              aria-label={resetTitle}
            >
              {isLive ? <RotateCcw size={15} /> : isFileLoaded ? <FileX2 size={15} /> : <Trash2 size={15} />}
            </button>
          )}

          <button
            className="btn btn-icon"
            onClick={onToggleTheme}
            title={theme === 'dark' ? t('topbar.switchToLight') : t('topbar.switchToDark')}
            aria-label={theme === 'dark' ? t('topbar.switchToLight') : t('topbar.switchToDark')}
          >
            {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
          </button>

          <button
            className="btn btn-icon mono"
            style={{ fontSize: 11, fontWeight: 700 }}
            onClick={toggleLang}
            title={t('topbar.switchLang')}
            aria-label={t('topbar.switchLang')}
          >
            {lang.toUpperCase()}
          </button>
        </div>
      </header>

      {showLiveModal && (
        <div className="modal-backdrop" onClick={() => setShowLiveModal(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600 }}>
                <Radio size={16} color="var(--accent)" />
                {t('live.modalTitle')}
              </div>
              <button className="btn btn-xs" onClick={() => setShowLiveModal(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <div style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 6 }}>{t('live.selectIface')}</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 210, overflowY: 'auto' }}>
                  {ifaces.map((ifc) => (
                    <label
                      key={ifc.name}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        padding: '8px 10px',
                        borderRadius: 7,
                        cursor: 'pointer',
                        border: `1px solid ${selectedIface === ifc.name ? 'var(--accent)' : 'var(--border)'}`,
                        background: selectedIface === ifc.name ? 'var(--accent-dim)' : 'var(--bg-0)',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <input
                          type="radio"
                          name="iface"
                          checked={selectedIface === ifc.name}
                          onChange={() => setSelectedIface(ifc.name)}
                        />
                        <span className="mono" style={{ fontWeight: 600 }}>
                          {ifc.name}
                        </span>
                        {ifc.up && <span className="badge badge-emerald">UP</span>}
                        {ifc.loopback && <span className="badge badge-slate">LOOPBACK</span>}
                      </div>
                      <span className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                        {(ifc.addresses || []).slice(0, 2).join(', ') || t('live.noIp')}
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              <div>
                <div style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 6 }}>{t('live.bpfLabel')}</div>
                <input
                  className="filter-input"
                  style={{
                    width: '100%',
                    background: 'var(--bg-0)',
                    border: '1px solid var(--border)',
                    borderRadius: 7,
                    padding: '7px 10px',
                  }}
                  value={bpf}
                  onChange={(e) => setBpf(e.target.value)}
                  placeholder={t('live.bpfPlaceholder')}
                />
                <div style={{ display: 'flex', gap: 6, marginTop: 6, flexWrap: 'wrap' }}>
                  {['tcp port 80 or tcp port 443', 'udp port 53', 'icmp', 'not port 22'].map((preset) => (
                    <button key={preset} className="chip" onClick={() => setBpf(preset)}>
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: 'var(--text-1)' }}>
                <input
                  type="checkbox"
                  checked={resetBeforeLive}
                  onChange={(e) => setResetBeforeLive(e.target.checked)}
                />
                {t('live.resetBeforeStart')}
              </label>

              {status?.live.lastError && !liveErr && (
                <div style={{ fontSize: 12, color: 'var(--rose)', background: 'rgba(244,63,94,0.1)', padding: 10, borderRadius: 6 }}>
                  {t('live.lastError', { err: status.live.lastError })}
                </div>
              )}
              {liveErr && (
                <div style={{ fontSize: 12, color: 'var(--rose)', background: 'rgba(244,63,94,0.1)', padding: 10, borderRadius: 6 }}>
                  {liveErr}
                  <div style={{ color: 'var(--text-2)', marginTop: 4 }}>
                    {t('live.permissionHint', { iface: selectedIface || 'en0' })}
                  </div>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button className="btn" onClick={() => setShowLiveModal(false)}>
                  {t('live.cancel')}
                </button>
                <button className="btn btn-primary" disabled={!selectedIface || busy} onClick={handleStartLive}>
                  <Play size={13} fill="currentColor" />
                  {t('live.start')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
