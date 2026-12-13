import React, { useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  Download,
  FileX2,
  FolderOpen,
  GitBranch,
  Languages,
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
import { api, formatBytes } from '../api';
import { useI18n } from '../i18n';
import type { ActiveTab, EngineStatus, InterfaceInfo } from '../types';

type MenuId = 'file' | 'capture' | 'view';
const MENU_ORDER: MenuId[] = ['file', 'capture', 'view'];
const GITHUB_URL = 'https://github.com/premisan/wiremora';

interface TopBarProps {
  status: EngineStatus | null;
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  onRefresh: () => void;
  onOpenLocalFile: () => void;
  pickingLocalFile?: boolean;
  onNotify: (msg: string) => void;
  onExportPackets: (opts: { mode: 'save' | 'saveAs' | 'exportFiltered'; format?: 'pcapng' | 'pcap' }) => void;
  exporting?: boolean;
  hasActiveFilter: boolean;
  matchedCount: number;
  totalCount: number;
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
  onExportPackets,
  exporting = false,
  hasActiveFilter,
  matchedCount,
  totalCount,
  liveModalSignal,
  theme,
  onToggleTheme,
}) => {
  const { lang, toggleLang, t } = useI18n();
  const menubarRef = useRef<HTMLDivElement>(null);
  const [openMenu, setOpenMenu] = useState<MenuId | null>(null);
  const [showLiveModal, setShowLiveModal] = useState(false);
  const [ifaces, setIfaces] = useState<InterfaceInfo[]>([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [bpf, setBpf] = useState('');
  const [resetBeforeLive, setResetBeforeLive] = useState(true);
  const [liveErr, setLiveErr] = useState('');
  const [busy, setBusy] = useState(false);

  const openLiveModal = async () => {
    setOpenMenu(null);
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
    if (!openMenu) return;
    const onMouseDown = (e: MouseEvent) => {
      if (menubarRef.current && !menubarRef.current.contains(e.target as Node)) {
        setOpenMenu(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpenMenu(null);
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        setOpenMenu((cur) => {
          if (!cur) return null;
          const idx = MENU_ORDER.indexOf(cur);
          return MENU_ORDER[(idx + 1) % MENU_ORDER.length];
        });
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        setOpenMenu((cur) => {
          if (!cur) return null;
          const idx = MENU_ORDER.indexOf(cur);
          return MENU_ORDER[(idx - 1 + MENU_ORDER.length) % MENU_ORDER.length];
        });
      }
    };
    window.addEventListener('mousedown', onMouseDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [openMenu]);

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
    setOpenMenu(null);
    await api.stopCapture();
    onRefresh();
  };

  const isLive = Boolean(status?.live.running);
  const isFileLoaded = !isLive && status?.sourceKind === 'file';
  const hasExistingFile = isFileLoaded && Boolean(status?.sourcePath);
  const hasPackets = (status?.packetCount ?? 0) > 0;
  const canClearCapture = isLive || (!isFileLoaded && hasPackets);
  const isMac = typeof navigator !== 'undefined' && /mac/i.test(navigator.platform || navigator.userAgent);

  const handleCloseFile = async () => {
    setOpenMenu(null);
    await api.clear(false);
    onNotify(t('toast.fileClosed'));
    onRefresh();
  };

  const handleClearCapture = async () => {
    setOpenMenu(null);
    if (isLive) {
      await api.clear(true);
      onNotify(t('toast.bufferCleared'));
    } else {
      await api.clear(false);
      onNotify(t('toast.captureCleared'));
    }
    onRefresh();
  };

  const handleExport = (mode: 'save' | 'saveAs' | 'exportFiltered', format: 'pcapng' | 'pcap' = 'pcapng') => {
    setOpenMenu(null);
    onExportPackets({ mode, format });
  };

  const captureClearTitle = isLive ? t('topbar.clearBufferTitle') : t('topbar.clearCaptureTitle');

  const toggleMenu = (id: MenuId) => {
    setOpenMenu((cur) => (cur === id ? null : id));
  };

  const hoverMenu = (id: MenuId) => {
    if (openMenu !== null && openMenu !== id) {
      setOpenMenu(id);
    }
  };

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          <a
            className="brand"
            href={GITHUB_URL}
            target="_blank"
            rel="noopener noreferrer"
            title="Wiremora GitHub"
          >
            <div className="brand-logo">
              <img src="/icon.png" alt="Wiremora" className="brand-logo-img" />
            </div>
            <div className="brand-title">Wiremora</div>
          </a>

          <div className="brand-divider" aria-hidden="true" />

          <div className="menubar" ref={menubarRef} role="menubar" aria-label="Application menu">
            {/* File Menu */}
            <div className="menubar-group">
              <button
                type="button"
                role="menuitem"
                aria-haspopup="menu"
                aria-expanded={openMenu === 'file'}
                className={`menubar-trigger ${openMenu === 'file' ? 'open' : ''}`}
                onClick={() => toggleMenu('file')}
                onMouseEnter={() => hoverMenu('file')}
              >
                {t('menu.file')}
              </button>
              {openMenu === 'file' && (
                <div className="menubar-dropdown" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={pickingLocalFile}
                    onClick={() => {
                      setOpenMenu(null);
                      onOpenLocalFile();
                    }}
                  >
                    <FolderOpen size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.openFile')}</span>
                    </span>
                  </button>

                  <div className="menubar-sep" role="separator" />

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={!hasPackets || exporting}
                    onClick={() => handleExport('save', 'pcapng')}
                  >
                    <Save size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-head">
                        <span className="menubar-item-label">{t('menu.save')}</span>
                        <span className="menubar-item-meta mono">{isMac ? '⌘S' : 'Ctrl+S'}</span>
                      </span>
                      <span className="menubar-item-sub">
                        {hasExistingFile
                          ? t('menu.saveOverwriteSub', { name: status?.sourceName || '' })
                          : t('menu.saveNewSub')}
                      </span>
                    </span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={!hasPackets || exporting}
                    onClick={() => handleExport('saveAs', 'pcapng')}
                  >
                    <Save size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-head">
                        <span className="menubar-item-label">{t('menu.saveAsPcapng')}</span>
                        <span className="menubar-item-meta mono">{isMac ? '⇧⌘S' : 'Ctrl+Shift+S'}</span>
                      </span>
                      <span className="menubar-item-sub">{t('menu.saveAsPcapngSub')}</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={!hasPackets || exporting}
                    onClick={() => handleExport('saveAs', 'pcap')}
                  >
                    <Save size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.saveAsPcap')}</span>
                      <span className="menubar-item-sub">{t('menu.saveAsPcapSub')}</span>
                    </span>
                  </button>

                  <div className="menubar-sep" role="separator" />

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={matchedCount <= 0 || exporting}
                    onClick={() => handleExport('exportFiltered', 'pcapng')}
                  >
                    <Download size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-head">
                        <span className="menubar-item-label">{t('menu.exportFilteredPcapng')}</span>
                        {hasPackets && (
                          <span className={`menubar-item-meta mono ${hasActiveFilter ? 'menubar-item-accent' : ''}`}>
                            {matchedCount.toLocaleString()} / {totalCount.toLocaleString()}
                          </span>
                        )}
                      </span>
                      <span className="menubar-item-sub">{t('menu.exportFilteredPcapngSub')}</span>
                    </span>
                  </button>

                  <div className="menubar-sep" role="separator" />

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={!isFileLoaded}
                    title={t('topbar.closeFileTitle')}
                    onClick={handleCloseFile}
                  >
                    <FileX2 size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.closeFile')}</span>
                    </span>
                  </button>
                </div>
              )}
            </div>

            {/* Capture Menu */}
            <div className="menubar-group">
              <button
                type="button"
                role="menuitem"
                aria-haspopup="menu"
                aria-expanded={openMenu === 'capture'}
                className={`menubar-trigger ${openMenu === 'capture' ? 'open' : ''}`}
                onClick={() => toggleMenu('capture')}
                onMouseEnter={() => hoverMenu('capture')}
              >
                {t('menu.capture')}
                {isLive && <span className="live-dot menubar-live-dot" aria-hidden="true" />}
              </button>
              {openMenu === 'capture' && (
                <div className="menubar-dropdown" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={isLive}
                    onClick={openLiveModal}
                  >
                    <Radio size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.startCapture')}</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className={`menubar-item ${isLive ? 'danger' : ''}`}
                    disabled={!isLive}
                    onClick={handleStopLive}
                  >
                    <Square size={13} fill="currentColor" className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.stopCapture')}</span>
                    </span>
                    {isLive && status?.live.interface && (
                      <span className="menubar-item-meta mono">{status.live.interface}</span>
                    )}
                  </button>

                  <div className="menubar-sep" role="separator" />

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    disabled={!canClearCapture}
                    title={captureClearTitle}
                    onClick={handleClearCapture}
                  >
                    {isLive ? (
                      <RotateCcw size={14} className="menubar-item-icon" />
                    ) : (
                      <Trash2 size={14} className="menubar-item-icon" />
                    )}
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">
                        {isLive ? t('menu.clearBuffer') : t('menu.clearCapture')}
                      </span>
                    </span>
                  </button>
                </div>
              )}
            </div>

            {/* View Menu */}
            <div className="menubar-group">
              <button
                type="button"
                role="menuitem"
                aria-haspopup="menu"
                aria-expanded={openMenu === 'view'}
                className={`menubar-trigger ${openMenu === 'view' ? 'open' : ''}`}
                onClick={() => toggleMenu('view')}
                onMouseEnter={() => hoverMenu('view')}
              >
                {t('menu.view')}
              </button>
              {openMenu === 'view' && (
                <div className="menubar-dropdown" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    onClick={() => {
                      setOpenMenu(null);
                      onToggleTheme();
                    }}
                  >
                    {theme === 'dark' ? (
                      <Sun size={14} className="menubar-item-icon" />
                    ) : (
                      <Moon size={14} className="menubar-item-icon" />
                    )}
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">
                        {theme === 'dark' ? t('menu.themeLight') : t('menu.themeDark')}
                      </span>
                    </span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="menubar-item"
                    onClick={() => {
                      setOpenMenu(null);
                      toggleLang();
                    }}
                  >
                    <Languages size={14} className="menubar-item-icon" />
                    <span className="menubar-item-main">
                      <span className="menubar-item-label">{t('menu.language')}</span>
                    </span>
                    <span className="menubar-item-meta mono">
                      {lang.toUpperCase()} → {t('menu.languageNext')}
                    </span>
                  </button>
                </div>
              )}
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

        <div className="topbar-status">
          {isLive && (
            <button
              type="button"
              className="topbar-live-pill"
              onClick={handleStopLive}
              title={t('topbar.stopCapture')}
            >
              <span className="live-dot" />
              <span>LIVE {status?.live.interface}</span>
              <Square size={10} fill="currentColor" />
            </button>
          )}
          {status?.truncated && (
            <span
              className="badge badge-amber"
              title={t('topbar.truncatedTitle', { max: (status.maxPackets ?? 0).toLocaleString() })}
            >
              {t('topbar.truncatedBadge')}
            </span>
          )}
          <div className="topbar-source" title={status?.sourceName || ''}>
            {status ? `${status.sourceName} · ${formatBytes(status.totalBytes)}` : t('topbar.connecting')}
          </div>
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
