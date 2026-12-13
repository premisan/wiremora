import React, { useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  Download,
  FileX2,
  FolderOpen,
  GitBranch,
  Languages,
  Layers,
  Loader2,
  Moon,
  Network,
  Radio,
  RotateCcw,
  Save,
  Search,
  Square,
  Sun,
  Trash2,
} from 'lucide-react';
import { api, formatBytes } from '../api';
import { useI18n } from '../i18n';
import type { ActiveTab, EngineStatus } from '../types';
import { LiveCaptureModal } from './LiveCaptureModal';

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

  const openLiveModal = () => {
    setOpenMenu(null);
    setShowLiveModal(true);
  };

  useEffect(() => {
    if (liveModalSignal > 0) {
      openLiveModal();
    }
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

  const handleStopLive = async () => {
    setOpenMenu(null);
    await api.stopCapture();
    onRefresh();
  };

  const isLive = Boolean(status?.live.running);
  const isPreparing = isLive && status?.live.phase === 'preparing';
  const isK8sLive = isLive && status?.live.kind === 'k8s';
  const liveLabel = isK8sLive ? `K8s ${status?.live.interface || ''}`.trim() : status?.live.interface || '';
  const liveTooltip = isPreparing
    ? t('live.k8sPreparingTooltip', { msg: status?.live.message || t('live.k8sPreparing') })
    : isK8sLive && status?.live.k8s
      ? `${status.live.k8s.context || ''} · ${status.live.k8s.namespace}/${status.live.k8s.pod}${
          status.live.k8s.container ? ` (${status.live.k8s.container})` : ''
        }${status.live.k8s.debugContainer ? ` · ${status.live.k8s.debugContainer}` : ''} — ${t('topbar.stopCapture')}`
      : t('topbar.stopCapture');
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
              className={`topbar-live-pill ${isPreparing ? 'preparing' : ''}`}
              onClick={handleStopLive}
              title={liveTooltip}
            >
              {isPreparing ? (
                <>
                  <Loader2 size={11} className="spin" />
                  <span className="topbar-live-text">
                    {status?.live.message || t('live.k8sPreparing')}
                  </span>
                  <Square size={9} fill="currentColor" />
                </>
              ) : (
                <>
                  <span className="live-dot" />
                  <span className="topbar-live-text">LIVE {liveLabel}</span>
                  <Square size={10} fill="currentColor" />
                </>
              )}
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

      <LiveCaptureModal
        open={showLiveModal}
        status={status}
        onClose={() => setShowLiveModal(false)}
        onStarted={onRefresh}
      />
    </>
  );
};
