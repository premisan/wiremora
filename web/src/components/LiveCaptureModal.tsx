import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  ChevronDown,
  ChevronRight,
  Container,
  Loader2,
  Network,
  Play,
  Radio,
  RefreshCw,
  Search,
  Server,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type {
  EngineStatus,
  InterfaceInfo,
  K8sContextsResult,
  K8sNamespacesResult,
  K8sPodInfo,
} from '../types';

type CaptureSource = 'local' | 'k8s';

const K8S_PREFS_KEY = 'wiremora.k8sCapturePrefs.v1';

interface K8sPrefs {
  debugImage?: string;
  podIface?: string;
  privileged?: boolean;
}

function loadK8sPrefs(): K8sPrefs {
  try {
    const raw = localStorage.getItem(K8S_PREFS_KEY);
    return raw ? (JSON.parse(raw) as K8sPrefs) : {};
  } catch {
    return {};
  }
}

function saveK8sPrefs(prefs: K8sPrefs) {
  try {
    localStorage.setItem(K8S_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore storage errors
  }
}

interface LiveCaptureModalProps {
  open: boolean;
  status: EngineStatus | null;
  onClose: () => void;
  onStarted: () => void;
}

export const LiveCaptureModal: React.FC<LiveCaptureModalProps> = ({
  open,
  status,
  onClose,
  onStarted,
}) => {
  const { t } = useI18n();
  const initialPrefs = useMemo(() => loadK8sPrefs(), []);

  const [source, setSource] = useState<CaptureSource>('local');
  const [bpf, setBpf] = useState('');
  const [resetBeforeLive, setResetBeforeLive] = useState(true);
  const [liveErr, setLiveErr] = useState('');
  const [busy, setBusy] = useState(false);

  // Local interface state
  const [ifaces, setIfaces] = useState<InterfaceInfo[]>([]);
  const [selectedIface, setSelectedIface] = useState('');

  // Kubernetes state (Cluster -> Namespace -> Pod -> Container)
  const [k8sLoaded, setK8sLoaded] = useState(false);
  const [ctxLoading, setCtxLoading] = useState(false);
  const [ctxResult, setCtxResult] = useState<K8sContextsResult | null>(null);
  const [selectedContext, setSelectedContext] = useState('');

  const [nsLoading, setNsLoading] = useState(false);
  const [nsResult, setNsResult] = useState<K8sNamespacesResult | null>(null);
  const [selectedNamespace, setSelectedNamespace] = useState('');
  const [manualNamespace, setManualNamespace] = useState('');

  const [podsLoading, setPodsLoading] = useState(false);
  const [podsError, setPodsError] = useState('');
  const [pods, setPods] = useState<K8sPodInfo[]>([]);
  const [podSearch, setPodSearch] = useState('');
  const [selectedPodName, setSelectedPodName] = useState('');
  const [selectedContainer, setSelectedContainer] = useState('');

  // K8s advanced options
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [podIface, setPodIface] = useState(initialPrefs.podIface || 'any');
  const [debugImage, setDebugImage] = useState(initialPrefs.debugImage || 'nicolaka/netshoot:latest');
  const [privileged, setPrivileged] = useState(initialPrefs.privileged ?? true);

  const nsAbortRef = useRef<AbortController | null>(null);
  const podsAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    saveK8sPrefs({ debugImage, podIface, privileged });
  }, [debugImage, podIface, privileged]);

  // Close on Escape
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  // Abort pending K8s discovery calls when modal closes
  useEffect(() => {
    if (open) return;
    nsAbortRef.current?.abort();
    podsAbortRef.current?.abort();
  }, [open]);

  // Fetch local interfaces whenever modal opens
  useEffect(() => {
    if (!open) return;
    setLiveErr('');
    let cancelled = false;
    api
      .getInterfaces()
      .then((list) => {
        if (cancelled) return;
        setIfaces(list);
        const preferred =
          list.find((i) => i.up && !i.loopback && (i.addresses?.length ?? 0) > 0) ||
          list.find((i) => i.up) ||
          list[0];
        if (preferred) {
          setSelectedIface((cur) => cur || preferred.name);
        }
      })
      .catch((e) => {
        if (!cancelled) {
          setLiveErr(e instanceof Error ? e.message : t('live.ifaceFetchError'));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, t]);

  const fetchPods = useCallback(
    async (ctxName: string, ns: string) => {
      podsAbortRef.current?.abort();
      const trimmedNs = ns.trim();
      if (!ctxName || !trimmedNs) {
        setPods([]);
        setPodsError('');
        setSelectedPodName('');
        setSelectedContainer('');
        return;
      }

      const ac = new AbortController();
      podsAbortRef.current = ac;
      setPodsLoading(true);
      setPodsError('');
      setPods([]);
      setSelectedPodName('');
      setSelectedContainer('');

      try {
        const list = await api.getK8sPods(ctxName, trimmedNs, ac.signal);
        if (ac.signal.aborted) return;
        setPods(list);
      } catch (e) {
        if (ac.signal.aborted) return;
        setPodsError(e instanceof Error ? e.message : t('live.k8sPodsError'));
      } finally {
        if (!ac.signal.aborted) {
          setPodsLoading(false);
        }
      }
    },
    [t],
  );

  const fetchNamespaces = useCallback(
    async (ctxName: string, fallbackNs?: string) => {
      nsAbortRef.current?.abort();
      podsAbortRef.current?.abort();

      if (!ctxName) {
        setNsResult(null);
        setSelectedNamespace('');
        setPods([]);
        setSelectedPodName('');
        setSelectedContainer('');
        return;
      }

      const ac = new AbortController();
      nsAbortRef.current = ac;
      setNsLoading(true);
      setNsResult(null);
      setPods([]);
      setPodsError('');
      setSelectedPodName('');
      setSelectedContainer('');

      try {
        const res = await api.getK8sNamespaces(ctxName, ac.signal);
        if (ac.signal.aborted) return;
        setNsResult(res);
        const preferredNs =
          res.defaultNamespace ||
          fallbackNs ||
          res.namespaces?.[0]?.name ||
          'default';
        setSelectedNamespace(preferredNs);
        setManualNamespace(preferredNs);
        if (!res.error || res.forbidden) {
          fetchPods(ctxName, preferredNs);
        }
      } catch (e) {
        if (ac.signal.aborted) return;
        setNsResult({
          context: ctxName,
          defaultNamespace: fallbackNs || 'default',
          namespaces: [],
          error: e instanceof Error ? e.message : t('live.k8sNamespacesError'),
        });
      } finally {
        if (!ac.signal.aborted) {
          setNsLoading(false);
        }
      }
    },
    [fetchPods, t],
  );

  const fetchContexts = useCallback(async () => {
    setCtxLoading(true);
    setLiveErr('');
    try {
      const res = await api.getK8sContexts();
      setCtxResult(res);
      setK8sLoaded(true);
      if (res.contexts && res.contexts.length > 0) {
        const preferred =
          res.contexts.find((c) => c.name === selectedContext) ||
          res.contexts.find((c) => c.current) ||
          res.contexts[0];
        if (preferred) {
          setSelectedContext(preferred.name);
          fetchNamespaces(preferred.name, preferred.namespace);
        }
      } else {
        setSelectedContext('');
        setNsResult(null);
        setSelectedNamespace('');
        setPods([]);
        setSelectedPodName('');
        setSelectedContainer('');
      }
    } catch (e) {
      setCtxResult({
        available: false,
        contexts: [],
        error: e instanceof Error ? e.message : t('live.k8sContextsError'),
      });
      setK8sLoaded(true);
    } finally {
      setCtxLoading(false);
    }
  }, [fetchNamespaces, selectedContext, t]);

  // Load kubeconfig contexts when switching to the Kubernetes tab
  useEffect(() => {
    if (open && source === 'k8s' && !k8sLoaded && !ctxLoading) {
      fetchContexts();
    }
  }, [open, source, k8sLoaded, ctxLoading, fetchContexts]);

  const selectedPod = useMemo(
    () => pods.find((p) => p.name === selectedPodName) || null,
    [pods, selectedPodName],
  );

  const filteredPods = useMemo(() => {
    const q = podSearch.trim().toLowerCase();
    if (!q) return pods;
    return pods.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.podIp && p.podIp.toLowerCase().includes(q)) ||
        p.containers.some((c) => c.name.toLowerCase().includes(q)),
    );
  }, [pods, podSearch]);

  const handleSelectContext = (ctxName: string) => {
    setSelectedContext(ctxName);
    setPodSearch('');
    const found = ctxResult?.contexts.find((c) => c.name === ctxName);
    fetchNamespaces(ctxName, found?.namespace);
  };

  const handleSelectNamespace = (ns: string) => {
    setSelectedNamespace(ns);
    setManualNamespace(ns);
    setPodSearch('');
    fetchPods(selectedContext, ns);
  };

  const handleSelectPod = (pod: K8sPodInfo) => {
    if (pod.phase !== 'Running') return;
    setSelectedPodName(pod.name);
    setSelectedContainer(pod.containers[0]?.name || '');
  };

  const canStart =
    !busy &&
    (source === 'local'
      ? Boolean(selectedIface)
      : Boolean(selectedContext && selectedNamespace.trim() && selectedPod && selectedPod.phase === 'Running'));

  const handleStartLive = async () => {
    if (!canStart) return;
    setBusy(true);
    setLiveErr('');
    try {
      if (source === 'local') {
        await api.startCapture(selectedIface, bpf, resetBeforeLive);
      } else {
        await api.startK8sCapture(
          {
            context: selectedContext,
            namespace: selectedNamespace.trim(),
            pod: selectedPodName,
            container: selectedContainer || selectedPod?.containers[0]?.name || '',
            interface: podIface.trim() || 'any',
            debugImage: debugImage.trim() || 'nicolaka/netshoot:latest',
            privileged,
          },
          bpf,
          resetBeforeLive,
        );
      }
      onClose();
      onStarted();
    } catch (e) {
      setLiveErr(e instanceof Error ? e.message : t('live.startError'));
    } finally {
      setBusy(false);
    }
  };

  if (!open) return null;

  const podPhaseBadge = (phase: string) => {
    if (phase === 'Running') return 'badge-emerald';
    if (phase === 'Pending' || phase === 'Unknown') return 'badge-amber';
    if (phase === 'Failed') return 'badge-red';
    return 'badge-slate';
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box modal-capture" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600 }}>
            <Radio size={16} color="var(--accent)" />
            {t('live.modalTitle')}
          </div>
          <button type="button" className="btn btn-xs" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Source Selector Tabs */}
          <div className="capture-source-tabs" role="tablist" aria-label="Capture source">
            <button
              type="button"
              role="tab"
              aria-selected={source === 'local'}
              className={`capture-source-tab ${source === 'local' ? 'active' : ''}`}
              onClick={() => {
                setSource('local');
                setLiveErr('');
              }}
            >
              <Network size={14} />
              {t('live.sourceLocal')}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={source === 'k8s'}
              className={`capture-source-tab ${source === 'k8s' ? 'active' : ''}`}
              onClick={() => {
                setSource('k8s');
                setLiveErr('');
              }}
            >
              <Box size={14} />
              {t('live.sourceK8s')}
            </button>
          </div>

          {source === 'local' ? (
            <div>
              <div style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 6 }}>{t('live.selectIface')}</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 220, overflowY: 'auto' }}>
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
          ) : (
            <div className="k8s-picker">
              {/* Target Breadcrumb Path */}
              <div className="k8s-breadcrumb mono">
                <span className="k8s-crumb-label">{t('live.k8sPathLabel')}</span>
                <span className={selectedContext ? 'k8s-crumb-val active' : 'k8s-crumb-val'}>
                  {selectedContext || '—'}
                </span>
                <ChevronRight size={12} className="k8s-crumb-sep" />
                <span className={selectedNamespace ? 'k8s-crumb-val active' : 'k8s-crumb-val'}>
                  {selectedNamespace || '—'}
                </span>
                <ChevronRight size={12} className="k8s-crumb-sep" />
                <span className={selectedPodName ? 'k8s-crumb-val active' : 'k8s-crumb-val'}>
                  {selectedPodName || '—'}
                </span>
                <ChevronRight size={12} className="k8s-crumb-sep" />
                <span className={selectedContainer ? 'k8s-crumb-val active' : 'k8s-crumb-val'}>
                  {selectedContainer || '—'}
                </span>
              </div>

              {ctxLoading && !ctxResult ? (
                <div className="k8s-empty-box">
                  <Loader2 size={15} className="spin" />
                  <span>{t('live.k8sLoading')}</span>
                </div>
              ) : !ctxResult?.available ? (
                <div className="k8s-empty-box">
                  <Server size={16} />
                  <div>
                    <div>{t('live.k8sNoKubeconfig')}</div>
                    {ctxResult?.error && (
                      <div className="mono" style={{ fontSize: 11, color: 'var(--rose)', marginTop: 4 }}>
                        {ctxResult.error}
                      </div>
                    )}
                  </div>
                  <button type="button" className="btn btn-xs" onClick={fetchContexts}>
                    <RefreshCw size={12} />
                    {t('live.k8sRefresh')}
                  </button>
                </div>
              ) : (
                <>
                  {/* Step 1: Cluster (Context) & Step 2: Namespace */}
                  <div className="k8s-select-row">
                    <div className="k8s-field">
                      <div className="k8s-field-head">
                        <span>1. {t('live.k8sCluster')}</span>
                        <button
                          type="button"
                          className="k8s-icon-btn"
                          title={t('live.k8sRefresh')}
                          onClick={fetchContexts}
                          disabled={ctxLoading}
                        >
                          <RefreshCw size={12} className={ctxLoading ? 'spin' : ''} />
                        </button>
                      </div>
                      <select
                        className="k8s-select mono"
                        value={selectedContext}
                        onChange={(e) => handleSelectContext(e.target.value)}
                      >
                        {ctxResult.contexts.map((c) => (
                          <option key={c.name} value={c.name}>
                            {c.name}
                            {c.current ? ' ★' : ''}
                          </option>
                        ))}
                      </select>
                      {ctxResult.kubeconfig && (
                        <div className="k8s-field-sub mono" title={ctxResult.kubeconfig}>
                          {ctxResult.kubeconfig}
                        </div>
                      )}
                    </div>

                    <div className="k8s-field">
                      <div className="k8s-field-head">
                        <span>2. {t('live.k8sNamespace')}</span>
                        {nsLoading && <Loader2 size={12} className="spin" />}
                      </div>

                      {nsResult?.forbidden ? (
                        <div style={{ display: 'flex', gap: 6 }}>
                          <input
                            className="k8s-input mono"
                            value={manualNamespace}
                            onChange={(e) => setManualNamespace(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                handleSelectNamespace(manualNamespace);
                              }
                            }}
                            placeholder={t('live.k8sManualNsPlaceholder')}
                          />
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => handleSelectNamespace(manualNamespace)}
                            disabled={!manualNamespace.trim() || podsLoading}
                          >
                            {t('live.k8sLoadPods')}
                          </button>
                        </div>
                      ) : (
                        <select
                          className="k8s-select mono"
                          value={selectedNamespace}
                          onChange={(e) => handleSelectNamespace(e.target.value)}
                          disabled={nsLoading || !nsResult || nsResult.namespaces.length === 0}
                        >
                          {nsResult?.namespaces.length ? (
                            nsResult.namespaces.map((ns) => (
                              <option key={ns.name} value={ns.name}>
                                {ns.name}
                              </option>
                            ))
                          ) : (
                            <option value="">{nsLoading ? t('live.k8sLoading') : t('live.k8sSelectNamespace')}</option>
                          )}
                        </select>
                      )}

                      {nsResult?.forbidden && (
                        <div className="k8s-field-sub" style={{ color: 'var(--amber)' }}>
                          {t('live.k8sNsForbidden')}
                        </div>
                      )}
                      {nsResult?.error && !nsResult.forbidden && (
                        <div className="k8s-field-sub" style={{ color: 'var(--rose)' }}>
                          {nsResult.error}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Step 3: Pod */}
                  <div className="k8s-field">
                    <div className="k8s-field-head">
                      <span>
                        3. {t('live.k8sPod')}
                        {pods.length > 0 && (
                          <span className="mono" style={{ marginLeft: 6, color: 'var(--text-3)' }}>
                            ({filteredPods.length}/{pods.length})
                          </span>
                        )}
                      </span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <div className="k8s-search-wrap">
                          <Search size={12} />
                          <input
                            className="k8s-search-input"
                            value={podSearch}
                            onChange={(e) => setPodSearch(e.target.value)}
                            placeholder={t('live.k8sSearchPods')}
                          />
                        </div>
                        <button
                          type="button"
                          className="k8s-icon-btn"
                          title={t('live.k8sRefresh')}
                          onClick={() => fetchPods(selectedContext, selectedNamespace)}
                          disabled={podsLoading || !selectedNamespace}
                        >
                          <RefreshCw size={12} className={podsLoading ? 'spin' : ''} />
                        </button>
                      </div>
                    </div>

                    <div className="k8s-pod-list">
                      {podsLoading ? (
                        <div className="k8s-list-placeholder">
                          <Loader2 size={14} className="spin" />
                          <span>{t('live.k8sLoading')}</span>
                        </div>
                      ) : podsError ? (
                        <div className="k8s-list-placeholder" style={{ color: 'var(--rose)' }}>
                          {podsError}
                        </div>
                      ) : pods.length === 0 ? (
                        <div className="k8s-list-placeholder">{t('live.k8sNoPods')}</div>
                      ) : filteredPods.length === 0 ? (
                        <div className="k8s-list-placeholder">{t('live.k8sNoMatchingPods')}</div>
                      ) : (
                        filteredPods.map((pod) => {
                          const isRunning = pod.phase === 'Running';
                          const isSelected = selectedPodName === pod.name;
                          return (
                            <label
                              key={pod.name}
                              className={`k8s-pod-row ${isSelected ? 'selected' : ''} ${!isRunning ? 'disabled' : ''}`}
                              title={!isRunning ? t('live.k8sNotRunningHint') : undefined}
                            >
                              <div className="k8s-pod-main">
                                <input
                                  type="radio"
                                  name="k8s-pod"
                                  checked={isSelected}
                                  disabled={!isRunning}
                                  onChange={() => handleSelectPod(pod)}
                                />
                                <span className="mono k8s-pod-name">{pod.name}</span>
                                <span className={`badge ${podPhaseBadge(pod.phase)}`}>{pod.phase}</span>
                                <span className="badge badge-slate mono">{pod.ready}</span>
                                {pod.hasDebugContainer && (
                                  <span className="badge badge-cyan" title={t('live.k8sDebugReadyTitle')}>
                                    {t('live.k8sDebugReady')}
                                  </span>
                                )}
                              </div>
                              <span className="mono k8s-pod-meta">
                                {pod.podIp || '—'}
                              </span>
                            </label>
                          );
                        })
                      )}
                    </div>
                  </div>

                  {/* Step 4: Container */}
                  <div className="k8s-field">
                    <div className="k8s-field-head">
                      <span>4. {t('live.k8sContainer')}</span>
                    </div>
                    {!selectedPod ? (
                      <div className="k8s-container-empty">{t('live.k8sNoContainers')}</div>
                    ) : (
                      <div className="k8s-container-grid">
                        {selectedPod.containers.map((c) => {
                          const active = selectedContainer === c.name;
                          return (
                            <button
                              key={c.name}
                              type="button"
                              className={`k8s-container-chip ${active ? 'active' : ''}`}
                              onClick={() => setSelectedContainer(c.name)}
                              title={c.image || c.name}
                            >
                              <Container size={13} />
                              <span className="mono" style={{ fontWeight: 600 }}>
                                {c.name}
                              </span>
                              {c.ready && <span className="badge badge-emerald">READY</span>}
                              {c.image && <span className="k8s-container-img mono">{c.image}</span>}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Advanced K8s options */}
                  <div className="k8s-advanced">
                    <button
                      type="button"
                      className="k8s-advanced-toggle"
                      onClick={() => setShowAdvanced((v) => !v)}
                    >
                      {showAdvanced ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      <SlidersHorizontal size={12} />
                      <span>{t('live.k8sAdvanced')}</span>
                      <span className="mono k8s-advanced-summary">
                        {podIface} · {debugImage}
                      </span>
                    </button>

                    {showAdvanced && (
                      <div className="k8s-advanced-body">
                        <div className="k8s-select-row">
                          <div className="k8s-field">
                            <div className="k8s-field-head">
                              <span>{t('live.k8sPodIface')}</span>
                            </div>
                            <input
                              className="k8s-input mono"
                              value={podIface}
                              onChange={(e) => setPodIface(e.target.value)}
                              placeholder="any, eth0"
                            />
                          </div>
                          <div className="k8s-field">
                            <div className="k8s-field-head">
                              <span>{t('live.k8sDebugImage')}</span>
                            </div>
                            <input
                              className="k8s-input mono"
                              value={debugImage}
                              onChange={(e) => setDebugImage(e.target.value)}
                              placeholder="nicolaka/netshoot:latest"
                            />
                          </div>
                        </div>

                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: 'var(--text-2)' }}>
                          <input
                            type="checkbox"
                            checked={privileged}
                            onChange={(e) => setPrivileged(e.target.checked)}
                          />
                          {t('live.k8sPrivileged')}
                        </label>
                        <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{t('live.k8sEphemeralHint')}</div>
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          )}

          {/* Common BPF Filter */}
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
                <button key={preset} type="button" className="chip" onClick={() => setBpf(preset)}>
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
              {source === 'local' && (
                <div style={{ color: 'var(--text-2)', marginTop: 4 }}>
                  {t('live.permissionHint', { iface: selectedIface || 'en0' })}
                </div>
              )}
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            <button type="button" className="btn" onClick={onClose}>
              {t('live.cancel')}
            </button>
            <button type="button" className="btn btn-primary" disabled={!canStart} onClick={handleStartLive}>
              {busy ? <Loader2 size={13} className="spin" /> : <Play size={13} fill="currentColor" />}
              {busy ? t('live.starting') : t('live.start')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
