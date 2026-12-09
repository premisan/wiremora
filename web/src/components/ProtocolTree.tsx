import React, { useEffect, useState } from 'react';
import { Bookmark, Check, ChevronDown, ChevronRight, Cpu, Layers, Loader2 } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { Field, Layer, PacketDetail } from '../types';

interface ProtocolTreeProps {
  packet: PacketDetail | null;
  tsharkAvailable: boolean;
  onHighlightRange: (range: { offset: number; length: number } | null) => void;
  onUpdateMark: (id: number, marked: boolean, note?: string) => void;
}

export const ProtocolTree: React.FC<ProtocolTreeProps> = ({
  packet,
  tsharkAvailable,
  onHighlightRange,
  onUpdateMark,
}) => {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState<Record<number, boolean>>({ 0: false, 1: false, 2: true, 3: true, 4: true });
  const [deepLayers, setDeepLayers] = useState<Layer[] | null>(null);
  const [useDeep, setUseDeep] = useState(false);
  const [loadingDeep, setLoadingDeep] = useState(false);
  const [deepErr, setDeepErr] = useState('');
  const [noteDraft, setNoteDraft] = useState('');
  const [editingNote, setEditingNote] = useState(false);

  useEffect(() => {
    setDeepLayers(null);
    setUseDeep(false);
    setDeepErr('');
    setEditingNote(false);
    setNoteDraft(packet?.markNote || '');
  }, [packet?.id, packet?.markNote]);

  if (!packet) {
    return (
      <div className="inspector-col" style={{ flex: 1 }}>
        <div className="pane-header">
          <div className="pane-title">
            <Layers size={13} /> {t('tree.title')}
          </div>
        </div>
        <div className="empty-state" style={{ fontSize: 12 }}>
          {t('tree.empty')}
        </div>
      </div>
    );
  }

  const layers = useDeep && deepLayers ? deepLayers : packet.layers;

  const toggleDeep = async () => {
    if (useDeep) {
      setUseDeep(false);
      return;
    }
    if (deepLayers) {
      setUseDeep(true);
      return;
    }
    setLoadingDeep(true);
    setDeepErr('');
    try {
      const res = await api.deepDissectPacket(packet.id);
      setDeepLayers(res.layers);
      setUseDeep(true);
      const nextExp: Record<number, boolean> = {};
      res.layers.forEach((_, idx) => {
        nextExp[idx] = idx >= res.layers.length - 2;
      });
      setExpanded(nextExp);
    } catch (e) {
      setDeepErr(e instanceof Error ? e.message : t('tree.tsharkErr'));
    } finally {
      setLoadingDeep(false);
    }
  };

  const renderField = (f: Field, key: string, depth = 0) => (
    <React.Fragment key={key}>
      <div
        className="field-row"
        style={{ paddingLeft: 26 + depth * 16 }}
        onMouseEnter={() =>
          f.length > 0 ? onHighlightRange({ offset: f.offset, length: f.length }) : onHighlightRange(null)
        }
        onMouseLeave={() => onHighlightRange(null)}
      >
        <span className="field-name">{f.name}:</span>
        <span className="field-val">{f.value}</span>
      </div>
      {f.children?.map((c, idx) => renderField(c, `${key}-${idx}`, depth + 1))}
    </React.Fragment>
  );

  return (
    <div className="inspector-col" style={{ flex: 1 }}>
      <div className="pane-header">
        <div className="pane-title">
          <Layers size={13} />
          {t('tree.packetTitle', { id: packet.id })}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {editingNote ? (
            <form
              style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              onSubmit={(e) => {
                e.preventDefault();
                onUpdateMark(packet.id, true, noteDraft);
                setEditingNote(false);
              }}
            >
              <input
                className="filter-input"
                autoFocus
                style={{
                  width: 150,
                  background: 'var(--bg-0)',
                  border: '1px solid var(--amber)',
                  borderRadius: 5,
                  padding: '2px 7px',
                  fontSize: 11.5,
                }}
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') setEditingNote(false);
                }}
                placeholder={t('tree.notePlaceholder')}
              />
              <button type="submit" className="btn btn-xs btn-primary" title={t('tree.saveNoteTitle')}>
                <Check size={11} />
              </button>
            </form>
          ) : (
            <>
              <button
                className={`btn btn-xs ${packet.marked ? 'chip-amber active' : ''}`}
                style={packet.marked ? { borderColor: 'var(--amber)', color: 'var(--amber)', background: 'rgba(251,191,36,0.14)' } : undefined}
                onClick={() => onUpdateMark(packet.id, !packet.marked, packet.markNote)}
                title={t('tree.markToggleTitle')}
              >
                <Bookmark size={11} fill={packet.marked ? 'currentColor' : 'none'} />
                {packet.marked ? t('tree.markedBtn') : t('tree.markBtn')}
              </button>
              {packet.marked && (
                <button
                  className="btn btn-xs"
                  onClick={() => {
                    setNoteDraft(packet.markNote || '');
                    setEditingNote(true);
                  }}
                  title={t('tree.editNoteTitle')}
                >
                  {packet.markNote ? t('tree.noteLabel', { note: packet.markNote }) : t('tree.addNote')}
                </button>
              )}
            </>
          )}
          {tsharkAvailable && (
            <button
              className={`btn btn-xs ${useDeep ? 'btn-primary' : ''}`}
              onClick={toggleDeep}
              disabled={loadingDeep}
              title={t('tree.tsharkTitle')}
            >
              {loadingDeep ? <Loader2 size={11} className="spin" /> : <Cpu size={11} />}
              {useDeep ? t('tree.tsharkOn') : t('tree.tsharkOff')}
            </button>
          )}
        </div>
      </div>

      <div className="tree-scroll">
        {deepErr && (
          <div style={{ marginBottom: 8, fontSize: 11.5, color: 'var(--rose)', padding: '6px 8px', background: 'rgba(244,63,94,0.1)', borderRadius: 6 }}>
            {deepErr}
          </div>
        )}
        {layers.map((layer, idx) => {
          const isOpen = expanded[idx] ?? idx >= layers.length - 2;
          return (
            <div key={`${layer.name}-${idx}`} className="layer-card">
              <div
                className="layer-header"
                onClick={() => setExpanded((prev) => ({ ...prev, [idx]: !isOpen }))}
                onMouseEnter={() =>
                  layer.length > 0
                    ? onHighlightRange({ offset: layer.offset, length: layer.length })
                    : onHighlightRange(null)
                }
                onMouseLeave={() => onHighlightRange(null)}
              >
                {isOpen ? <ChevronDown size={14} color="#94a3b8" /> : <ChevronRight size={14} color="#94a3b8" />}
                <span className="layer-name">{layer.name}</span>
                <span className="layer-summary">{layer.summary}</span>
              </div>
              {isOpen && (
                <div className="layer-fields">
                  {layer.fields.map((f, fIdx) => renderField(f, `${idx}-${fIdx}`))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
