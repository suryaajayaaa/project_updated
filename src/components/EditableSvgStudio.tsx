import { useMemo, useState } from 'react';
import DOMPurify from 'dompurify';
import { ArrowDown, ArrowUp, Download, Eye, EyeOff, RotateCcw } from 'lucide-react';
import { DEFAULT_ARCHITECTURE_SVG } from '../data/mockDataset';

interface LayerItem {
  id: string;
  name: string;
  visible: boolean;
  markup: string;
}

interface TextItem {
  index: number;
  value: string;
}

function parseSvgLayers(rawSvg: string): { viewBox: string; layers: LayerItem[]; texts: TextItem[] } {
  const sanitized = DOMPurify.sanitize(rawSvg, { USE_PROFILES: { svg: true } });
  const parser = new DOMParser();
  const doc = parser.parseFromString(sanitized, 'image/svg+xml');
  const svgEl = doc.querySelector('svg');
  const viewBox = svgEl?.getAttribute('viewBox') || '0 0 960 460';

  const groupEls = Array.from(svgEl?.querySelectorAll(':scope > g') ?? []);
  const layers: LayerItem[] = groupEls.map((g, idx) => ({
    id: g.getAttribute('id') || `layer-${idx}`,
    name: g.getAttribute('data-layer-name') || g.getAttribute('id') || `Layer ${idx + 1}`,
    visible: true,
    markup: g.outerHTML,
  }));

  const textEls = Array.from(svgEl?.querySelectorAll('text') ?? []);
  const texts: TextItem[] = textEls.map((t, index) => ({
    index,
    value: t.textContent || '',
  }));

  return { viewBox, layers, texts };
}

export function EditableSvgStudio() {
  const parsedInitial = useMemo(() => parseSvgLayers(DEFAULT_ARCHITECTURE_SVG), []);
  const [layers, setLayers] = useState<LayerItem[]>(parsedInitial.layers);
  const [textOverrides, setTextOverrides] = useState<Record<number, string>>({});
  const [accentColor, setAccentColor] = useState('#2563EB');

  const composedSvg = useMemo(() => {
    const parser = new DOMParser();
    const visibleMarkup = layers
      .filter((l) => l.visible)
      .map((l) => l.markup)
      .join('\n');
    const wrapped = `<svg viewBox="${parsedInitial.viewBox}" width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">${visibleMarkup}</svg>`;
    const clean = DOMPurify.sanitize(wrapped, { USE_PROFILES: { svg: true } });
    const doc = parser.parseFromString(clean, 'image/svg+xml');
    const svg = doc.querySelector('svg');
    if (svg) {
      svg.querySelectorAll('text').forEach((t, idx) => {
        if (textOverrides[idx] !== undefined) {
          t.textContent = textOverrides[idx];
        }
      });
      svg.querySelectorAll('[stroke="#2563EB"]').forEach((el) => el.setAttribute('stroke', accentColor));
      svg.querySelectorAll('[fill="#1D4ED8"]').forEach((el) => el.setAttribute('fill', accentColor));
    }
    return DOMPurify.sanitize(svg ? svg.outerHTML : clean, { USE_PROFILES: { svg: true } });
  }, [layers, textOverrides, accentColor, parsedInitial.viewBox]);

  const moveLayer = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= layers.length) return;
    setLayers((prev) => {
      const next = [...prev];
      const [item] = next.splice(index, 1);
      next.splice(target, 0, item);
      return next;
    });
  };

  const toggleLayer = (id: string) => {
    setLayers((prev) => prev.map((l) => (l.id === id ? { ...l, visible: !l.visible } : l)));
  };

  const handleExport = () => {
    const blob = new Blob([composedSvg], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'adm-dual-graph-architecture.svg';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleReset = () => {
    setLayers(parsedInitial.layers);
    setTextOverrides({});
    setAccentColor('#2563EB');
  };

  return (
    <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
        <div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Dual-Graph Architecture Diagram (Editable Layers)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Toggle, reorder, edit labels, restyle, and export clean SVG. Sanitized locally with DOMPurify. AI diagram generation is disabled because paid key setup was declined.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
            Accent
            <input
              type="color"
              value={accentColor}
              onChange={(e) => setAccentColor(e.target.value)}
              className="w-6 h-6 rounded border border-slate-300 dark:border-slate-700 cursor-pointer"
            />
          </label>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset
          </button>
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export SVG
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12">
        <div className="xl:col-span-8 p-4 bg-slate-50 dark:bg-slate-950 border-b xl:border-b-0 xl:border-r border-slate-200 dark:border-slate-800 flex items-center justify-center">
          <div
            className="w-full max-w-4xl overflow-x-auto"
            dangerouslySetInnerHTML={{ __html: composedSvg }}
          />
        </div>

        <div className="xl:col-span-4 p-4 space-y-5 max-h-[460px] overflow-y-auto">
          <div>
            <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">Layers</h4>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded">
              {layers.map((layer, idx) => (
                <div key={layer.id} className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs">
                  <span className={`truncate ${layer.visible ? 'text-slate-800 dark:text-slate-100' : 'text-slate-400 line-through'}`}>
                    {layer.name}
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      aria-label={`Move ${layer.name} up`}
                      onClick={() => moveLayer(idx, -1)}
                      disabled={idx === 0}
                      className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Move ${layer.name} down`}
                      onClick={() => moveLayer(idx, 1)}
                      disabled={idx === layers.length - 1}
                      className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Toggle ${layer.name}`}
                      onClick={() => toggleLayer(layer.id)}
                      className="p-1 text-slate-600 hover:text-blue-700 dark:text-slate-300 dark:hover:text-blue-400"
                    >
                      {layer.visible ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">Edit Key Labels</h4>
            <div className="space-y-2">
              {parsedInitial.texts.slice(0, 8).map((t) => (
                <input
                  key={t.index}
                  type="text"
                  value={textOverrides[t.index] ?? t.value}
                  onChange={(e) => setTextOverrides((prev) => ({ ...prev, [t.index]: e.target.value }))}
                  className="w-full text-xs px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 rounded"
                />
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
