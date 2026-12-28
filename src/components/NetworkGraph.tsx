import { useMemo, useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { GraphData, GraphEdge, GraphNode } from '../types/adm';
import { PlotlyChart } from './PlotlyChart';

const NODE_COLORS: Record<string, string> = {
  // Graph A
  incident: '#DC2626',
  alert: '#EA580C',
  event: '#D97706',
  user: '#1D4ED8',
  ip: '#4F46E5',
  device: '#0284C7',
  session: '#0D9488',
  application: '#2563EB',
  process: '#64748B',
  server: '#334155',
  resource: '#B91C1C',
  indicator: '#7C3AED',
  // Graph B
  employee: '#1D4ED8',
  fake_account: '#0284C7',
  credential: '#D97706',
  decoy_server: '#16A34A',
  fake_database: '#15803D',
  decoy_device: '#0D9488',
  fake_document: '#059669',
  directory: '#475569',
  network_service: '#334155',
};

interface NetworkGraphProps<T extends string> {
  title: string;
  graph: GraphData<T>;
  darkMode: boolean;
  heightClass?: string;
  typeFilterOptions?: T[];
  selectedNodeId?: string | null;
  onSelectNode?: (node: GraphNode<T> | null) => void;
  onSelectEdge?: (edge: GraphEdge | null) => void;
}

export function NetworkGraph<T extends string>({
  title,
  graph,
  darkMode,
  heightClass = 'h-[440px]',
  typeFilterOptions,
  selectedNodeId,
  onSelectNode,
  onSelectEdge,
}: NetworkGraphProps<T>) {
  const [activeTypeFilter, setActiveTypeFilter] = useState<string>('ALL');
  const [resetSeed, setResetSeed] = useState(0);

  const visibleNodes = useMemo(() => {
    if (activeTypeFilter === 'ALL') return graph.nodes;
    return graph.nodes.filter((n) => n.type === activeTypeFilter);
  }, [graph.nodes, activeTypeFilter]);

  const visibleNodeMap = useMemo(() => {
    const map = new Map<string, GraphNode<T>>();
    visibleNodes.forEach((n) => map.set(n.id, n));
    return map;
  }, [visibleNodes]);

  const visibleEdges = useMemo(
    () => graph.edges.filter((e) => visibleNodeMap.has(e.source) && visibleNodeMap.has(e.target)),
    [graph.edges, visibleNodeMap],
  );

  const traces = useMemo(() => {
    const edgeGroups: Record<string, { x: (number | null)[]; y: (number | null)[]; color: string; dash?: string; width: number; name: string }> = {
      normal: { x: [], y: [], color: darkMode ? '#475569' : '#94A3B8', width: 1.5, name: 'Standard Edge' },
      added: { x: [], y: [], color: '#16A34A', dash: 'solid', width: 2.5, name: 'Added Edge' },
      redirected: { x: [], y: [], color: '#D97706', dash: 'dash', width: 2.5, name: 'Redirected Edge' },
      modified: { x: [], y: [], color: '#2563EB', dash: 'dot', width: 2.2, name: 'Modified Edge' },
    };

    const edgeLabelsX: number[] = [];
    const edgeLabelsY: number[] = [];
    const edgeLabelsText: string[] = [];

    visibleEdges.forEach((edge) => {
      const s = visibleNodeMap.get(edge.source);
      const t = visibleNodeMap.get(edge.target);
      if (!s || !t) return;
      const groupKey = edge.highlight && edgeGroups[edge.highlight] ? edge.highlight : 'normal';
      edgeGroups[groupKey].x.push(s.x, t.x, null);
      edgeGroups[groupKey].y.push(s.y, t.y, null);
      edgeLabelsX.push((s.x + t.x) / 2);
      edgeLabelsY.push((s.y + t.y) / 2);
      edgeLabelsText.push(edge.label);
    });

    const edgeTraces = Object.values(edgeGroups)
      .filter((g) => g.x.length > 0)
      .map((g) => ({
        type: 'scatter',
        mode: 'lines',
        x: g.x,
        y: g.y,
        line: { color: g.color, width: g.width, dash: g.dash },
        hoverinfo: 'none',
        showlegend: false,
      }));

    const edgeHoverTrace = {
      type: 'scatter',
      mode: 'markers',
      x: edgeLabelsX,
      y: edgeLabelsY,
      text: edgeLabelsText,
      hoverinfo: 'text',
      marker: { size: 6, color: 'rgba(0,0,0,0)' },
      showlegend: false,
    };

    const nodeTrace = {
      type: 'scatter',
      mode: 'markers+text',
      x: visibleNodes.map((n) => n.x),
      y: visibleNodes.map((n) => n.y),
      text: visibleNodes.map((n) => n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label),
      textposition: 'top center',
      textfont: {
        size: 10,
        family: 'IBM Plex Mono, monospace',
        color: darkMode ? '#E2E8F0' : '#0F172A',
      },
      customdata: visibleNodes.map((n) => n.id),
      hovertext: visibleNodes.map(
        (n) =>
          `<b>${n.label}</b><br>Type: ${n.type}` +
          (n.origin ? `<br>Origin: ${n.origin}` : '') +
          (n.highlight && n.highlight !== 'normal' ? `<br>Change: ${n.highlight}` : ''),
      ),
      hoverinfo: 'text',
      marker: {
        size: visibleNodes.map((n) =>
          n.id === selectedNodeId
            ? 24
            : n.highlight === 'added' || n.highlight === 'critical' || n.type === 'incident'
              ? 20
              : 16,
        ),
        color: visibleNodes.map((n) => {
          if (n.highlight === 'added') return '#16A34A';
          if (n.highlight === 'decoy') return '#D97706';
          if (n.highlight === 'modified') return '#2563EB';
          if (n.highlight === 'critical') return '#DC2626';
          return NODE_COLORS[n.type] || '#475569';
        }),
        line: {
          width: visibleNodes.map((n) => (n.id === selectedNodeId ? 3 : n.highlight && n.highlight !== 'normal' ? 2.5 : 1.5)),
          color: visibleNodes.map((n) => (n.id === selectedNodeId ? (darkMode ? '#FFFFFF' : '#0F172A') : darkMode ? '#0F172A' : '#FFFFFF')),
        },
      },
      showlegend: false,
    };

    return [...edgeTraces, edgeHoverTrace, nodeTrace];
  }, [visibleEdges, visibleNodes, visibleNodeMap, darkMode, selectedNodeId]);

  const layout = useMemo(
    () => ({
      uirevision: String(resetSeed),
      dragmode: 'pan',
      hovermode: 'closest',
      margin: { t: 16, r: 16, b: 16, l: 16 },
      xaxis: { visible: false, range: [-0.05, 1.05] },
      yaxis: { visible: false, range: [-0.08, 1.1] },
      paper_bgcolor: 'rgba(0,0,0,0)',
      plot_bgcolor: darkMode ? '#0B1120' : '#F8FAFC',
    }),
    [darkMode, resetSeed],
  );

  const handleClick = (event: unknown) => {
    const evt = event as { points?: { customdata?: string; text?: string }[] };
    const pt = evt?.points?.[0];
    if (!pt) return;
    if (pt.customdata && onSelectNode) {
      const found = visibleNodeMap.get(pt.customdata);
      if (found) onSelectNode(found);
      return;
    }
    if (pt.text && onSelectEdge) {
      const edge = visibleEdges.find((e) => e.label === pt.text);
      if (edge) onSelectEdge(edge);
    }
  };

  return (
    <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">{title}</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {visibleNodes.length} nodes · {visibleEdges.length} relationships
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {typeFilterOptions && typeFilterOptions.length > 0 && (
            <select
              aria-label="Filter graph entity type"
              value={activeTypeFilter}
              onChange={(e) => setActiveTypeFilter(e.target.value)}
              className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 rounded px-2.5 py-1.5"
            >
              <option value="ALL">All entity types</option>
              {typeFilterOptions.map((t) => (
                <option key={t} value={t}>
                  {t.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            onClick={() => {
              setActiveTypeFilter('ALL');
              setResetSeed((s) => s + 1);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset View
          </button>
        </div>
      </div>

      <PlotlyChart
        data={traces}
        layout={layout}
        config={{ scrollZoom: true, displayModeBar: true }}
        className={`w-full ${heightClass}`}
        onPointClick={handleClick}
      />

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
        <span>Legend:</span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-red-600" /> Critical / Incident
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-blue-600" /> Modified / User
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-green-600" /> Added / Decoy
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-amber-600" /> Redirected / Telemetry
        </span>
        <span className="ml-auto text-slate-500">Scroll to zoom · Drag to pan · Click node to inspect</span>
      </div>
    </div>
  );
}
