import { useState } from 'react';
import { GraphANodeType, GraphData, GraphEdge, GraphNode, Incident } from '../types/adm';
import { NetworkGraph } from '../components/NetworkGraph';

const GRAPH_A_TYPES: GraphANodeType[] = [
  'incident', 'alert', 'event', 'user', 'ip', 'device', 'session', 'application', 'process', 'server', 'resource', 'indicator',
];

interface GraphAViewProps {
  incidents: Incident[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  graphsByIncident: Record<string, GraphData<GraphANodeType>>;
  darkMode: boolean;
}

export function GraphAView({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  graphsByIncident,
  darkMode,
}: GraphAViewProps) {
  const [selectedNode, setSelectedNode] = useState<GraphNode<GraphANodeType> | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const activeGraph = graphsByIncident[selectedIncidentId] ?? { nodes: [], edges: [] };

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Graph A — Security Investigation Graph</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Explains what happened during a correlated incident. Structured to ingest future NetworkX node-link JSON directly.
          </p>
        </div>
        <select
          aria-label="Select incident for Graph A"
          value={selectedIncidentId}
          onChange={(e) => {
            onSelectIncident(e.target.value);
            setSelectedNode(null);
            setSelectedEdge(null);
          }}
          className="text-xs font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-3 py-2"
        >
          {incidents.map((i) => (
            <option key={i.id} value={i.id}>{i.id} — {i.severityClass}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8">
          <NetworkGraph
            title={`Investigation Evidence Graph — ${selectedIncidentId}`}
            graph={activeGraph}
            darkMode={darkMode}
            heightClass="h-[520px]"
            typeFilterOptions={GRAPH_A_TYPES}
            selectedNodeId={selectedNode?.id ?? null}
            onSelectNode={(n) => {
              setSelectedNode(n);
              setSelectedEdge(null);
            }}
            onSelectEdge={(e) => {
              setSelectedEdge(e);
              setSelectedNode(null);
            }}
          />
        </div>

        <aside className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 border-b border-slate-200 dark:border-slate-800 pb-2">
            Inspector Panel
          </h2>

          {selectedNode ? (
            <div className="space-y-3 text-xs">
              <div>
                <span className="text-slate-500 block">Selected Node</span>
                <p className="font-mono font-semibold text-slate-900 dark:text-slate-100 text-sm">{selectedNode.label}</p>
              </div>
              <dl className="grid grid-cols-2 gap-y-2 border-t border-slate-200 dark:border-slate-800 pt-2">
                <dt className="text-slate-500">Node ID</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedNode.id}</dd>
                <dt className="text-slate-500">Entity Type</dt><dd className="text-slate-800 dark:text-slate-200">{selectedNode.type}</dd>
                <dt className="text-slate-500">Evidence Origin</dt><dd className="text-slate-800 dark:text-slate-200">{selectedNode.origin || 'Observed Synthetic'}</dd>
                {Object.entries(selectedNode.attributes).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-slate-500">{k}</dt>
                    <dd className="font-mono text-slate-800 dark:text-slate-200 break-all">{String(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          ) : selectedEdge ? (
            <div className="space-y-3 text-xs">
              <div>
                <span className="text-slate-500 block">Selected Relationship</span>
                <p className="font-mono font-semibold text-slate-900 dark:text-slate-100 text-sm">{selectedEdge.label}</p>
              </div>
              <dl className="grid grid-cols-2 gap-y-2 border-t border-slate-200 dark:border-slate-800 pt-2">
                <dt className="text-slate-500">Source</dt><dd className="font-mono">{selectedEdge.source}</dd>
                <dt className="text-slate-500">Target</dt><dd className="font-mono">{selectedEdge.target}</dd>
              </dl>
            </div>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              Click any node or edge label in Graph A to inspect its attributes, relationships, and evidence provenance.
            </p>
          )}

          <div className="border-t border-slate-200 dark:border-slate-800 pt-3">
            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2">Relationships ({activeGraph.edges.length})</h3>
            <ul className="space-y-1.5 max-h-56 overflow-y-auto text-[11px] font-mono text-slate-600 dark:text-slate-400">
              {activeGraph.edges.map((e) => (
                <li key={e.id}>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedEdge(e);
                      setSelectedNode(null);
                    }}
                    className="hover:text-blue-700 dark:hover:text-blue-400 text-left"
                  >
                    {e.source} —[{e.label}]→ {e.target}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
