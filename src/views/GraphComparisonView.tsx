import { useState } from 'react';
import { GraphSnapshot } from '../types/adm';
import { NetworkGraph } from '../components/NetworkGraph';

interface GraphComparisonViewProps {
  snapshots: GraphSnapshot[];
  darkMode: boolean;
}

export function GraphComparisonView({ snapshots, darkMode }: GraphComparisonViewProps) {
  const [beforeId, setBeforeId] = useState(snapshots[0]?.snapshotId ?? '');
  const [afterId, setAfterId] = useState(snapshots[snapshots.length - 1]?.snapshotId ?? '');

  const beforeSnap = snapshots.find((s) => s.snapshotId === beforeId) ?? snapshots[0];
  const afterSnap = snapshots.find((s) => s.snapshotId === afterId) ?? snapshots[snapshots.length - 1];

  if (!beforeSnap || !afterSnap) {
    return <div className="text-sm text-slate-500">No snapshots available for comparison.</div>;
  }

  const nodeDelta = afterSnap.graph.nodes.length - beforeSnap.graph.nodes.length;
  const edgeDelta = afterSnap.graph.edges.length - beforeSnap.graph.edges.length;

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Graph Comparison (Before vs. After)</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Side-by-side structural comparison of synthetic Graph B across historical transformation snapshots.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            aria-label="Select previous snapshot"
            value={beforeSnap.snapshotId}
            onChange={(e) => setBeforeId(e.target.value)}
            className="font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            {snapshots.map((s) => (
              <option key={s.snapshotId} value={s.snapshotId}>Before: {s.snapshotId} ({s.strategy})</option>
            ))}
          </select>
          <span className="text-slate-400">vs.</span>
          <select
            aria-label="Select updated snapshot"
            value={afterSnap.snapshotId}
            onChange={(e) => setAfterId(e.target.value)}
            className="font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            {snapshots.map((s) => (
              <option key={s.snapshotId} value={s.snapshotId}>After: {s.snapshotId} ({s.strategy})</option>
            ))}
          </select>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <span className="text-[11px] text-slate-500 block">Original / Updated Nodes</span>
          <span className="text-xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {beforeSnap.graph.nodes.length} → {afterSnap.graph.nodes.length}
            <span className="text-xs ml-2 text-green-700 dark:text-green-400">({nodeDelta >= 0 ? `+${nodeDelta}` : nodeDelta})</span>
          </span>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <span className="text-[11px] text-slate-500 block">Original / Updated Relationships</span>
          <span className="text-xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {beforeSnap.graph.edges.length} → {afterSnap.graph.edges.length}
            <span className="text-xs ml-2 text-green-700 dark:text-green-400">({edgeDelta >= 0 ? `+${edgeDelta}` : edgeDelta})</span>
          </span>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <span className="text-[11px] text-slate-500 block">Added / Modified Nodes</span>
          <span className="text-xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {afterSnap.addedNodeIds.length} / {afterSnap.modifiedNodeIds.length}
          </span>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <span className="text-[11px] text-slate-500 block">Changed Relationships</span>
          <span className="text-xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {afterSnap.changedEdgeIds.length}
          </span>
        </div>
      </div>

      {/* Side-by-side Plotly Graphs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <NetworkGraph
          title={`Previous: ${beforeSnap.label}`}
          graph={beforeSnap.graph}
          darkMode={darkMode}
          heightClass="h-[380px]"
        />
        <NetworkGraph
          title={`Updated: ${afterSnap.label}`}
          graph={afterSnap.graph}
          darkMode={darkMode}
          heightClass="h-[380px]"
        />
      </div>

      {/* Diff Summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">Added Nodes</h3>
          {afterSnap.addedNodeIds.length ? (
            <ul className="font-mono text-green-700 dark:text-green-400 space-y-1">
              {afterSnap.addedNodeIds.map((id) => <li key={id}>+ {id}</li>)}
            </ul>
          ) : <p className="text-slate-500">None in selected snapshot.</p>}
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">Modified Nodes &amp; Attributes</h3>
          {afterSnap.attributeChanges.length ? (
            <ul className="space-y-1 text-slate-700 dark:text-slate-300">
              {afterSnap.attributeChanges.map((c, idx) => (
                <li key={idx} className="font-mono">
                  {c.nodeId}.{c.attribute}: <span className="text-slate-500">{c.before}</span> → <span className="text-blue-700 dark:text-blue-400">{c.after}</span>
                </li>
              ))}
            </ul>
          ) : afterSnap.modifiedNodeIds.length ? (
            <ul className="font-mono text-blue-700 dark:text-blue-400 space-y-1">
              {afterSnap.modifiedNodeIds.map((id) => <li key={id}>~ {id}</li>)}
            </ul>
          ) : <p className="text-slate-500">None in selected snapshot.</p>}
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">Changed Relationships</h3>
          {afterSnap.changedEdgeIds.length ? (
            <ul className="font-mono text-amber-700 dark:text-amber-400 space-y-1">
              {afterSnap.changedEdgeIds.map((id) => <li key={id}>Δ {id}</li>)}
            </ul>
          ) : <p className="text-slate-500">None in selected snapshot.</p>}
        </div>
      </div>
    </div>
  );
}
