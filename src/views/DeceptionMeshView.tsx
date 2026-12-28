import { useState } from 'react';
import {
  DeceptionDecision,
  DeceptionStrategy,
  GraphBNodeType,
  GraphNode,
  GraphSnapshot,
  NavSection,
} from '../types/adm';
import { NetworkGraph } from '../components/NetworkGraph';
import { classifySuspicion } from '../lib/admEngine';

const GRAPH_B_TYPES: GraphBNodeType[] = [
  'employee', 'fake_account', 'credential', 'decoy_server', 'fake_database',
  'application', 'decoy_device', 'fake_document', 'directory', 'network_service',
];

const STRATEGY_CARDS: { id: DeceptionStrategy; desc: string; visualNote: string }[] = [
  { id: 'LURE', desc: 'Introduce attractive synthetic watermarked resources.', visualNote: 'Adds fake_document node under /archive/finance.' },
  { id: 'DELAY', desc: 'Slow simulated interaction with a synthetic service.', visualNote: 'Increases responseDelayMs attribute on app-01.' },
  { id: 'REDIRECT', desc: 'Change simulated session edge to approved decoy.', visualNote: 'Re-routes acc-01 edge toward fin-app-decoy-01.' },
  { id: 'EXPAND', desc: 'Add synthetic resources and edges to broaden trap.', visualNote: 'Adds fake database + synthetic credential stub.' },
  { id: 'MODIFY', desc: 'Adjust permitted attributes on existing decoy node.', visualNote: 'Updates sensitivity label & watermark on doc-01.' },
  { id: 'NO ACTION', desc: 'Conservative fallback when evidence or safety fails.', visualNote: 'Retains current Graph B topology unchanged.' },
];

interface DeceptionMeshViewProps {
  currentSnapshot: GraphSnapshot;
  latestDecision?: DeceptionDecision;
  selectedIncidentId: string;
  darkMode: boolean;
  monitorMax: number;
  investigateMax: number;
  onExecuteStrategy: (strategy: DeceptionStrategy, forceUnsafe?: boolean) => void;
  onNavigate: (section: NavSection) => void;
}

export function DeceptionMeshView({
  currentSnapshot,
  latestDecision,
  selectedIncidentId,
  darkMode,
  monitorMax,
  investigateMax,
  onExecuteStrategy,
  onNavigate,
}: DeceptionMeshViewProps) {
  const [selectedNode, setSelectedNode] = useState<GraphNode<GraphBNodeType> | null>(null);
  const [factors, setFactors] = useState({
    fail: true,
    unfam: true,
    api: true,
    res: true,
    decoy: false,
  });

  const suspicionScore =
    (factors.fail ? 15 : 0) +
    (factors.unfam ? 15 : 0) +
    (factors.api ? 20 : 0) +
    (factors.res ? 25 : 0) +
    (factors.decoy ? 25 : 0);

  const classification = classifySuspicion(suspicionScore, monitorMax, investigateMax);

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Graph B — Adaptive Deception Mesh</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Isolated synthetic organizational environment. All transformations are graph-based simulations with zero impact on real networks.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('graph-comparison')}
          className="px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
        >
          Compare Before &amp; After
        </button>
      </div>

      {/* Strategy Controls */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        {STRATEGY_CARDS.map((card) => (
          <div
            key={card.id}
            className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-3.5 flex flex-col justify-between space-y-3"
          >
            <div className="space-y-1">
              <h2 className="text-sm font-mono font-semibold text-slate-900 dark:text-slate-100">{card.id}</h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">{card.desc}</p>
              <p className="text-[11px] text-slate-500">{card.visualNote}</p>
            </div>
            <button
              type="button"
              onClick={() => onExecuteStrategy(card.id)}
              className={`w-full px-2.5 py-1.5 text-xs font-medium rounded transition-colors ${
                card.id === 'NO ACTION'
                  ? 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
                  : 'bg-blue-700 text-white hover:bg-blue-800'
              }`}
            >
              Simulate {card.id}
            </button>
          </div>
        ))}
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8">
          <NetworkGraph
            title={`Synthetic Deception Topology — ${currentSnapshot.snapshotId} (${currentSnapshot.strategy})`}
            graph={currentSnapshot.graph}
            darkMode={darkMode}
            heightClass="h-[500px]"
            typeFilterOptions={GRAPH_B_TYPES}
            selectedNodeId={selectedNode?.id ?? null}
            onSelectNode={setSelectedNode}
          />
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400 px-1">
            <span>Last Snapshot: <strong className="font-mono">{currentSnapshot.snapshotId}</strong> — {currentSnapshot.summary}</span>
            <button
              type="button"
              onClick={() => onExecuteStrategy('REDIRECT', true)}
              className="text-red-600 dark:text-red-400 hover:underline font-medium"
            >
              Test Unsafe Transformation Rejection
            </button>
          </div>
        </div>

        <aside className="xl:col-span-4 space-y-4">
          {/* Interactive Suspicion Score Engine */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3">
            <div className="flex items-start justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Suspicion &amp; Decision Engine</h2>
                <p className="text-[11px] text-slate-500">Experimental demonstration rules — not calibrated probabilities.</p>
              </div>
              <span className="text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
                {suspicionScore}
              </span>
            </div>

            <div className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded overflow-hidden">
              <div
                className={`h-full transition-all ${
                  suspicionScore > investigateMax ? 'bg-red-600' : suspicionScore > monitorMax ? 'bg-amber-500' : 'bg-sky-600'
                }`}
                style={{ width: `${suspicionScore}%` }}
              />
            </div>

            <p className="text-xs text-slate-700 dark:text-slate-300">
              Decision Band: <strong>{classification}</strong>
              <span className="text-slate-500 block text-[11px]">
                0–{monitorMax}: Monitor · {monitorMax + 1}–{investigateMax}: Investigate · {investigateMax + 1}–100: Evaluate deception
              </span>
            </p>

            <div className="space-y-2 text-xs pt-1">
              {[
                { key: 'fail', label: 'Repeated authentication failures', pts: 15 },
                { key: 'unfam', label: 'Unfamiliar login', pts: 15 },
                { key: 'api', label: 'Abnormal API activity', pts: 20 },
                { key: 'res', label: 'Suspicious resource access', pts: 25 },
                { key: 'decoy', label: 'Simulated decoy interaction', pts: 25 },
              ].map((item) => {
                const k = item.key as keyof typeof factors;
                return (
                  <label key={item.key} className="flex items-center justify-between gap-2 cursor-pointer">
                    <span className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                      <input
                        type="checkbox"
                        checked={factors[k]}
                        onChange={(e) => setFactors((prev) => ({ ...prev, [k]: e.target.checked }))}
                      />
                      {item.label}
                    </span>
                    <span className="font-mono text-slate-500">+{item.pts}</span>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Selected Node or Latest Decision */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2.5 text-xs">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 border-b border-slate-200 dark:border-slate-800 pb-2">
              {selectedNode ? `Synthetic Resource: ${selectedNode.id}` : `Latest Decision (${selectedIncidentId})`}
            </h3>
            {selectedNode ? (
              <dl className="grid grid-cols-2 gap-y-1.5">
                <dt className="text-slate-500">Label</dt><dd className="text-slate-800 dark:text-slate-200">{selectedNode.label}</dd>
                <dt className="text-slate-500">Type</dt><dd className="font-mono">{selectedNode.type}</dd>
                {Object.entries(selectedNode.attributes).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-slate-500">{k}</dt>
                    <dd className="font-mono text-slate-800 dark:text-slate-200 break-all">{String(v)}</dd>
                  </div>
                ))}
              </dl>
            ) : latestDecision ? (
              <div className="space-y-2">
                <p><strong>Strategy:</strong> <span className="font-mono">{latestDecision.strategy}</span> · <strong>Safety:</strong> <span className={latestDecision.safetyStatus === 'Passed' ? 'text-green-700 dark:text-green-400' : latestDecision.safetyStatus === 'Rejected' ? 'text-red-600 dark:text-red-400' : 'text-slate-500'}>{latestDecision.safetyStatus}</span></p>
                <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{latestDecision.explanation}</p>
                <ul className="list-disc list-inside text-slate-500 space-y-0.5">
                  {latestDecision.safetyChecks.map((c) => (
                    <li key={c.rule}>{c.passed ? 'Pass' : 'Fail'} — {c.rule}: {c.detail}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <p className="text-slate-500">Select a synthetic resource or run a strategy above.</p>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
