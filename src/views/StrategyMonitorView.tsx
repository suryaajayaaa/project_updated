import { useMemo, useState } from 'react';
import { DeceptionDecision, NavSection } from '../types/adm';

interface StrategyMonitorViewProps {
  decisions: DeceptionDecision[];
  onNavigate: (section: NavSection) => void;
}

export function StrategyMonitorView({ decisions, onNavigate }: StrategyMonitorViewProps) {
  const [strategyFilter, setStrategyFilter] = useState('ALL');
  const [selectedDecision, setSelectedDecision] = useState<DeceptionDecision | null>(decisions[0] ?? null);

  const filtered = useMemo(
    () => (strategyFilter === 'ALL' ? decisions : decisions.filter((d) => d.strategy === strategyFilter)),
    [decisions, strategyFilter],
  );

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Strategy Monitor</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Audit trail of explainable deception evaluations, safety gate validations, and simulated graph executions.
          </p>
        </div>
        <select
          aria-label="Filter decisions by strategy"
          value={strategyFilter}
          onChange={(e) => setStrategyFilter(e.target.value)}
          className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-3 py-2"
        >
          <option value="ALL">All strategies</option>
          {['LURE', 'DELAY', 'REDIRECT', 'EXPAND', 'MODIFY', 'NO ACTION'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-2.5 font-medium">Decision ID</th>
                  <th className="px-3 py-2.5 font-medium">Incident</th>
                  <th className="px-3 py-2.5 font-medium">Strategy</th>
                  <th className="px-3 py-2.5 font-medium">Suspicion</th>
                  <th className="px-3 py-2.5 font-medium">Safety</th>
                  <th className="px-3 py-2.5 font-medium">Execution</th>
                  <th className="px-3 py-2.5 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filtered.map((d) => (
                  <tr
                    key={d.decisionId}
                    onClick={() => setSelectedDecision(d)}
                    className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                      selectedDecision?.decisionId === d.decisionId ? 'bg-blue-50/70 dark:bg-blue-950/30' : ''
                    }`}
                  >
                    <td className="px-3 py-2.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">{d.decisionId}</td>
                    <td className="px-3 py-2.5 font-mono text-blue-700 dark:text-blue-400 whitespace-nowrap">{d.incidentId}</td>
                    <td className="px-3 py-2.5 font-mono font-semibold whitespace-nowrap">{d.strategy}</td>
                    <td className="px-3 py-2.5 font-mono tabular-nums">{d.suspicionScore}/100</td>
                    <td className={`px-3 py-2.5 font-medium whitespace-nowrap ${d.safetyStatus === 'Passed' ? 'text-green-700 dark:text-green-400' : d.safetyStatus === 'Rejected' ? 'text-red-600 dark:text-red-400' : 'text-slate-500'}`}>
                      {d.safetyStatus}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">{d.executionStatus}</td>
                    <td className="px-3 py-2.5 font-mono text-slate-500 whitespace-nowrap">{d.timestamp.replace('T', ' ').slice(0, 19)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <aside className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 border-b border-slate-200 dark:border-slate-800 pb-2">
            Decision Details
          </h2>
          {selectedDecision ? (
            <>
              <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {selectedDecision.decisionId} · {selectedDecision.strategy}
              </p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{selectedDecision.explanation}</p>
              <div>
                <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1">Proposed Graph Changes</h3>
                <ul className="list-disc list-inside text-slate-600 dark:text-slate-400 space-y-0.5">
                  {selectedDecision.proposedChanges.map((c) => <li key={c}>{c}</li>)}
                </ul>
              </div>
              <div>
                <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1">Safety Validation Checks</h3>
                <ul className="space-y-1">
                  {selectedDecision.safetyChecks.map((s) => (
                    <li key={s.rule} className={s.passed ? 'text-green-700 dark:text-green-400' : 'text-red-600 dark:text-red-400'}>
                      {s.passed ? 'Pass' : 'Fail'} · <strong>{s.rule}:</strong> {s.detail}
                    </li>
                  ))}
                </ul>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('graph-comparison')}
                className="w-full mt-2 px-3 py-2 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800"
              >
                View Graph Changes
              </button>
            </>
          ) : (
            <p className="text-slate-500">Select a decision record to inspect rationale and safety validation.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
