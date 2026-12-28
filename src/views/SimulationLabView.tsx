import { useState } from 'react';
import { Check, Play, RotateCcw } from 'lucide-react';
import { SIMULATION_SCENARIOS } from '../data/mockDataset';
import { DeceptionStrategy, SimulationScenario } from '../types/adm';

const PIPELINE_STAGES = [
  'Security Events',
  'Normalization',
  'Alert Correlation',
  'Incident Grouping',
  'Graph A',
  'Severity Assessment',
  'Suspicion Engine',
  'Decision Engine',
  'Safety Validation',
  'Graph B',
  'Graph Transformation',
  'Simulated Decoy Telemetry',
  'Updated Graph A',
  'Investigation Report',
];

interface SimulationLabViewProps {
  onRunScenarioStep: (scenario: SimulationScenario, stepAction: string) => void;
  onResetSimulation: () => void;
}

export function SimulationLabView({ onRunScenarioStep, onResetSimulation }: SimulationLabViewProps) {
  const [selectedId, setSelectedId] = useState(SIMULATION_SCENARIOS[2].id);
  const [completedStage, setCompletedStage] = useState<number>(-1);
  const [log, setLog] = useState<string[]>([]);
  const [runningDemo, setRunningDemo] = useState(false);

  const scenario = SIMULATION_SCENARIOS.find((s) => s.id === selectedId) ?? SIMULATION_SCENARIOS[0];

  const appendLog = (line: string) => {
    setLog((prev) => [`[${new Date().toISOString().slice(11, 19)}Z] ${line}`, ...prev.slice(0, 29)]);
  };

  const triggerStep = (stageIdx: number, actionKey: string, label: string) => {
    setCompletedStage((prev) => Math.max(prev, stageIdx));
    onRunScenarioStep(scenario, actionKey);
    appendLog(`${label} — Scenario "${scenario.name}"`);
  };

  const runCompleteDemo = () => {
    setRunningDemo(true);
    setCompletedStage(-1);
    const sequence: [number, string, string][] = [
      [0, 'load', `Loaded ${scenario.events.length} synthetic event(s)`],
      [3, 'investigate', 'Normalized, correlated, and grouped into incident'],
      [4, 'graphA', 'Generated Investigation Graph A'],
      [6, 'suspicion', 'Evaluated experimental suspicion score'],
      [7, 'strategy', `Selected strategy: ${scenario.expectedOutcome}`],
      [8, 'validate', `Safety validation result: ${scenario.expectedSafety}`],
      [10, 'transform', `Graph B transformation (${scenario.expectedOutcome})`],
      [11, 'telemetry', scenario.simulatedDecoyResource ? 'Generated simulated decoy telemetry' : 'No decoy telemetry needed'],
      [12, 'updateA', 'Updated Investigation Graph A evidence'],
      [13, 'report', 'Generated offline investigation report'],
    ];

    sequence.forEach(([idx, key, msg], stepPos) => {
      setTimeout(() => {
        triggerStep(idx, key, msg);
        if (stepPos === sequence.length - 1) {
          setRunningDemo(false);
        }
      }, stepPos * 260);
    });
  };

  const handleReset = () => {
    setCompletedStage(-1);
    setLog([]);
    setRunningDemo(false);
    onResetSimulation();
  };

  const expectedStrategy: DeceptionStrategy = scenario.expectedOutcome;

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Simulation Lab</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Controlled browser-side demonstration workflow for hackathon evaluation. Clearly separated from future Python/FastAPI execution.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={runningDemo}
            onClick={runCompleteDemo}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            {runningDemo ? 'Running Demo...' : 'Run Complete Demo'}
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Simulation
          </button>
        </div>
      </div>

      {/* Scenario Selector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Select Scenario (9 Predefined)</h2>
          <div className="space-y-1.5 max-h-[380px] overflow-y-auto">
            {SIMULATION_SCENARIOS.map((scn) => (
              <button
                key={scn.id}
                type="button"
                onClick={() => {
                  setSelectedId(scn.id);
                  setCompletedStage(-1);
                }}
                className={`w-full text-left p-2.5 rounded border text-xs transition-colors ${
                  scn.id === scenario.id
                    ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/40 text-slate-900 dark:text-slate-100'
                    : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2 font-semibold">
                  <span>{scn.name}</span>
                  <span className="font-mono text-[11px] text-slate-500">{scn.expectedOutcome}</span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{scn.description}</p>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 space-y-4">
          {/* Step Controls */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Stage Controls</h2>
              <span className="text-xs text-slate-500">
                Expected: <strong className="font-mono">{expectedStrategy}</strong> · Safety: <strong>{scenario.expectedSafety}</strong>
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {[
                { label: 'Load Security Events', idx: 0, key: 'load' },
                { label: 'Run Investigation', idx: 3, key: 'investigate' },
                { label: 'Generate Graph A', idx: 4, key: 'graphA' },
                { label: 'Evaluate Suspicion', idx: 6, key: 'suspicion' },
                { label: 'Select Strategy', idx: 7, key: 'strategy' },
                { label: 'Validate Strategy', idx: 8, key: 'validate' },
                { label: 'Transform Graph B', idx: 10, key: 'transform' },
                { label: 'Simulate Decoy Interaction', idx: 11, key: 'telemetry' },
                { label: 'Update Investigation', idx: 12, key: 'updateA' },
                { label: 'Generate Report', idx: 13, key: 'report' },
              ].map((btn) => (
                <button
                  key={btn.key}
                  type="button"
                  onClick={() => triggerStep(btn.idx, btn.key, btn.label)}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {btn.label}
                </button>
              ))}
            </div>
          </div>

          {/* 14-Stage Visual Pipeline */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">End-to-End Pipeline Progress</h2>
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 text-xs">
              {PIPELINE_STAGES.map((stage, idx) => {
                const done = idx <= completedStage;
                return (
                  <div
                    key={stage}
                    className={`px-2.5 py-2 rounded border flex items-center gap-1.5 ${
                      done
                        ? 'border-green-300 bg-green-50 text-green-800 dark:border-green-800 dark:bg-green-950/40 dark:text-green-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-500'
                    }`}
                  >
                    {done ? <Check className="w-3.5 h-3.5 shrink-0" /> : <span className="font-mono text-[10px] w-4">{idx + 1}.</span>}
                    <span className="truncate">{stage}</span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Execution Log */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Simulation Execution Log</h2>
            {log.length === 0 ? (
              <p className="text-xs text-slate-500">Click Run Complete Demo or any stage button above to trace execution.</p>
            ) : (
              <ul className="font-mono text-[11px] space-y-1 text-slate-600 dark:text-slate-300 max-h-40 overflow-y-auto">
                {log.map((line, i) => <li key={i}>{line}</li>)}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
