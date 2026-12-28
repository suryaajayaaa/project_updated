import { useState } from 'react';
import { AppSettings } from '../types/adm';
import { ALL_50_FEATURES } from '../data/mockDataset';
import { createFastApiClient } from '../services/api';

interface SettingsViewProps {
  settings: AppSettings;
  geminiConfigured: boolean;
  firestoreOnline: boolean;
  isSignedIn: boolean;
  userEmail?: string | null;
  onUpdateSettings: (next: AppSettings) => void;
  onSavePreferences: (next: AppSettings) => void;
}

export function SettingsView({
  settings,
  geminiConfigured,
  firestoreOnline,
  isSignedIn,
  userEmail,
  onUpdateSettings,
  onSavePreferences,
}: SettingsViewProps) {
  const [backendCheck, setBackendCheck] = useState<{ ok: boolean; msg: string } | null>(null);
  const [testing, setTesting] = useState(false);

  const testBackend = async () => {
    setTesting(true);
    setBackendCheck(null);
    const client = createFastApiClient(settings.apiBaseUrl);
    const res = await client.getHealth();
    setTesting(false);
    if (res.ok) {
      setBackendCheck({ ok: true, msg: `Connected to FastAPI backend at ${settings.apiBaseUrl}.` });
    } else {
      setBackendCheck({ ok: false, msg: res.error || 'Connection failed. Demo Mode remains separate.' });
    }
  };

  return (
    <div className="space-y-6 pb-10">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Settings &amp; About</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          Adaptive Deception Mesh · Web Platform v1.0 · HORIZON 2.0 Problem Statement #07
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Appearance & Backend */}
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Interface &amp; Connection Mode</h2>

          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-700 dark:text-slate-300">Color Theme</span>
            <div className="inline-flex border border-slate-300 dark:border-slate-700 rounded overflow-hidden">
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
                className={`px-3 py-1.5 font-medium ${settings.theme === 'light' ? 'bg-blue-700 text-white' : 'text-slate-600 dark:text-slate-300'}`}
              >
                Light
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
                className={`px-3 py-1.5 font-medium ${settings.theme === 'dark' ? 'bg-blue-700 text-white' : 'text-slate-600 dark:text-slate-300'}`}
              >
                Dark
              </button>
            </div>
          </div>

          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-700 dark:text-slate-300">Execution Mode</span>
            <div className="inline-flex border border-slate-300 dark:border-slate-700 rounded overflow-hidden">
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, mode: 'demo' })}
                className={`px-3 py-1.5 font-medium ${settings.mode === 'demo' ? 'bg-blue-700 text-white' : 'text-slate-600 dark:text-slate-300'}`}
              >
                Demo Mode
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, mode: 'backend' })}
                className={`px-3 py-1.5 font-medium ${settings.mode === 'backend' ? 'bg-blue-700 text-white' : 'text-slate-600 dark:text-slate-300'}`}
              >
                Backend Mode
              </button>
            </div>
          </div>

          <div className="space-y-1.5 text-xs">
            <label htmlFor="api-base-url" className="text-slate-700 dark:text-slate-300 block">
              Future FastAPI Backend Base URL
            </label>
            <div className="flex gap-2">
              <input
                id="api-base-url"
                type="url"
                value={settings.apiBaseUrl}
                onChange={(e) => onUpdateSettings({ ...settings, apiBaseUrl: e.target.value })}
                className="flex-1 font-mono px-3 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 rounded"
              />
              <button
                type="button"
                disabled={testing}
                onClick={testBackend}
                className="px-3 py-1.5 border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                {testing ? 'Testing...' : 'Test /api/health'}
              </button>
            </div>
            {backendCheck && (
              <p className={`text-[11px] ${backendCheck.ok ? 'text-green-700 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                {backendCheck.msg}
              </p>
            )}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
            <p><strong>AI Report Provider (Server-Side):</strong> {geminiConfigured ? 'Gemini Helium available' : 'Not configured — offline templates active'}</p>
            <p><strong>Editable SVG AI Generation:</strong> Disabled (paid key setup declined; local SVG layer editor active)</p>
            <p><strong>Cloud Persistence (Firestore):</strong> {firestoreOnline ? 'Reachable' : 'Offline'} {isSignedIn ? `· Signed in as ${userEmail || 'Analyst'}` : '· Sign in to sync workspace'}</p>
          </div>
        </div>

        {/* Simulation Thresholds */}
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Correlation &amp; Simulation Thresholds</h2>
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Correlation Window (min)</span>
              <input
                type="number"
                min={1}
                max={1440}
                value={settings.correlationWindowMinutes}
                onChange={(e) => onUpdateSettings({ ...settings, correlationWindowMinutes: Number(e.target.value) })}
                className="w-full font-mono px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 rounded"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Max Decoy Nodes (Graph B)</span>
              <input
                type="number"
                min={1}
                max={200}
                value={settings.maxDecoyNodes}
                onChange={(e) => onUpdateSettings({ ...settings, maxDecoyNodes: Number(e.target.value) })}
                className="w-full font-mono px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 rounded"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Monitor Band Max (0–N)</span>
              <input
                type="number"
                min={0}
                max={100}
                value={settings.suspicionMonitorMax}
                onChange={(e) => onUpdateSettings({ ...settings, suspicionMonitorMax: Number(e.target.value) })}
                className="w-full font-mono px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 rounded"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Investigate Band Max</span>
              <input
                type="number"
                min={0}
                max={100}
                value={settings.suspicionInvestigateMax}
                onChange={(e) => onUpdateSettings({ ...settings, suspicionInvestigateMax: Number(e.target.value) })}
                className="w-full font-mono px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 rounded"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Max Feedback Loops</span>
              <input
                type="number"
                min={1}
                max={20}
                value={settings.maxFeedbackLoops}
                onChange={(e) => onUpdateSettings({ ...settings, maxFeedbackLoops: Number(e.target.value) })}
                className="w-full font-mono px-2.5 py-1.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 rounded"
              />
            </label>
          </div>
          <button
            type="button"
            onClick={() => onSavePreferences(settings)}
            className="mt-2 px-4 py-2 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800"
          >
            Save Preferences
          </button>
        </div>
      </div>

      {/* Known Limitations & Local Startup */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-2 text-xs text-slate-600 dark:text-slate-400">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Known Limitations &amp; Local Security Notice</h2>
        <ul className="list-disc list-inside space-y-1">
          <li>All security alerts, threat intelligence indicators, and decoy interactions are synthetic demonstration data.</li>
          <li>Graph transformations occur strictly in-memory inside the browser; no real networks, firewalls, or hosts are modified.</li>
          <li>Python backend services (FastAPI, NetworkX, Pandas, Pydantic, SQLite) remain future integration targets; Backend Mode will surface explicit errors rather than faking responses when disconnected.</li>
          <li>No API keys are exposed in browser bundles or frontend forms.</li>
        </ul>
      </div>

      {/* 50-Feature Coverage Matrix */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Complete 50-Feature Coverage Matrix</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 divide-y sm:divide-y-0 border-slate-200 dark:border-slate-800">
          {ALL_50_FEATURES.map((f) => (
            <div key={f.id} className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs">
              <span className="text-slate-800 dark:text-slate-200 truncate">
                <span className="font-mono text-slate-400 mr-1.5">{String(f.id).padStart(2, '0')}.</span>
                {f.name}
              </span>
              <span className="text-[11px] font-mono text-slate-500 whitespace-nowrap shrink-0">{f.status}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
