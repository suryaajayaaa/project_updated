import { useMemo, useState } from 'react';
import { DecoyTelemetry, NavSection } from '../types/adm';

interface TelemetryViewProps {
  telemetry: DecoyTelemetry[];
  selectedIncidentId: string;
  onSimulateTelemetry: (incidentId: string, resourceId: string) => void;
  onSelectIncident: (id: string) => void;
  onNavigate: (section: NavSection) => void;
}

export function TelemetryView({
  telemetry,
  selectedIncidentId,
  onSimulateTelemetry,
  onSelectIncident,
  onNavigate,
}: TelemetryViewProps) {
  const [search, setSearch] = useState('');
  const [selectedResource, setSelectedResource] = useState('doc-lure-01 (Finance_Audit_Key_Stub.pdf)');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return telemetry;
    return telemetry.filter((t) =>
      `${t.telemetryId} ${t.incidentId} ${t.resourceId} ${t.sessionId} ${t.interactionType} ${t.detail}`.toLowerCase().includes(q),
    );
  }, [telemetry, search]);

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Decoy Telemetry &amp; Feedback Loop</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Simulated interactions with synthetic Graph B resources are labeled and fed back as new evidence inside Investigation Graph A.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Target decoy resource"
            value={selectedResource}
            onChange={(e) => setSelectedResource(e.target.value)}
            className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            <option value="doc-lure-01 (Finance_Audit_Key_Stub.pdf)">doc-lure-01 (Finance_Audit_Key_Stub.pdf)</option>
            <option value="srv-01 (Decoy Server: fin-app-decoy-01)">srv-01 (Decoy Server: fin-app-decoy-01)</option>
            <option value="db-01 (Fake DB: payroll_mirror_sim)">db-01 (Fake DB: payroll_mirror_sim)</option>
            <option value="doc-01 (Fake Doc: Q3_Budget_Draft.xlsx)">doc-01 (Fake Doc: Q3_Budget_Draft.xlsx)</option>
          </select>
          <button
            type="button"
            onClick={() => onSimulateTelemetry(selectedIncidentId, selectedResource)}
            className="px-3.5 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            Simulate Decoy Interaction
          </button>
        </div>
      </div>

      {/* Feedback Visualization */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 flex flex-wrap items-center gap-3 text-xs font-mono text-slate-700 dark:text-slate-300">
        <span>Graph B Synthetic Resource</span>
        <span className="text-slate-400">→</span>
        <span>Simulated Interaction</span>
        <span className="text-slate-400">→</span>
        <span className="text-amber-700 dark:text-amber-400">Labeled Decoy Telemetry</span>
        <span className="text-slate-400">→</span>
        <span className="text-blue-700 dark:text-blue-400">Merged into Graph A Evidence</span>
      </div>

      <input
        type="text"
        placeholder="Search telemetry ID, incident, resource, session..."
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        className="w-full max-w-md px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
      />

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-3 py-2.5 font-medium">Telemetry ID</th>
                <th className="px-3 py-2.5 font-medium">Incident</th>
                <th className="px-3 py-2.5 font-medium">Resource</th>
                <th className="px-3 py-2.5 font-medium">Session</th>
                <th className="px-3 py-2.5 font-medium">Interaction Type</th>
                <th className="px-3 py-2.5 font-medium">Strategy</th>
                <th className="px-3 py-2.5 font-medium">Feedback Status</th>
                <th className="px-3 py-2.5 font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filtered.map((t) => (
                <tr key={t.telemetryId}>
                  <td className="px-3 py-2.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">{t.telemetryId}</td>
                  <td className="px-3 py-2.5 font-mono whitespace-nowrap">{t.incidentId}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">{t.resourceId}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">{t.sessionId}</td>
                  <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">{t.interactionType}</td>
                  <td className="px-3 py-2.5 font-mono whitespace-nowrap">{t.associatedStrategy}</td>
                  <td className="px-3 py-2.5 text-green-700 dark:text-green-400 whitespace-nowrap">{t.feedbackStatus}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => {
                        onSelectIncident(t.incidentId);
                        onNavigate('investigations');
                      }}
                      className="text-blue-700 dark:text-blue-400 hover:underline font-medium"
                    >
                      View Incident
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
