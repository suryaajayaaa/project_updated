import { useState } from 'react';
import { Incident, IncidentStatus, NavSection, SecurityEvent } from '../types/adm';

interface InvestigationViewProps {
  incidents: Incident[];
  selectedIncidentId: string;
  events: SecurityEvent[];
  onSelectIncident: (id: string) => void;
  onRunInvestigation: (id: string) => void;
  onUpdateStatus: (id: string, status: IncidentStatus) => void;
  onSaveNotes: (id: string, notes: string) => void;
  onNavigate: (section: NavSection) => void;
  isSignedIn: boolean;
}

export function InvestigationView({
  incidents,
  selectedIncidentId,
  events,
  onSelectIncident,
  onRunInvestigation,
  onUpdateStatus,
  onSaveNotes,
  onNavigate,
  isSignedIn,
}: InvestigationViewProps) {
  const incident = incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0];
  const [notesDraft, setNotesDraft] = useState(incident?.analystNotes ?? '');
  const [showEvidence, setShowEvidence] = useState(true);

  if (!incident) {
    return <div className="text-sm text-slate-500">No incidents available. Load sample events or run a simulation.</div>;
  }

  const associatedEvents = events.filter((e) => incident.alertIds.includes(e.eventId) || e.incidentId === incident.id);

  const handleSelect = (id: string) => {
    onSelectIncident(id);
    const next = incidents.find((i) => i.id === id);
    setNotesDraft(next?.analystNotes ?? '');
  };

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Incident Investigation</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Demonstration correlation engine · Severity, suspicion, and evidence confidence are scored separately.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select incident"
            value={incident.id}
            onChange={(e) => handleSelect(e.target.value)}
            className="text-xs font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-3 py-2"
          >
            {incidents.map((i) => (
              <option key={i.id} value={i.id}>
                {i.id} — {i.severityClass} ({i.status})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => onRunInvestigation(incident.id)}
            className="px-3.5 py-2 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            Run Investigation
          </button>
        </div>
      </div>

      {/* Header Summary Card */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-mono text-slate-500 dark:text-slate-400">{incident.id} · Updated {incident.updatedAt.replace('T', ' ').slice(0, 19)} UTC</p>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">{incident.title}</h2>
          </div>
          <div className="flex items-center gap-2">
            <label htmlFor="inc-status" className="text-xs text-slate-500">Status:</label>
            <select
              id="inc-status"
              value={incident.status}
              onChange={(e) => onUpdateStatus(incident.id, e.target.value as IncidentStatus)}
              className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
            >
              {(['Open', 'Investigating', 'Contained', 'Closed'] as IncidentStatus[]).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800">
          <div>
            <span className="text-[11px] text-slate-500 block">Severity Assessment</span>
            <span className={`text-lg font-semibold font-mono tabular-nums ${incident.severityClass === 'Critical' ? 'text-red-600 dark:text-red-400' : incident.severityClass === 'High' ? 'text-orange-600 dark:text-orange-400' : 'text-amber-600 dark:text-amber-400'}`}>
              {incident.severityClass} ({incident.severityScore}/100)
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-500 block">Suspicion Score (Experimental)</span>
            <span className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {incident.suspicionScore}/100
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-500 block">Evidence Confidence</span>
            <span className="text-lg font-semibold text-slate-900 dark:text-slate-100">{incident.evidenceConfidence}</span>
          </div>
          <div>
            <span className="text-[11px] text-slate-500 block">Selected Strategy</span>
            <span className="text-lg font-semibold font-mono text-green-700 dark:text-green-400">{incident.selectedStrategy}</span>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 pt-2">
          <button
            type="button"
            onClick={() => setShowEvidence((v) => !v)}
            className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            {showEvidence ? 'Hide Evidence Table' : 'View Evidence'}
          </button>
          <button
            type="button"
            onClick={() => onNavigate('graph-a')}
            className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            View Investigation Graph
          </button>
          <button
            type="button"
            onClick={() => onNavigate('timeline')}
            className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            View Timeline
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="px-3 py-1.5 text-xs font-medium border border-blue-600 text-blue-700 dark:text-blue-400 rounded hover:bg-blue-50 dark:hover:bg-blue-950/30"
          >
            Generate Report
          </button>
        </div>
      </div>

      {/* Entities & Correlation Reasons */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Affected Entities</h3>
          <dl className="grid grid-cols-2 gap-y-2.5 text-xs">
            <dt className="text-slate-500">Users</dt>
            <dd className="font-mono text-slate-800 dark:text-slate-200">{incident.affectedUsers.join(', ') || 'None'}</dd>
            <dt className="text-slate-500">Devices</dt>
            <dd className="font-mono text-slate-800 dark:text-slate-200">{incident.affectedDevices.join(', ') || 'None'}</dd>
            <dt className="text-slate-500">IP Addresses</dt>
            <dd className="font-mono text-slate-800 dark:text-slate-200">{incident.relatedIps.join(', ') || 'None'}</dd>
            <dt className="text-slate-500">Sessions</dt>
            <dd className="font-mono text-slate-800 dark:text-slate-200">{incident.relatedSessions.join(', ') || 'None'}</dd>
            <dt className="text-slate-500">Threat Indicators</dt>
            <dd className="font-mono text-slate-800 dark:text-slate-200 break-all">{incident.threatIndicators.join(', ') || 'None'}</dd>
          </dl>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Correlation Reasons &amp; Confidence Basis</h3>
          <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-disc list-inside">
            {incident.correlationReasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          <p className="text-xs text-slate-500 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
            <strong>Confidence Note:</strong> {incident.confidenceReason}
          </p>
        </div>
      </div>

      {/* Attack Sequence (Observed vs Inferred) */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Possible Attack Sequence</h3>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {incident.attackSequence.map((s) => (
            <div key={s.step} className="py-3 flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-0.5 max-w-3xl">
                <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {s.step}. {s.label} <span className="font-mono font-normal text-slate-500 ml-1">({s.timestamp})</span>
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-400">{s.detail}</p>
              </div>
              <span
                className={`text-xs font-medium whitespace-nowrap ${
                  s.origin === 'Observed Synthetic'
                    ? 'text-blue-700 dark:text-blue-400'
                    : s.origin === 'Simulated Decoy Telemetry'
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-slate-600 dark:text-slate-400 italic'
                }`}
              >
                {s.origin}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Evidence Table */}
      {showEvidence && (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Associated Evidence Alerts ({associatedEvents.length})</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2 font-medium">Event ID</th>
                  <th className="px-4 py-2 font-medium">Type</th>
                  <th className="px-4 py-2 font-medium">Severity</th>
                  <th className="px-4 py-2 font-medium">Description</th>
                  <th className="px-4 py-2 font-medium">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {associatedEvents.map((e) => (
                  <tr key={e.eventId}>
                    <td className="px-4 py-2 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">{e.eventId}</td>
                    <td className="px-4 py-2 text-slate-700 dark:text-slate-300 whitespace-nowrap">{e.eventType.replace(/_/g, ' ')}</td>
                    <td className="px-4 py-2 font-medium whitespace-nowrap">{e.severity}</td>
                    <td className="px-4 py-2 text-slate-600 dark:text-slate-400">{e.description}</td>
                    <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{e.evidenceOrigin}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Recommendations & Analyst Notes */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Investigation Recommendations</h3>
          <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-disc list-inside">
            {incident.recommendations.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Analyst Notes</h3>
            <span className="text-[11px] text-slate-500">{isSignedIn ? 'Synced to Firestore on Save' : 'Saved locally (Sign in to sync)'}</span>
          </div>
          <textarea
            rows={4}
            value={notesDraft}
            onChange={(e) => setNotesDraft(e.target.value)}
            className="w-full text-xs p-2.5 border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 rounded"
            placeholder="Record investigation observations..."
          />
          <button
            type="button"
            onClick={() => onSaveNotes(incident.id, notesDraft)}
            className="px-3.5 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800"
          >
            Save Notes
          </button>
        </div>
      </div>
    </div>
  );
}
