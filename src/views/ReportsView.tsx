import { useState } from 'react';
import { Copy, Download, RefreshCw, Sparkles, Trash2 } from 'lucide-react';
import {
  DeceptionDecision,
  DecoyTelemetry,
  Incident,
  InvestigationReport,
  SecurityEvent,
} from '../types/adm';
import { buildOfflineTemplateReport } from '../lib/admEngine';
import { requestAiInvestigationReport } from '../services/api';

interface ReportsViewProps {
  incidents: Incident[];
  selectedIncidentId: string;
  events: SecurityEvent[];
  decisions: DeceptionDecision[];
  telemetry: DecoyTelemetry[];
  reports: InvestigationReport[];
  geminiConfigured: boolean;
  onSaveReport: (report: InvestigationReport) => void;
  onDeleteReport: (reportId: string) => void;
}

export function ReportsView({
  incidents,
  selectedIncidentId,
  events,
  decisions,
  telemetry,
  reports,
  geminiConfigured,
  onSaveReport,
  onDeleteReport,
}: ReportsViewProps) {
  const [targetIncidentId, setTargetIncidentId] = useState(selectedIncidentId);
  const [activeReportId, setActiveReportId] = useState<string>(reports[0]?.reportId ?? '');
  const [loadingAi, setLoadingAi] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const activeReport = reports.find((r) => r.reportId === activeReportId) ?? reports[0] ?? null;

  const generateOfflineReport = () => {
    const incident = incidents.find((i) => i.id === targetIncidentId) ?? incidents[0];
    if (!incident) return;
    setStatusMessage(null);
    const md = buildOfflineTemplateReport(incident, events, decisions, telemetry);
    const newReport: InvestigationReport = {
      reportId: `RPT-${Date.now().toString().slice(-6)}`,
      incidentId: incident.id,
      title: `${incident.id} — Offline Template Report`,
      engine: 'offline-template',
      createdAt: new Date().toISOString(),
      summary: `${incident.severityClass} (${incident.severityScore}/100) · Suspicion ${incident.suspicionScore}/100 · Strategy ${incident.selectedStrategy}`,
      markdownContent: md,
    };
    onSaveReport(newReport);
    setActiveReportId(newReport.reportId);
    setStatusMessage({ type: 'ok', text: `Generated offline template report ${newReport.reportId}.` });
  };

  const generateAiReport = async () => {
    const incident = incidents.find((i) => i.id === targetIncidentId) ?? incidents[0];
    if (!incident) return;
    setLoadingAi(true);
    setStatusMessage(null);
    const incEvents = events.filter((e) => incident.alertIds.includes(e.eventId) || e.incidentId === incident.id);
    const incDecisions = decisions.filter((d) => d.incidentId === incident.id);
    const incTelemetry = telemetry.filter((t) => t.incidentId === incident.id);

    const result = await requestAiInvestigationReport({
      incident,
      events: incEvents,
      decisions: incDecisions,
      telemetry: incTelemetry,
      graphSummary: { alertCount: incEvents.length, decisionCount: incDecisions.length, telemetryCount: incTelemetry.length },
    });

    setLoadingAi(false);

    if (!result.ok || !result.data) {
      setStatusMessage({
        type: 'err',
        text: result.error || 'Gemini report generation failed. Use Offline Template as fallback.',
      });
      return;
    }

    const newReport: InvestigationReport = {
      reportId: `RPT-${Date.now().toString().slice(-6)}`,
      incidentId: incident.id,
      title: `${incident.id} — Gemini Helium Investigation Report`,
      engine: 'gemini-helium',
      createdAt: result.data.generatedAt,
      summary: `AI-assisted synthesis for ${incident.id} (${incident.severityClass}, Suspicion ${incident.suspicionScore}/100)`,
      markdownContent: result.data.markdownContent,
    };
    onSaveReport(newReport);
    setActiveReportId(newReport.reportId);
    setStatusMessage({ type: 'ok', text: `Generated AI investigation report ${newReport.reportId} using Gemini Helium.` });
  };

  const copyReport = async () => {
    if (!activeReport) return;
    try {
      await navigator.clipboard.writeText(activeReport.markdownContent);
      setStatusMessage({ type: 'ok', text: 'Report Markdown copied to clipboard.' });
    } catch {
      setStatusMessage({ type: 'err', text: 'Clipboard write failed. Please copy manually.' });
    }
  };

  const downloadReport = () => {
    if (!activeReport) return;
    const blob = new Blob([activeReport.markdownContent], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeReport.incidentId}-${activeReport.reportId}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Investigation Reports</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Offline deterministic template engine always available · Server-side Gemini Helium: {geminiConfigured ? 'Configured' : 'Not configured on server'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Target incident for report"
            value={targetIncidentId}
            onChange={(e) => setTargetIncidentId(e.target.value)}
            className="text-xs font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            {incidents.map((i) => <option key={i.id} value={i.id}>{i.id} — {i.severityClass}</option>)}
          </select>
          <button
            type="button"
            onClick={generateOfflineReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Generate Offline Report
          </button>
          <button
            type="button"
            disabled={loadingAi}
            onClick={generateAiReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {loadingAi ? 'Generating...' : 'Generate AI Report'}
          </button>
        </div>
      </div>

      {statusMessage && (
        <div
          className={`px-4 py-2.5 text-xs rounded border ${
            statusMessage.type === 'ok'
              ? 'border-green-200 bg-green-50 text-green-800 dark:border-green-900 dark:bg-green-950/50 dark:text-green-300'
              : 'border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300'
          }`}
        >
          {statusMessage.text}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <aside className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Saved Reports ({reports.length})</h2>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[540px] overflow-y-auto">
            {reports.length === 0 ? (
              <p className="p-4 text-xs text-slate-500">No reports generated yet. Click Generate Offline Report to create one.</p>
            ) : (
              reports.map((r) => (
                <div
                  key={r.reportId}
                  onClick={() => setActiveReportId(r.reportId)}
                  className={`p-3.5 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                    activeReport?.reportId === r.reportId ? 'bg-blue-50/70 dark:bg-blue-950/30' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">{r.reportId}</span>
                    <button
                      type="button"
                      aria-label={`Delete report ${r.reportId}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteReport(r.reportId);
                      }}
                      className="text-slate-400 hover:text-red-600"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <p className="text-xs font-medium text-slate-800 dark:text-slate-200 mt-1">{r.title}</p>
                  <p className="text-[11px] text-slate-500 mt-0.5">{r.engine} · {r.createdAt.replace('T', ' ').slice(0, 19)}</p>
                </div>
              ))
            )}
          </div>
        </aside>

        <div className="xl:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {activeReport ? activeReport.title : 'Report Preview'}
            </h2>
            {activeReport && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={copyReport}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  <Copy className="w-3.5 h-3.5" /> Copy
                </button>
                <button
                  type="button"
                  onClick={downloadReport}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  <Download className="w-3.5 h-3.5" /> Download .md
                </button>
              </div>
            )}
          </div>
          <div className="p-5 max-h-[560px] overflow-y-auto">
            {activeReport ? (
              <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                {activeReport.markdownContent}
              </pre>
            ) : (
              <p className="text-xs text-slate-500">Select or generate a report to inspect it here.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
