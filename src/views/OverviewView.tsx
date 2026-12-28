import { useMemo } from 'react';
import {
  AppMode,
  DeceptionDecision,
  DecoyTelemetry,
  Incident,
  NavSection,
  SecurityEvent,
} from '../types/adm';
import { PlotlyChart } from '../components/PlotlyChart';

interface OverviewViewProps {
  events: SecurityEvent[];
  incidents: Incident[];
  decisions: DeceptionDecision[];
  telemetry: DecoyTelemetry[];
  darkMode: boolean;
  mode: AppMode;
  firestoreOnline: boolean;
  backendStatusText: string;
  onNavigate: (section: NavSection) => void;
  onSelectIncident: (id: string) => void;
}

export function OverviewView({
  events,
  incidents,
  decisions,
  telemetry,
  darkMode,
  mode,
  firestoreOnline,
  backendStatusText,
  onNavigate,
  onSelectIncident,
}: OverviewViewProps) {
  const stats = useMemo(() => {
    const activeIncidents = incidents.filter((i) => i.status !== 'Closed').length;
    const openIncidents = incidents.filter((i) => i.status === 'Open').length;
    const criticalIncidents = incidents.filter((i) => i.severityClass === 'Critical').length;
    const highIncidents = incidents.filter((i) => i.severityClass === 'High').length;
    const suspiciousActivities = events.filter((e) =>
      ['failed_login', 'unfamiliar_login', 'abnormal_api_access', 'suspicious_resource_access'].includes(e.eventType),
    ).length;
    const executedStrategies = decisions.filter((d) => d.executionStatus === 'Simulated').length;

    return [
      { label: 'Total Security Events', value: events.length },
      { label: 'Correlated Alerts', value: events.filter((e) => e.incidentId).length },
      { label: 'Active Incidents', value: activeIncidents },
      { label: 'Open Incidents', value: openIncidents },
      { label: 'Critical Incidents', value: criticalIncidents },
      { label: 'High-Severity Incidents', value: highIncidents },
      { label: 'Suspicious Activities', value: suspiciousActivities },
      { label: 'Decoy Interactions', value: telemetry.length },
      { label: 'Executed Strategies', value: executedStrategies },
    ];
  }, [events, incidents, decisions, telemetry]);

  const textColor = darkMode ? '#CBD5E1' : '#334155';
  const gridColor = darkMode ? '#1E293B' : '#E2E8F0';

  const activityOverTime = useMemo(() => {
    const buckets: Record<string, number> = {};
    events.forEach((ev) => {
      const label = ev.timestamp.slice(11, 16);
      buckets[label] = (buckets[label] || 0) + 1;
    });
    const keys = Object.keys(buckets).sort();
    return {
      data: [
        {
          type: 'scatter',
          mode: 'lines+markers',
          x: keys,
          y: keys.map((k) => buckets[k]),
          line: { color: '#1D4ED8', width: 2 },
          marker: { size: 6, color: '#1D4ED8' },
          fill: 'tozeroy',
          fillcolor: darkMode ? 'rgba(29,78,216,0.18)' : 'rgba(29,78,216,0.08)',
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        xaxis: { gridcolor: gridColor, title: 'UTC Time' },
        yaxis: { gridcolor: gridColor, dtick: 1, rangemode: 'tozero' },
      },
    };
  }, [events, darkMode, textColor, gridColor]);

  const severityDist = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    events.forEach((ev) => {
      counts[ev.severity] += 1;
    });
    return {
      data: [
        {
          type: 'bar',
          x: Object.keys(counts),
          y: Object.values(counts),
          marker: { color: ['#DC2626', '#EA580C', '#D97706', '#0284C7'] },
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        xaxis: { gridcolor: gridColor },
        yaxis: { gridcolor: gridColor, dtick: 1, rangemode: 'tozero' },
      },
    };
  }, [events, textColor, gridColor]);

  const incidentDist = useMemo(() => {
    const statusCounts: Record<string, number> = { Open: 0, Investigating: 0, Contained: 0, Closed: 0 };
    incidents.forEach((i) => {
      statusCounts[i.status] = (statusCounts[i.status] || 0) + 1;
    });
    return {
      data: [
        {
          type: 'pie',
          hole: 0.55,
          labels: Object.keys(statusCounts),
          values: Object.values(statusCounts),
          marker: { colors: ['#EA580C', '#1D4ED8', '#16A34A', '#64748B'] },
          textinfo: 'label+value',
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        showlegend: false,
        margin: { t: 12, r: 12, b: 12, l: 12 },
      },
    };
  }, [incidents, textColor]);

  const suspicionTrend = useMemo(() => {
    return {
      data: [
        {
          type: 'bar',
          x: incidents.map((i) => i.id),
          y: incidents.map((i) => i.suspicionScore),
          marker: {
            color: incidents.map((i) =>
              i.suspicionScore >= 70 ? '#DC2626' : i.suspicionScore >= 40 ? '#D97706' : '#0284C7',
            ),
          },
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        xaxis: { gridcolor: gridColor },
        yaxis: { gridcolor: gridColor, range: [0, 105], title: 'Score (0–100)' },
        shapes: [
          { type: 'line', x0: -0.5, x1: incidents.length - 0.5, y0: 70, y1: 70, line: { color: '#DC2626', width: 1, dash: 'dash' } },
          { type: 'line', x0: -0.5, x1: incidents.length - 0.5, y0: 40, y1: 40, line: { color: '#D97706', width: 1, dash: 'dot' } },
        ],
      },
    };
  }, [incidents, textColor, gridColor]);

  const strategyUsage = useMemo(() => {
    const counts: Record<string, number> = { LURE: 0, DELAY: 0, REDIRECT: 0, EXPAND: 0, MODIFY: 0, 'NO ACTION': 0 };
    decisions.forEach((d) => {
      counts[d.strategy] = (counts[d.strategy] || 0) + 1;
    });
    return {
      data: [
        {
          type: 'bar',
          x: Object.keys(counts),
          y: Object.values(counts),
          marker: { color: '#16A34A' },
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        xaxis: { gridcolor: gridColor },
        yaxis: { gridcolor: gridColor, dtick: 1, rangemode: 'tozero' },
      },
    };
  }, [decisions, textColor, gridColor]);

  const decoySeries = useMemo(() => {
    const byRes: Record<string, number> = {};
    telemetry.forEach((t) => {
      const name = t.resourceId.split(' ')[0];
      byRes[name] = (byRes[name] || 0) + 1;
    });
    const keys = Object.keys(byRes);
    return {
      data: [
        {
          type: 'bar',
          orientation: 'h',
          x: keys.length ? keys.map((k) => byRes[k]) : [0],
          y: keys.length ? keys : ['No Telemetry'],
          marker: { color: '#D97706' },
        },
      ],
      layout: {
        font: { color: textColor, size: 11 },
        xaxis: { gridcolor: gridColor, dtick: 1, rangemode: 'tozero' },
        yaxis: { gridcolor: gridColor, automargin: true },
        margin: { t: 16, r: 20, b: 36, l: 96 },
      },
    };
  }, [telemetry, textColor, gridColor]);

  return (
    <div className="space-y-6 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">SOC Overview Dashboard</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            All metrics calculated live from the currently loaded synthetic dataset · Mode: {mode === 'demo' ? 'Demonstration Mode (Synthetic)' : 'Backend Mode (FastAPI)'} · Firestore: {firestoreOnline ? 'Reachable' : 'Offline'} · Python API: {backendStatusText}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate('simulation')}
            className="px-3.5 py-2 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            Run Simulation Demo
          </button>
          <button
            type="button"
            onClick={() => onNavigate('alerts')}
            className="px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 rounded hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            Manage Alerts
          </button>
        </div>
      </div>

      {/* 9 Stat Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 xl:grid-cols-9 gap-3">
        {stats.map((s) => (
          <div
            key={s.label}
            className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-3.5 flex flex-col justify-between"
          >
            <span className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">{s.label}</span>
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-2">
              {s.value}
            </span>
          </div>
        ))}
      </div>

      {/* 6 Interactive Plotly Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Security Activity Over Time</h2>
          <PlotlyChart data={activityOverTime.data} layout={activityOverTime.layout} className="w-full h-56" />
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Alert Severity Distribution</h2>
          <PlotlyChart data={severityDist.data} layout={severityDist.layout} className="w-full h-56" />
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Incident Status Distribution</h2>
          <PlotlyChart data={incidentDist.data} layout={incidentDist.layout} className="w-full h-56" />
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Suspicion Score by Incident (Experimental)</h2>
          <PlotlyChart data={suspicionTrend.data} layout={suspicionTrend.layout} className="w-full h-56" />
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Deception Strategy Usage</h2>
          <PlotlyChart data={strategyUsage.data} layout={strategyUsage.layout} className="w-full h-56" />
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">Simulated Decoy Interactions</h2>
          <PlotlyChart data={decoySeries.data} layout={decoySeries.layout} className="w-full h-56" />
        </div>
      </div>

      {/* Recent Tables */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Incidents</h2>
            <button type="button" onClick={() => onNavigate('investigations')} className="text-xs text-blue-700 dark:text-blue-400 hover:underline">
              View all
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {incidents.slice(0, 5).map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => {
                  onSelectIncident(inc.id);
                  onNavigate('investigations');
                }}
                className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{inc.id}</span>
                  <span className={inc.severityClass === 'Critical' ? 'text-red-600 dark:text-red-400 font-medium' : inc.severityClass === 'High' ? 'text-orange-600 dark:text-orange-400 font-medium' : 'text-amber-600 dark:text-amber-400 font-medium'}>
                    {inc.severityClass} · {inc.status}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 truncate">{inc.title}</p>
              </button>
            ))}
          </div>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Security Alerts</h2>
            <button type="button" onClick={() => onNavigate('alerts')} className="text-xs text-blue-700 dark:text-blue-400 hover:underline">
              View all
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {events.slice(0, 5).map((ev) => (
              <div key={ev.eventId} className="px-4 py-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-900 dark:text-slate-100">{ev.eventId}</span>
                  <span className="text-slate-500 dark:text-slate-400 tabular-nums">{ev.timestamp.slice(11, 19)} UTC · {ev.severity}</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 truncate">{ev.description}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Deception Decisions</h2>
            <button type="button" onClick={() => onNavigate('strategy-monitor')} className="text-xs text-blue-700 dark:text-blue-400 hover:underline">
              View all
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {decisions.slice(0, 5).map((d) => (
              <div key={d.decisionId} className="px-4 py-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{d.decisionId} · {d.strategy}</span>
                  <span className={d.safetyStatus === 'Passed' ? 'text-green-700 dark:text-green-400' : d.safetyStatus === 'Rejected' ? 'text-red-600 dark:text-red-400' : 'text-slate-500'}>
                    Safety: {d.safetyStatus}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 line-clamp-2">{d.explanation}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Data Source & Connection Summary */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md px-5 py-3.5 flex flex-wrap gap-x-8 gap-y-2 text-xs text-slate-600 dark:text-slate-400">
        <span><strong className="text-slate-800 dark:text-slate-200">Data Sources:</strong> Auth Gateway (Sim) · API Gateway (Sim) · Network Firewall (Sim) · ADM Decoy Sensor (Sim)</span>
        <span><strong className="text-slate-800 dark:text-slate-200">Duplicates Flagged:</strong> <span className="font-mono tabular-nums">{events.filter((e) => e.isDuplicate).length}</span></span>
        <span><strong className="text-slate-800 dark:text-slate-200">Mode:</strong> Synthetic Demonstration</span>
      </div>
    </div>
  );
}
