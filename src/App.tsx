import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Clock,
  FileText,
  FlaskConical,
  GitBranch,
  GitCompare,
  Home,
  LayoutDashboard,
  ListChecks,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  SearchCode,
  Settings,
  ShieldAlert,
  Sun,
  X,
} from 'lucide-react';
import {
  AppSettings,
  AuditLog,
  DeceptionDecision,
  DeceptionStrategy,
  DecoyTelemetry,
  GraphANodeType,
  GraphData,
  GraphSnapshot,
  Incident,
  IncidentStatus,
  InvestigationReport,
  NavSection,
  SecurityEvent,
  SimulationScenario,
  TimelineItem,
} from './types/adm';
import {
  INITIAL_AUDIT_LOGS,
  INITIAL_BASELINE_SNAPSHOT,
  INITIAL_DECISIONS,
  INITIAL_EVENTS,
  INITIAL_GRAPH_A_BY_INCIDENT,
  INITIAL_GRAPH_B_SNAPSHOT_LURE,
  INITIAL_INCIDENTS,
  INITIAL_TELEMETRY,
  INITIAL_THREAT_INTEL,
} from './data/mockDataset';
import {
  applyStrategyToGraphB,
  buildGraphAFromEvents,
  buildOfflineTemplateReport,
  computeConfidence,
  computeSeverity,
  computeSuspicionFactors,
} from './lib/admEngine';
import { checkLocalServerHealth, createFastApiClient } from './services/api';
import { useAuth } from './context/AuthContext';
import {
  deleteReportRecord,
  loadSavedAuditLogs,
  loadSavedIncidents,
  loadSavedReports,
  loadUserPreferences,
  saveAuditLogRecord,
  saveDecisionRecord,
  saveIncidentRecord,
  saveReportRecord,
  saveUserPreferences,
} from './lib/firestoreService';

import { HomeView } from './views/HomeView';
import { OverviewView } from './views/OverviewView';
import { AlertsView } from './views/AlertsView';
import { InvestigationView } from './views/InvestigationView';
import { GraphAView } from './views/GraphAView';
import { DeceptionMeshView } from './views/DeceptionMeshView';
import { StrategyMonitorView } from './views/StrategyMonitorView';
import { GraphComparisonView } from './views/GraphComparisonView';
import { TimelineView } from './views/TimelineView';
import { TelemetryView } from './views/TelemetryView';
import { ThreatIntelView } from './views/ThreatIntelView';
import { ReportsView } from './views/ReportsView';
import { SimulationLabView } from './views/SimulationLabView';
import { AuditLogsView } from './views/AuditLogsView';
import { SettingsView } from './views/SettingsView';

const NAV_ITEMS: { id: NavSection; label: string; icon: typeof Home }[] = [
  { id: 'home', label: 'Home', icon: Home },
  { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
  { id: 'alerts', label: 'Security Alerts', icon: AlertTriangle },
  { id: 'investigations', label: 'Incident Investigation', icon: SearchCode },
  { id: 'graph-a', label: 'Investigation Graph', icon: GitBranch },
  { id: 'deception-mesh', label: 'Adaptive Deception Mesh', icon: Network },
  { id: 'strategy-monitor', label: 'Strategy Monitor', icon: Activity },
  { id: 'graph-comparison', label: 'Graph Comparison', icon: GitCompare },
  { id: 'timeline', label: 'Incident Timeline', icon: Clock },
  { id: 'telemetry', label: 'Decoy Telemetry', icon: Radio },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: ShieldAlert },
  { id: 'reports', label: 'Investigation Reports', icon: FileText },
  { id: 'simulation', label: 'Simulation Lab', icon: FlaskConical },
  { id: 'audit-logs', label: 'Audit Logs', icon: ListChecks },
  { id: 'settings', label: 'Settings and About', icon: Settings },
];

const DEFAULT_SETTINGS: AppSettings = {
  theme: 'light',
  mode: 'demo',
  apiBaseUrl: (import.meta.env.VITE_API_BASE_URL as string | undefined) || 'http://127.0.0.1:8000',
  correlationWindowMinutes: 30,
  suspicionMonitorMax: 39,
  suspicionInvestigateMax: 69,
  maxDecoyNodes: 40,
  maxFeedbackLoops: 5,
};

function readInitialTheme(): 'light' | 'dark' {
  try {
    const saved = localStorage.getItem('adm_theme');
    return saved === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

export default function App() {
  const { user, authReady, firestoreOnline, authError, signIn, signOut } = useAuth();

  const [activeSection, setActiveSection] = useState<NavSection>('home');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const [settings, setSettings] = useState<AppSettings>(() => ({
    ...DEFAULT_SETTINGS,
    theme: readInitialTheme(),
  }));
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [backendStatus, setBackendStatus] = useState<{
    connected: boolean;
    error: string | null;
    version?: string;
  }>({ connected: false, error: null });

  const [events, setEvents] = useState<SecurityEvent[]>(INITIAL_EVENTS);
  const [incidents, setIncidents] = useState<Incident[]>(INITIAL_INCIDENTS);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(INITIAL_INCIDENTS[0].id);
  const [graphsAByIncident, setGraphsAByIncident] = useState<Record<string, GraphData<GraphANodeType>>>(INITIAL_GRAPH_A_BY_INCIDENT);
  const [snapshots, setSnapshots] = useState<GraphSnapshot[]>([
    INITIAL_BASELINE_SNAPSHOT,
    INITIAL_GRAPH_B_SNAPSHOT_LURE,
  ]);
  const [decisions, setDecisions] = useState<DeceptionDecision[]>(INITIAL_DECISIONS);
  const [telemetry, setTelemetry] = useState<DecoyTelemetry[]>(INITIAL_TELEMETRY);
  const buildInitialDemoReports = (): InvestigationReport[] => {
    const inc = INITIAL_INCIDENTS[0];
    return [
      {
        reportId: 'RPT-SEED-001',
        incidentId: inc.id,
        title: `${inc.id} — Offline Template Report`,
        engine: 'offline-template',
        createdAt: '2026-12-28T04:26:00Z',
        summary: `${inc.severityClass} (${inc.severityScore}/100) · Suspicion ${inc.suspicionScore}/100 · Strategy ${inc.selectedStrategy}`,
        markdownContent: buildOfflineTemplateReport(inc, INITIAL_EVENTS, INITIAL_DECISIONS, INITIAL_TELEMETRY),
      },
    ];
  };
  const [reports, setReports] = useState<InvestigationReport[]>(buildInitialDemoReports);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>(INITIAL_AUDIT_LOGS);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500);
  };

  // Sync Tailwind dark mode class
  useEffect(() => {
    document.documentElement.classList.toggle('dark', settings.theme === 'dark');
    try {
      localStorage.setItem('adm_theme', settings.theme);
    } catch {
      // ignore storage errors
    }
  }, [settings.theme]);

  // Check local server health once at boot
  useEffect(() => {
    checkLocalServerHealth().then((res) => {
      if (res.ok && res.data) {
        setGeminiConfigured(Boolean(res.data.geminiConfigured));
      }
    });
  }, []);

  const getAuthToken = async () => (user ? await user.getIdToken() : null);

  const syncFromBackend = async (baseUrl: string) => {
    const client = createFastApiClient(baseUrl, getAuthToken);
    const health = await client.getHealth();
    if (!health.ok || !health.data) {
      setBackendStatus({
        connected: false,
        error: health.error || 'FastAPI backend unreachable.',
      });
      setEvents([]);
      setIncidents([]);
      setGraphsAByIncident({});
      setReports([]);
      setDecisions([]);
      setTelemetry([]);
      setAuditLogs([]);
      setSnapshots([]);
      return false;
    }

    setBackendStatus({
      connected: true,
      error: null,
      version: health.data.version,
    });

    const [evRes, incRes, audRes, decRes, snapRes, telRes, rptRes] = await Promise.all([
      client.getEvents(),
      client.getIncidents(),
      client.getAuditLogs(),
      client.getDeceptionDecisions(),
      client.getDeceptionSnapshots(),
      client.getTelemetry(),
      client.getReports(),
    ]);

    if (evRes.ok && Array.isArray(evRes.data)) {
      setEvents(evRes.data);
    }
    if (incRes.ok && Array.isArray(incRes.data)) {
      const backendIncidents = incRes.data as Incident[];
      setIncidents(backendIncidents);
      if (backendIncidents.length > 0) {
        setSelectedIncidentId((cur) =>
          backendIncidents.some((i) => i.id === cur) ? cur : backendIncidents[0].id,
        );
        const graphEntries = await Promise.all(
          backendIncidents.map(async (inc) => {
            const gRes = await client.getIncidentGraph(inc.id);
            return gRes.ok && gRes.data
              ? ([inc.id, gRes.data as unknown as GraphData<GraphANodeType>] as const)
              : null;
          }),
        );
        const nextGraphs: Record<string, GraphData<GraphANodeType>> = {};
        graphEntries.forEach((entry) => {
          if (entry) nextGraphs[entry[0]] = entry[1];
        });
        setGraphsAByIncident(nextGraphs);
      } else {
        setGraphsAByIncident({});
      }
    }
    if (audRes.ok && Array.isArray(audRes.data)) {
      setAuditLogs(audRes.data as AuditLog[]);
    }
    if (decRes.ok && Array.isArray(decRes.data)) {
      setDecisions(decRes.data as DeceptionDecision[]);
    }
    if (snapRes.ok && Array.isArray(snapRes.data) && snapRes.data.length > 0) {
      setSnapshots(snapRes.data as GraphSnapshot[]);
    }
    if (telRes.ok && Array.isArray(telRes.data)) {
      setTelemetry(telRes.data as DecoyTelemetry[]);
    }
    if (rptRes.ok && Array.isArray(rptRes.data)) {
      setReports(rptRes.data as InvestigationReport[]);
    }
    return true;
  };

  // Sync when switching between Demo Mode and Backend Mode
  useEffect(() => {
    if (settings.mode === 'backend') {
      syncFromBackend(settings.apiBaseUrl);
    } else {
      setBackendStatus({ connected: false, error: null });
      setEvents(INITIAL_EVENTS);
      setIncidents(INITIAL_INCIDENTS);
      setGraphsAByIncident(INITIAL_GRAPH_A_BY_INCIDENT);
      setAuditLogs(INITIAL_AUDIT_LOGS);
      setSnapshots([INITIAL_BASELINE_SNAPSHOT, INITIAL_GRAPH_B_SNAPSHOT_LURE]);
      setDecisions(INITIAL_DECISIONS);
      setTelemetry(INITIAL_TELEMETRY);
      setReports(buildInitialDemoReports());
      setSelectedIncidentId(INITIAL_INCIDENTS[0].id);
    }
  }, [settings.mode, settings.apiBaseUrl]);

  // Load persisted user workspace data from Firestore once auth resolves
  useEffect(() => {
    if (!authReady || !user || !user.emailVerified) return;
    const uid = user.uid;

    loadUserPreferences(uid)
      .then((prefs) => {
        if (prefs) setSettings(prefs);
      })
      .catch((err) => console.error('Failed loading preferences:', err));

    if (settings.mode === 'backend') return;

    loadSavedIncidents(uid)
      .then((savedList) => {
        if (savedList.length === 0) return;
        setIncidents((prev) =>
          prev.map((inc) => {
            const match = savedList.find((s) => s.incidentId === inc.id);
            return match
              ? {
                  ...inc,
                  status: match.status,
                  analystNotes: match.analystNotes,
                  selectedStrategy: match.selectedStrategy,
                }
              : inc;
          }),
        );
      })
      .catch((err) => console.error('Failed loading incidents:', err));

    loadSavedReports(uid)
      .then((savedReports) => {
        if (savedReports.length === 0) return;
        setReports((prev) => {
          const existingIds = new Set(savedReports.map((r) => r.reportId));
          return [
            ...savedReports.map((r) => ({
              ...r,
              createdAt: r.createdAt || new Date().toISOString(),
            })),
            ...prev.filter((p) => !existingIds.has(p.reportId)),
          ];
        });
      })
      .catch((err) => console.error('Failed loading reports:', err));

    loadSavedAuditLogs(uid)
      .then((savedLogs) => {
        if (savedLogs.length === 0) return;
        setAuditLogs((prev) => {
          const ids = new Set(savedLogs.map((l) => l.logId));
          return [
            ...savedLogs.map((l) => ({
              logId: l.logId,
              category: l.category,
              description: l.description,
              status: l.status,
              timestamp: l.createdAt || new Date().toISOString(),
            })),
            ...prev.filter((p) => !ids.has(p.logId)),
          ];
        });
      })
      .catch((err) => console.error('Failed loading audit logs:', err));
  }, [authReady, user]);

  const recordAudit = (category: string, description: string, status: AuditLog['status'] = 'Info') => {
    const newLog: AuditLog = {
      logId: `AUD-${Date.now().toString().slice(-6)}`,
      timestamp: new Date().toISOString(),
      category,
      description,
      status,
    };
    setAuditLogs((prev) => [newLog, ...prev]);
    if (user?.emailVerified) {
      saveAuditLogRecord(user.uid, {
        logId: newLog.logId,
        category: newLog.category,
        description: newLog.description,
        status: newLog.status,
      }).catch((err) => console.error('Audit sync error:', err));
    }
  };

  const timelineItems: TimelineItem[] = useMemo(() => {
    const items: TimelineItem[] = [];
    events.forEach((ev) => {
      if (!ev.incidentId) return;
      items.push({
        id: `tl-ev-${ev.eventId}`,
        incidentId: ev.incidentId,
        timestamp: ev.timestamp,
        stage: 'Event / Alert',
        title: `${ev.eventId}: ${ev.eventType.replace(/_/g, ' ')}`,
        detail: ev.description,
        origin: ev.evidenceOrigin,
        severity: ev.severity,
      });
    });
    decisions.forEach((d) => {
      items.push({
        id: `tl-dec-${d.decisionId}`,
        incidentId: d.incidentId,
        timestamp: d.timestamp,
        stage: 'Deception Decision',
        title: `${d.strategy} (${d.safetyStatus})`,
        detail: d.explanation,
        origin: 'Inferred Conclusion',
      });
    });
    telemetry.forEach((t) => {
      items.push({
        id: `tl-tel-${t.telemetryId}`,
        incidentId: t.incidentId,
        timestamp: t.timestamp,
        stage: 'Decoy Telemetry',
        title: `${t.interactionType} on ${t.resourceId}`,
        detail: t.detail,
        origin: 'Simulated Decoy Telemetry',
      });
    });
    return items;
  }, [events, decisions, telemetry]);

  const handleAddEvents = async (newEvents: SecurityEvent[], sourceLabel: string) => {
    if (settings.mode === 'backend') {
      const client = createFastApiClient(settings.apiBaseUrl, getAuthToken);
      const res = await client.uploadEvents(newEvents);
      if (!res.ok) {
        setBackendStatus({ connected: false, error: res.error || 'Backend upload failed.' });
        notify(`Backend error: ${res.error || 'Unable to ingest events.'}`);
        return;
      }
      await syncFromBackend(settings.apiBaseUrl);
      notify(`Backend ingested ${res.data?.ingested ?? newEvents.length} event(s) from ${sourceLabel}.`);
      return;
    }

    const existingIds = new Set(events.map((e) => e.eventId));
    const merged = newEvents.map((e) => ({
      ...e,
      isDuplicate: existingIds.has(e.eventId),
    }));
    setEvents((prev) => [...merged, ...prev]);
    recordAudit('Ingestion', `Ingested ${newEvents.length} event(s) from ${sourceLabel}.`, 'Success');
    notify(`Added ${newEvents.length} event(s) from ${sourceLabel}.`);
  };

  const handleLoadSampleDataset = () => {
    setEvents(INITIAL_EVENTS);
    setIncidents(INITIAL_INCIDENTS);
    setGraphsAByIncident(INITIAL_GRAPH_A_BY_INCIDENT);
    setSnapshots([INITIAL_BASELINE_SNAPSHOT, INITIAL_GRAPH_B_SNAPSHOT_LURE]);
    setDecisions(INITIAL_DECISIONS);
    setTelemetry(INITIAL_TELEMETRY);
    setSelectedIncidentId(INITIAL_INCIDENTS[0].id);
    recordAudit('Environment', 'Reset workspace to baseline synthetic demonstration dataset.', 'Info');
    notify('Sample synthetic dataset loaded.');
  };

  const handleRunInvestigation = async (incidentId: string) => {
    if (settings.mode === 'backend') {
      const client = createFastApiClient(settings.apiBaseUrl, getAuthToken);
      const res = await client.runInvestigation(undefined, settings.correlationWindowMinutes);
      if (!res.ok || !res.data) {
        setBackendStatus({ connected: false, error: res.error || 'Backend investigation failed.' });
        notify(`Backend error: ${res.error || 'Unable to run investigation.'}`);
        return;
      }
      const backendIncidents = (res.data.incidents ?? []) as Incident[];
      const backendGraphs = (res.data.graphs ?? {}) as Record<string, GraphData<GraphANodeType>>;
      setIncidents(backendIncidents);
      setGraphsAByIncident(backendGraphs);
      if (backendIncidents.length > 0 && !backendIncidents.some((i) => i.id === selectedIncidentId)) {
        setSelectedIncidentId(backendIncidents[0].id);
      }
      const audRes = await client.getAuditLogs();
      if (audRes.ok && Array.isArray(audRes.data)) {
        setAuditLogs(audRes.data as AuditLog[]);
      }
      notify(
        `Python backend correlated ${backendIncidents.length} incident(s) (created: ${res.data.created?.length ?? 0}, updated: ${res.data.updated?.length ?? 0}).`,
      );
      return;
    }

    const target = incidents.find((i) => i.id === incidentId);
    if (!target) return;
    const relatedEvents = events.filter((e) => target.alertIds.includes(e.eventId) || e.incidentId === incidentId);
    const sev = computeSeverity(relatedEvents);
    const factors = computeSuspicionFactors(relatedEvents);
    const susp = Math.min(100, factors.filter((f) => f.triggered).reduce((acc, f) => acc + f.weight, 0));
    const conf = computeConfidence(relatedEvents);
    const updated: Incident = {
      ...target,
      severityScore: sev.score,
      severityClass: sev.label,
      suspicionFactors: factors,
      suspicionScore: susp,
      evidenceConfidence: conf.level,
      confidenceReason: conf.reason,
      updatedAt: new Date().toISOString(),
    };
    setIncidents((prev) => prev.map((i) => (i.id === incidentId ? updated : i)));
    setGraphsAByIncident((prev) => ({
      ...prev,
      [incidentId]: buildGraphAFromEvents(updated, relatedEvents),
    }));
    recordAudit('Investigation', `Re-evaluated ${incidentId}: Severity ${sev.label} (${sev.score}), Suspicion ${susp}/100, Confidence ${conf.level}.`, 'Success');
    notify(`Investigation updated for ${incidentId}.`);
  };

  const handleUpdateIncidentStatus = (incidentId: string, status: IncidentStatus) => {
    const inc = incidents.find((i) => i.id === incidentId);
    if (!inc) return;
    const updated = { ...inc, status, updatedAt: new Date().toISOString() };
    setIncidents((prev) => prev.map((i) => (i.id === incidentId ? updated : i)));
    if (user?.emailVerified) {
      saveIncidentRecord(user.uid, {
        incidentId: updated.id,
        title: updated.title,
        status: updated.status,
        severityScore: updated.severityScore,
        severityClass: updated.severityClass,
        suspicionScore: updated.suspicionScore,
        evidenceConfidence: updated.evidenceConfidence,
        selectedStrategy: updated.selectedStrategy,
        analystNotes: updated.analystNotes,
      }).catch((err) => {
        console.error(err);
        notify('Status saved locally; Firestore rejected update (check terminal Closed state rule).');
      });
    }
    recordAudit('Incident Status', `Updated ${incidentId} status to ${status}.`, 'Info');
    notify(`${incidentId} status set to ${status}.`);
  };

  const handleSaveNotes = (incidentId: string, notes: string) => {
    const inc = incidents.find((i) => i.id === incidentId);
    if (!inc) return;
    const updated = { ...inc, analystNotes: notes, updatedAt: new Date().toISOString() };
    setIncidents((prev) => prev.map((i) => (i.id === incidentId ? updated : i)));
    if (user?.emailVerified) {
      saveIncidentRecord(user.uid, {
        incidentId: updated.id,
        title: updated.title,
        status: updated.status,
        severityScore: updated.severityScore,
        severityClass: updated.severityClass,
        suspicionScore: updated.suspicionScore,
        evidenceConfidence: updated.evidenceConfidence,
        selectedStrategy: updated.selectedStrategy,
        analystNotes: updated.analystNotes,
      })
        .then(() => notify('Analyst notes synced to Firestore.'))
        .catch(() => notify('Notes saved locally; Firestore sync failed.'));
    } else {
      notify('Analyst notes saved locally. Sign in with Google to persist in Firestore.');
    }
    recordAudit('Investigation', `Updated analyst notes on ${incidentId}.`, 'Info');
  };

  const handleExecuteStrategy = async (strategy: DeceptionStrategy, forceUnsafe = false) => {
    if (settings.mode === 'backend') {
      const client = createFastApiClient(settings.apiBaseUrl, getAuthToken);
      const res = await client.executeDeception(selectedIncidentId, strategy, forceUnsafe);
      if (!res.ok || !res.data) {
        setBackendStatus({ connected: false, error: res.error || 'Backend deception execution failed.' });
        notify(`Backend error: ${res.error || 'Unable to execute deception strategy.'}`);
        return;
      }
      const snapshot = res.data.snapshot as GraphSnapshot;
      const decision = res.data.decision as DeceptionDecision;
      setSnapshots((prev) => [...prev, snapshot]);
      setDecisions((prev) => [decision, ...prev]);
      if (decision.executionStatus === 'Simulated') {
        setIncidents((prev) =>
          prev.map((i) =>
            i.id === selectedIncidentId
              ? { ...i, selectedStrategy: decision.strategy, updatedAt: decision.timestamp }
              : i,
          ),
        );
      }
      const audRes = await client.getAuditLogs();
      if (audRes.ok && Array.isArray(audRes.data)) {
        setAuditLogs(audRes.data as AuditLog[]);
      }
      notify(
        decision.safetyStatus === 'Rejected'
          ? `Backend safety gate blocked ${strategy}.`
          : `Backend simulated ${decision.strategy} (${snapshot.snapshotId}).`,
      );
      return;
    }

    const currentSnap = snapshots[snapshots.length - 1] ?? INITIAL_BASELINE_SNAPSHOT;
    const { snapshot, decision } = applyStrategyToGraphB(
      currentSnap.graph,
      strategy,
      selectedIncidentId,
      snapshots.length + 1,
      settings.maxDecoyNodes,
      forceUnsafe,
    );

    setSnapshots((prev) => [...prev, snapshot]);
    setDecisions((prev) => [decision, ...prev]);
    setIncidents((prev) =>
      prev.map((i) => (i.id === selectedIncidentId ? { ...i, selectedStrategy: decision.strategy, updatedAt: new Date().toISOString() } : i)),
    );
    if (user?.emailVerified) {
      saveDecisionRecord(user.uid, {
        decisionId: decision.decisionId,
        incidentId: decision.incidentId,
        strategy: decision.strategy,
        suspicionScore: decision.suspicionScore,
        safetyStatus: decision.safetyStatus,
        explanation: decision.explanation,
        executionStatus: decision.executionStatus,
      }).catch((err) => console.error('Decision sync failed:', err));
    }

    recordAudit(
      decision.safetyStatus === 'Rejected' ? 'Safety Validation' : 'Graph Transformation',
      `${decision.strategy} on ${selectedIncidentId} — Safety: ${decision.safetyStatus}, Execution: ${decision.executionStatus}.`,
      decision.safetyStatus === 'Rejected' ? 'Warning' : 'Success',
    );
    notify(
      decision.safetyStatus === 'Rejected'
        ? 'Safety gate blocked unsafe transformation.'
        : `Simulated ${decision.strategy} recorded as ${snapshot.snapshotId}.`,
    );
  };

  const handleSimulateTelemetry = async (incidentId: string, resourceId: string) => {
    if (settings.mode === 'backend') {
      const client = createFastApiClient(settings.apiBaseUrl, getAuthToken);
      const res = await client.simulateTelemetry(incidentId, resourceId);
      if (!res.ok || !res.data) {
        notify(`Backend telemetry error: ${res.error || 'Unable to simulate telemetry.'}`);
        return;
      }
      await syncFromBackend(settings.apiBaseUrl);
      const tel = res.data.telemetry as DecoyTelemetry | undefined;
      notify(`Backend simulated decoy telemetry ${tel?.telemetryId ?? ''} merged into Graph A.`);
      return;
    }

    const inc = incidents.find((i) => i.id === incidentId) ?? incidents[0];
    if (!inc) return;
    const now = new Date().toISOString();
    const telId = `TEL-${Date.now().toString().slice(-4)}`;
    const evtId = `EVT-SIM-${Date.now().toString().slice(-3)}`;

    const newTelemetry: DecoyTelemetry = {
      telemetryId: telId,
      incidentId: inc.id,
      resourceId,
      sessionId: inc.relatedSessions[0] || 'SES-SIM',
      interactionType: 'Simulated Read / Watermark Access',
      associatedStrategy: inc.selectedStrategy,
      timestamp: now,
      evidenceOrigin: 'Simulated Decoy Telemetry',
      feedbackStatus: 'Merged into Graph A',
      detail: `Simulated interaction on ${resourceId} generated synthetic feedback event ${evtId} in Graph A.`,
    };

    const newEvt: SecurityEvent = {
      eventId: evtId,
      timestamp: now,
      sourceIp: inc.relatedIps[0] || '198.51.100.74',
      destinationIp: '10.99.2.15',
      userId: inc.affectedUsers[0] || 'u_sim',
      deviceId: inc.affectedDevices[0] || 'DEV-SIM',
      sessionId: newTelemetry.sessionId,
      eventType: 'decoy_interaction',
      severity: 'Critical',
      description: `Simulated decoy telemetry (${telId}) on ${resourceId}.`,
      sourceSystem: 'ADM Decoy Sensor (Simulated)',
      evidenceOrigin: 'Simulated Decoy Telemetry',
      incidentId: inc.id,
    };

    setTelemetry((prev) => [newTelemetry, ...prev]);
    setEvents((prev) => [newEvt, ...prev]);

    const related = [newEvt, ...events.filter((e) => inc.alertIds.includes(e.eventId) || e.incidentId === inc.id)];
    const updatedInc: Incident = {
      ...inc,
      alertIds: [...inc.alertIds, evtId],
      suspicionScore: Math.min(100, inc.suspicionScore + 25),
      updatedAt: now,
    };
    setIncidents((prev) => prev.map((i) => (i.id === inc.id ? updatedInc : i)));
    setGraphsAByIncident((prev) => ({
      ...prev,
      [inc.id]: buildGraphAFromEvents(updatedInc, related),
    }));

    recordAudit('Decoy Telemetry', `Simulated ${telId} merged back into Graph A for ${inc.id}.`, 'Info');
    notify(`Simulated decoy telemetry ${telId} fed back into Graph A.`);
  };

  const handleSaveReport = (report: InvestigationReport) => {
    setReports((prev) => [report, ...prev]);
    if (user?.emailVerified) {
      saveReportRecord(user.uid, {
        reportId: report.reportId,
        incidentId: report.incidentId,
        title: report.title,
        engine: report.engine,
        summary: report.summary,
        markdownContent: report.markdownContent,
      }).catch((err) => console.error('Report sync failed:', err));
    }
    recordAudit('Report Generation', `Generated ${report.engine} report ${report.reportId} for ${report.incidentId}.`, 'Success');
  };

  const handleDeleteReport = (reportId: string) => {
    setReports((prev) => prev.filter((r) => r.reportId !== reportId));
    if (user?.emailVerified) {
      deleteReportRecord(user.uid, reportId).catch((err) => console.error('Delete report error:', err));
    }
    recordAudit('Report Generation', `Removed report ${reportId}.`, 'Info');
  };

  const handleSavePreferences = (next: AppSettings) => {
    setSettings(next);
    if (user?.emailVerified) {
      saveUserPreferences(user.uid, next)
        .then(() => notify('Preferences saved to Firestore.'))
        .catch(() => notify('Preferences saved locally; Firestore sync failed.'));
    } else {
      notify('Preferences applied locally. Sign in with Google to sync across sessions.');
    }
    recordAudit('Settings', `Updated preferences (theme: ${next.theme}, mode: ${next.mode}).`, 'Info');
  };

  const handleScenarioStep = async (scenario: SimulationScenario, action: string) => {
    if (settings.mode === 'backend') {
      const client = createFastApiClient(settings.apiBaseUrl, getAuthToken);
      if (action === 'load') {
        const res = await client.runSimulation(scenario.id);
        if (!res.ok) {
          notify(`Backend simulation error: ${res.error || 'Failed to run scenario.'}`);
          return;
        }
        await syncFromBackend(settings.apiBaseUrl);
        notify(`Backend ran simulation scenario "${scenario.name}".`);
      } else if (action === 'report') {
        const res = await client.generateReport(selectedIncidentId);
        if (res.ok && res.data) {
          const rpt = res.data as unknown as InvestigationReport;
          setReports((prev) => [rpt, ...prev.filter((p) => p.reportId !== rpt.reportId)]);
          notify(`Backend generated report ${rpt.reportId}.`);
        } else if (!res.ok) {
          notify(`Backend report error: ${res.error || 'Failed to generate report.'}`);
        }
      }
      return;
    }

    if (action === 'load') {
      handleAddEvents(scenario.events, `Scenario: ${scenario.name}`);
    } else if (action === 'investigate' || action === 'graphA' || action === 'suspicion') {
      handleRunInvestigation(selectedIncidentId);
    } else if (action === 'transform') {
      handleExecuteStrategy(scenario.expectedOutcome, Boolean(scenario.forceUnsafe));
    } else if (action === 'telemetry' && scenario.simulatedDecoyResource) {
      handleSimulateTelemetry(selectedIncidentId, scenario.simulatedDecoyResource);
    } else if (action === 'report') {
      const inc = incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0];
      if (inc) {
        const md = buildOfflineTemplateReport(inc, events, decisions, telemetry);
        handleSaveReport({
          reportId: `RPT-SIM-${Date.now().toString().slice(-4)}`,
          incidentId: inc.id,
          title: `${inc.id} — Simulation Report (${scenario.name})`,
          engine: 'offline-template',
          createdAt: new Date().toISOString(),
          summary: `Demo report for ${scenario.name}`,
          markdownContent: md,
        });
      }
    }
  };

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeSection)?.label || 'Home';
  const latestSnapshot = snapshots[snapshots.length - 1] ?? INITIAL_BASELINE_SNAPSHOT;
  const latestDecisionForSelected = decisions.find((d) => d.incidentId === selectedIncidentId) ?? decisions[0];

  const handleNavClick = (section: NavSection) => {
    setActiveSection(section);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Desktop Collapsible Navy Sidebar */}
      <aside
        className={`hidden md:flex flex-col bg-slate-900 text-slate-200 border-r border-slate-800 shrink-0 transition-[width] duration-200 ${
          sidebarCollapsed ? 'w-16' : 'w-64'
        }`}
      >
        <div className="h-14 flex items-center justify-between px-4 border-b border-slate-800">
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => handleNavClick('home')}
              className="text-sm font-semibold tracking-tight text-white whitespace-nowrap truncate"
            >
              Adaptive Deception Mesh
            </button>
          )}
          <button
            type="button"
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => setSidebarCollapsed((c) => !c)}
            className="p-1.5 text-slate-400 hover:text-white rounded"
          >
            {sidebarCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => handleNavClick(item.id)}
                className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-xs font-medium rounded transition-colors ${
                  active
                    ? 'bg-blue-700 text-white'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!sidebarCollapsed && <span className="truncate whitespace-nowrap">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        {!sidebarCollapsed && (
          <div className="px-4 py-3 border-t border-slate-800 text-[11px] text-slate-400">
            HORIZON 2.0 · PS #07
            <span className="block text-slate-500">
              {settings.mode === 'demo'
                ? 'Demo Mode · Synthetic Data'
                : backendStatus.connected
                  ? 'Backend Mode · FastAPI Connected'
                  : 'Backend Mode · Disconnected'}
            </span>
          </div>
        )}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div className="w-72 bg-slate-900 text-slate-200 flex flex-col border-r border-slate-800">
            <div className="h-14 flex items-center justify-between px-4 border-b border-slate-800">
              <span className="text-sm font-semibold text-white">Adaptive Deception Mesh</span>
              <button type="button" aria-label="Close navigation" onClick={() => setMobileMenuOpen(false)} className="p-1.5 text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-0.5">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavClick(item.id)}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-xs font-medium rounded ${
                      active ? 'bg-blue-700 text-white' : 'text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
          <button
            type="button"
            aria-label="Dismiss menu backdrop"
            className="flex-1 bg-black/40"
            onClick={() => setMobileMenuOpen(false)}
          />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-4 lg:px-6 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="md:hidden p-1.5 text-slate-600 dark:text-slate-300"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <BarChart3 className="w-4 h-4 text-slate-400 shrink-0 hidden sm:block" />
              <span className="font-medium text-slate-900 dark:text-slate-100 truncate">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span
              className={`hidden sm:inline-flex items-center px-2.5 py-1 text-[11px] font-medium rounded border ${
                settings.mode === 'demo'
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                  : backendStatus.connected
                    ? 'bg-green-50 dark:bg-green-950/50 text-green-700 dark:text-green-300 border-green-300 dark:border-green-800'
                    : 'bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 border-red-300 dark:border-red-800'
              }`}
            >
              {settings.mode === 'demo'
                ? 'Demo Mode'
                : backendStatus.connected
                  ? 'Backend Mode · Connected'
                  : 'Backend Mode · Disconnected'}
            </span>
            <button
              type="button"
              aria-label="Toggle color theme"
              onClick={() => setSettings((s) => ({ ...s, theme: s.theme === 'dark' ? 'light' : 'dark' }))}
              className="p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded"
            >
              {settings.theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {user ? (
              <div className="flex items-center gap-2">
                <span className="hidden sm:inline text-xs text-slate-600 dark:text-slate-300 max-w-[160px] truncate">
                  {user.displayName || user.email}
                </span>
                <button
                  type="button"
                  onClick={signOut}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign out
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={signIn}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
              >
                <LogIn className="w-3.5 h-3.5" />
                Sign in with Google
              </button>
            )}
          </div>
        </header>

        {authError && (
          <div className="px-6 py-2 bg-red-50 dark:bg-red-950/50 border-b border-red-200 dark:border-red-900 text-xs text-red-700 dark:text-red-300">
            Authentication error: {authError}
          </div>
        )}

        {settings.mode === 'backend' && !backendStatus.connected && (
          <div className="px-6 py-2 bg-amber-50 dark:bg-amber-950/50 border-b border-amber-200 dark:border-amber-900 text-xs text-amber-800 dark:text-amber-300 flex items-center justify-between gap-3">
            <span>
              Backend Mode is active, but the FastAPI service at <code className="font-mono">{settings.apiBaseUrl}</code> is unreachable.
              {backendStatus.error ? ` (${backendStatus.error})` : ''} Synthetic browser data is not substituted.
            </span>
            <button
              type="button"
              onClick={() => syncFromBackend(settings.apiBaseUrl)}
              className="px-2.5 py-1 text-[11px] font-medium bg-amber-200/70 dark:bg-amber-900/60 rounded hover:bg-amber-300/70 shrink-0"
            >
              Retry Connection
            </button>
          </div>
        )}

        {toast && (
          <div className="fixed bottom-4 right-4 z-40 px-4 py-2.5 text-xs font-medium bg-slate-900 text-white border border-slate-700 rounded shadow-lg">
            {toast}
          </div>
        )}

        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          {activeSection === 'home' && <HomeView onNavigate={handleNavClick} />}
          {activeSection === 'overview' && (
            <OverviewView
              events={events}
              incidents={incidents}
              decisions={decisions}
              telemetry={telemetry}
              darkMode={settings.theme === 'dark'}
              mode={settings.mode}
              firestoreOnline={firestoreOnline}
              backendStatusText={
                settings.mode === 'demo'
                  ? 'Disconnected (Demo Mode)'
                  : backendStatus.connected
                    ? `Connected (FastAPI v${backendStatus.version || '0.2.0'})`
                    : 'Disconnected (FastAPI Unreachable)'
              }
              onNavigate={handleNavClick}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activeSection === 'alerts' && (
            <AlertsView
              events={events}
              onAddEvents={handleAddEvents}
              onLoadSampleDataset={handleLoadSampleDataset}
            />
          )}
          {activeSection === 'investigations' && (
            <InvestigationView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              events={events}
              onSelectIncident={setSelectedIncidentId}
              onRunInvestigation={handleRunInvestigation}
              onUpdateStatus={handleUpdateIncidentStatus}
              onSaveNotes={handleSaveNotes}
              onNavigate={handleNavClick}
              isSignedIn={Boolean(user)}
            />
          )}
          {activeSection === 'graph-a' && (
            <GraphAView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              graphsByIncident={graphsAByIncident}
              darkMode={settings.theme === 'dark'}
            />
          )}
          {activeSection === 'deception-mesh' && (
            <DeceptionMeshView
              currentSnapshot={latestSnapshot}
              latestDecision={latestDecisionForSelected}
              selectedIncidentId={selectedIncidentId}
              darkMode={settings.theme === 'dark'}
              monitorMax={settings.suspicionMonitorMax}
              investigateMax={settings.suspicionInvestigateMax}
              onExecuteStrategy={handleExecuteStrategy}
              onNavigate={handleNavClick}
            />
          )}
          {activeSection === 'strategy-monitor' && (
            <StrategyMonitorView decisions={decisions} onNavigate={handleNavClick} />
          )}
          {activeSection === 'graph-comparison' && (
            <GraphComparisonView snapshots={snapshots} darkMode={settings.theme === 'dark'} />
          )}
          {activeSection === 'timeline' && <TimelineView items={timelineItems} />}
          {activeSection === 'telemetry' && (
            <TelemetryView
              telemetry={telemetry}
              selectedIncidentId={selectedIncidentId}
              onSimulateTelemetry={handleSimulateTelemetry}
              onSelectIncident={setSelectedIncidentId}
              onNavigate={handleNavClick}
            />
          )}
          {activeSection === 'threat-intel' && <ThreatIntelView indicators={INITIAL_THREAT_INTEL} />}
          {activeSection === 'reports' && (
            <ReportsView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              events={events}
              decisions={decisions}
              telemetry={telemetry}
              reports={reports}
              geminiConfigured={geminiConfigured}
              onSaveReport={handleSaveReport}
              onDeleteReport={handleDeleteReport}
            />
          )}
          {activeSection === 'simulation' && (
            <SimulationLabView
              onRunScenarioStep={handleScenarioStep}
              onResetSimulation={handleLoadSampleDataset}
            />
          )}
          {activeSection === 'audit-logs' && <AuditLogsView logs={auditLogs} />}
          {activeSection === 'settings' && (
            <SettingsView
              settings={settings}
              geminiConfigured={geminiConfigured}
              firestoreOnline={firestoreOnline}
              isSignedIn={Boolean(user)}
              userEmail={user?.email}
              onUpdateSettings={setSettings}
              onSavePreferences={handleSavePreferences}
            />
          )}
        </main>
      </div>
    </div>
  );
}
