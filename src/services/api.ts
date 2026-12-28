import { AppMode, DeceptionStrategy, SecurityEvent } from '../types/adm';

export interface ApiResult<T> {
  ok: boolean;
  data?: T;
  error?: string;
  status?: number;
}

export interface BackendConfig {
  mode: AppMode;
  apiBaseUrl: string;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  options?: RequestInit,
  timeoutMs = 8000,
): Promise<ApiResult<T>> {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const url = `${cleanBase}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(options?.headers ?? {}),
      },
    });
    clearTimeout(timer);

    const contentType = res.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await res.json() : await res.text();

    if (!res.ok) {
      const errorMsg =
        typeof payload === 'object' && payload !== null && 'error' in payload
          ? String((payload as { error: unknown }).error)
          : `Backend returned HTTP ${res.status}`;
      return { ok: false, error: errorMsg, status: res.status };
    }

    return { ok: true, data: payload as T, status: res.status };
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      return { ok: false, error: `Request timed out after ${timeoutMs}ms connecting to ${url}` };
    }
    return {
      ok: false,
      error: `Unable to reach backend at ${url}. Verify the FastAPI service is running and CORS is enabled.`,
    };
  }
}

/**
 * Local Express Server Endpoints (same-origin)
 */
export async function checkLocalServerHealth(): Promise<
  ApiResult<{
    status: string;
    service: string;
    geminiConfigured: boolean;
    paidImageModelEnabled: boolean;
    timestamp: string;
  }>
> {
  return requestJson('', '/api/health', { method: 'GET' }, 5000);
}

export async function requestAiInvestigationReport(payload: {
  incident: unknown;
  events: SecurityEvent[];
  decisions: unknown[];
  telemetry: unknown[];
  graphSummary: unknown;
}): Promise<ApiResult<{ engine: 'gemini-helium'; generatedAt: string; markdownContent: string }>> {
  return requestJson(
    '',
    '/api/ai/report',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    30000,
  );
}

/**
 * Future FastAPI Python Backend Contract (Section 25)
 * Never silently substitutes synthetic data when a backend request fails.
 */
export function createFastApiClient(baseUrl: string) {
  return {
    getHealth: () => requestJson<{ status: string; version?: string }>(baseUrl, '/api/health'),
    getDashboardSummary: () => requestJson<Record<string, unknown>>(baseUrl, '/api/dashboard/summary'),
    getEvents: () => requestJson<SecurityEvent[]>(baseUrl, '/api/events'),
    createEvent: (event: SecurityEvent) =>
      requestJson<SecurityEvent>(baseUrl, '/api/events', {
        method: 'POST',
        body: JSON.stringify(event),
      }),
    uploadEvents: (events: SecurityEvent[]) =>
      requestJson<{ ingested: number }>(baseUrl, '/api/events/upload', {
        method: 'POST',
        body: JSON.stringify({ events }),
      }),
    runInvestigation: (eventIds?: string[], correlationWindowMinutes?: number) =>
      requestJson<{
        incidents: unknown[];
        created: string[];
        updated: string[];
        graphs: Record<string, unknown>;
      }>(baseUrl, '/api/investigation/run', {
        method: 'POST',
        body: JSON.stringify({
          event_ids: eventIds ?? [],
          ...(correlationWindowMinutes !== undefined
            ? { correlation_window_minutes: correlationWindowMinutes }
            : {}),
        }),
      }),
    getIncidents: () => requestJson<unknown[]>(baseUrl, '/api/incidents'),
    getIncidentById: (id: string) =>
      requestJson<Record<string, unknown>>(baseUrl, `/api/incidents/${encodeURIComponent(id)}`),
    getIncidentGraph: (id: string) =>
      requestJson<Record<string, unknown>>(baseUrl, `/api/incidents/${encodeURIComponent(id)}/graph`),
    getIncidentTimeline: (id: string) =>
      requestJson<unknown[]>(baseUrl, `/api/incidents/${encodeURIComponent(id)}/timeline`),
    getDeceptionGraph: () => requestJson<Record<string, unknown>>(baseUrl, '/api/deception/graph'),
    evaluateDeception: (incidentId: string) =>
      requestJson<Record<string, unknown>>(baseUrl, '/api/deception/evaluate', {
        method: 'POST',
        body: JSON.stringify({ incident_id: incidentId }),
      }),
    executeDeception: (incidentId: string, strategy: DeceptionStrategy, forceUnsafe = false) =>
      requestJson<{ snapshot: unknown; decision: unknown }>(baseUrl, '/api/deception/execute', {
        method: 'POST',
        body: JSON.stringify({
          incident_id: incidentId,
          strategy,
          force_unsafe: forceUnsafe,
        }),
      }),
    getDeceptionDecisions: () => requestJson<unknown[]>(baseUrl, '/api/deception/decisions'),
    getDeceptionSnapshots: () => requestJson<unknown[]>(baseUrl, '/api/deception/snapshots'),
    getTelemetry: () => requestJson<unknown[]>(baseUrl, '/api/telemetry'),
    simulateTelemetry: (incidentId: string, resourceId: string) =>
      requestJson<Record<string, unknown>>(baseUrl, '/api/telemetry/simulate', {
        method: 'POST',
        body: JSON.stringify({ incident_id: incidentId, resource_id: resourceId }),
      }),
    getReports: () => requestJson<unknown[]>(baseUrl, '/api/reports'),
    generateReport: (incidentId: string) =>
      requestJson<Record<string, unknown>>(baseUrl, `/api/reports/${encodeURIComponent(incidentId)}`, {
        method: 'POST',
      }),
    getReport: (incidentId: string) =>
      requestJson<Record<string, unknown>>(baseUrl, `/api/reports/${encodeURIComponent(incidentId)}`),
    getSimulationScenarios: () => requestJson<unknown[]>(baseUrl, '/api/simulation/scenarios'),
    runSimulation: (scenarioId: string) =>
      requestJson<Record<string, unknown>>(baseUrl, '/api/simulation/run', {
        method: 'POST',
        body: JSON.stringify({ scenario_id: scenarioId }),
      }),
    resetSimulation: () =>
      requestJson<Record<string, unknown>>(baseUrl, '/api/simulation/reset', {
        method: 'POST',
      }),
    getAuditLogs: () => requestJson<unknown[]>(baseUrl, '/api/audit/logs'),
  };
}
