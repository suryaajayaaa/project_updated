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

export function isTrustedBackendUrl(baseUrl: string): boolean {
  const clean = baseUrl.trim();
  if (!clean || clean.startsWith('/')) return true;
  try {
    const parsed = new URL(clean);
    const env = (import.meta as { env?: Record<string, unknown> }).env ?? {};
    const configuredBase = typeof env.VITE_API_BASE_URL === 'string' ? env.VITE_API_BASE_URL : undefined;
    if (configuredBase) {
      try {
        const configuredUrl = new URL(configuredBase);
        if (parsed.origin === configuredUrl.origin) return true;
      } catch {
        // ignore invalid env URL
      }
    }
    if (env.DEV === true && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')) {
      return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    }
    return false;
  } catch {
    return false;
  }
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  options?: RequestInit,
  timeoutMs = 8000,
  getToken?: () => Promise<string | null>,
): Promise<ApiResult<T>> {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const url = `${cleanBase}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const token = getToken && isTrustedBackendUrl(baseUrl) ? await getToken() : null;
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
          : typeof payload === 'object' && payload !== null && 'detail' in payload
            ? String((payload as { detail: unknown }).detail)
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
export function createFastApiClient(baseUrl: string, getToken?: () => Promise<string | null>) {
  const call = <T>(path: string, options?: RequestInit, timeoutMs = 8000) =>
    requestJson<T>(baseUrl, path, options, timeoutMs, getToken);

  return {
    getHealth: () => call<{ status: string; version?: string }>('/api/health'),
    getDashboardSummary: () => call<Record<string, unknown>>('/api/dashboard/summary'),
    getEvents: () => call<SecurityEvent[]>('/api/events'),
    createEvent: (event: SecurityEvent) =>
      call<SecurityEvent>('/api/events', {
        method: 'POST',
        body: JSON.stringify(event),
      }),
    uploadEvents: (events: SecurityEvent[]) =>
      call<{ ingested: number }>('/api/events/upload', {
        method: 'POST',
        body: JSON.stringify({ events }),
      }),
    runInvestigation: (eventIds?: string[], correlationWindowMinutes?: number) =>
      call<{
        incidents: unknown[];
        created: string[];
        updated: string[];
        graphs: Record<string, unknown>;
      }>('/api/investigation/run', {
        method: 'POST',
        body: JSON.stringify({
          event_ids: eventIds ?? [],
          ...(correlationWindowMinutes !== undefined
            ? { correlation_window_minutes: correlationWindowMinutes }
            : {}),
        }),
      }),
    getIncidents: () => call<unknown[]>('/api/incidents'),
    getIncidentById: (id: string) =>
      call<Record<string, unknown>>(`/api/incidents/${encodeURIComponent(id)}`),
    getIncidentGraph: (id: string) =>
      call<Record<string, unknown>>(`/api/incidents/${encodeURIComponent(id)}/graph`),
    getIncidentTimeline: (id: string) =>
      call<unknown[]>(`/api/incidents/${encodeURIComponent(id)}/timeline`),
    getDeceptionGraph: () => call<Record<string, unknown>>('/api/deception/graph'),
    evaluateDeception: (incidentId: string) =>
      call<Record<string, unknown>>('/api/deception/evaluate', {
        method: 'POST',
        body: JSON.stringify({ incident_id: incidentId }),
      }),
    executeDeception: (incidentId: string, strategy: DeceptionStrategy, forceUnsafe = false) =>
      call<{ snapshot: unknown; decision: unknown }>('/api/deception/execute', {
        method: 'POST',
        body: JSON.stringify({
          incident_id: incidentId,
          strategy,
          force_unsafe: forceUnsafe,
        }),
      }),
    getDeceptionDecisions: () => call<unknown[]>('/api/deception/decisions'),
    getDeceptionSnapshots: () => call<unknown[]>('/api/deception/snapshots'),
    getTelemetry: () => call<unknown[]>('/api/telemetry'),
    simulateTelemetry: (incidentId: string, resourceId: string) =>
      call<Record<string, unknown>>('/api/telemetry/simulate', {
        method: 'POST',
        body: JSON.stringify({ incident_id: incidentId, resource_id: resourceId }),
      }),
    getReports: () => call<unknown[]>('/api/reports'),
    generateReport: (incidentId: string) =>
      call<Record<string, unknown>>(`/api/reports/${encodeURIComponent(incidentId)}`, {
        method: 'POST',
      }),
    getReport: (incidentId: string) =>
      call<Record<string, unknown>>(`/api/reports/${encodeURIComponent(incidentId)}`),
    getSimulationScenarios: () => call<unknown[]>('/api/simulation/scenarios'),
    runSimulation: (scenarioId: string) =>
      call<Record<string, unknown>>('/api/simulation/run', {
        method: 'POST',
        body: JSON.stringify({ scenario_id: scenarioId }),
      }),
    resetSimulation: () =>
      call<Record<string, unknown>>('/api/simulation/reset', {
        method: 'POST',
      }),
    getAuditLogs: () => call<unknown[]>('/api/audit/logs'),
  };
}
