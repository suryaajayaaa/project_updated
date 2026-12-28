import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { ArrowUpDown, Download, RotateCcw, Search, Upload } from 'lucide-react';
import { EventType, SecurityEvent, SeverityLevel } from '../types/adm';
import { exportEventsToCsv } from '../lib/admEngine';

interface AlertsViewProps {
  events: SecurityEvent[];
  onAddEvents: (newEvents: SecurityEvent[], sourceLabel: string) => void;
  onLoadSampleDataset: () => void;
}

const VALID_SEVERITIES: SeverityLevel[] = ['Low', 'Medium', 'High', 'Critical'];
const VALID_TYPES: EventType[] = [
  'authentication_activity',
  'failed_login',
  'unfamiliar_login',
  'network_activity',
  'application_activity',
  'abnormal_api_access',
  'suspicious_resource_access',
  'decoy_interaction',
];

export function AlertsView({ events, onAddEvents, onLoadSampleDataset }: AlertsViewProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [dateFilter, setDateFilter] = useState('');
  const [sortField, setSortField] = useState<'timestamp' | 'severity' | 'eventId'>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [uploadStatus, setUploadStatus] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const pageSize = 8;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = events.filter((e) => {
      if (severityFilter !== 'ALL' && e.severity !== severityFilter) return false;
      if (typeFilter !== 'ALL' && e.eventType !== typeFilter) return false;
      if (dateFilter && !e.timestamp.startsWith(dateFilter)) return false;
      if (q) {
        const hay = `${e.eventId} ${e.sourceIp} ${e.destinationIp} ${e.userId} ${e.deviceId} ${e.sessionId} ${e.description} ${e.sourceSystem}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sevRank: Record<SeverityLevel, number> = { Low: 1, Medium: 2, High: 3, Critical: 4 };
    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'severity') cmp = sevRank[a.severity] - sevRank[b.severity];
      else if (sortField === 'eventId') cmp = a.eventId.localeCompare(b.eventId);
      else cmp = a.timestamp.localeCompare(b.timestamp);
      return sortAsc ? cmp : -cmp;
    });

    return list;
  }, [events, search, severityFilter, typeFilter, dateFilter, sortField, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = filtered.slice((page - 1) * pageSize, page * pageSize);

  const toggleSort = (field: 'timestamp' | 'severity' | 'eventId') => {
    if (sortField === field) setSortAsc((p) => !p);
    else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const handleExportCsv = () => {
    const csv = exportEventsToCsv(filtered);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'adm-security-events.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadStatus(null);
    if (file.size > 1_000_000) {
      setUploadStatus({ type: 'err', text: 'File exceeds 1 MB maximum upload size.' });
      e.target.value = '';
      return;
    }

    try {
      const text = await file.text();
      let parsed: SecurityEvent[] = [];

      if (file.name.toLowerCase().endsWith('.json')) {
        const raw = JSON.parse(text);
        if (!Array.isArray(raw)) throw new Error('JSON file must contain an array of security event objects.');
        parsed = raw.slice(0, 200).map((item, idx) => {
          const obj = item as Record<string, unknown>;
          const sev = String(obj.severity ?? 'Low') as SeverityLevel;
          const et = String(obj.eventType ?? 'network_activity') as EventType;
          return {
            eventId: String(obj.eventId ?? `UP-${Date.now().toString().slice(-4)}-${idx}`).slice(0, 40),
            timestamp: String(obj.timestamp ?? new Date().toISOString()).slice(0, 40),
            sourceIp: String(obj.sourceIp ?? '0.0.0.0').slice(0, 45),
            destinationIp: String(obj.destinationIp ?? '10.10.0.1').slice(0, 45),
            userId: String(obj.userId ?? 'unknown').slice(0, 64),
            deviceId: String(obj.deviceId ?? 'DEV-UNKNOWN').slice(0, 64),
            sessionId: String(obj.sessionId ?? 'SES-UPLOAD').slice(0, 64),
            eventType: VALID_TYPES.includes(et) ? et : 'network_activity',
            severity: VALID_SEVERITIES.includes(sev) ? sev : 'Low',
            description: String(obj.description ?? 'Uploaded synthetic security event').slice(0, 300),
            sourceSystem: String(obj.sourceSystem ?? 'JSON Upload').slice(0, 80),
            evidenceOrigin: 'Observed Synthetic',
          };
        });
      } else if (file.name.toLowerCase().endsWith('.csv')) {
        const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
        if (lines.length < 2) throw new Error('CSV must include a header row and at least one data row.');
        const headers = lines[0].split(',').map((h) => h.trim().replace(/^"|"$/g, ''));
        parsed = lines.slice(1, 201).map((line, idx) => {
          const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
          const row: Record<string, string> = {};
          headers.forEach((h, i) => {
            row[h] = cols[i] ?? '';
          });
          const sev = (row.severity || 'Low') as SeverityLevel;
          const et = (row.eventType || 'network_activity') as EventType;
          return {
            eventId: (row.eventId || `CSV-${Date.now().toString().slice(-4)}-${idx}`).slice(0, 40),
            timestamp: (row.timestamp || new Date().toISOString()).slice(0, 40),
            sourceIp: (row.sourceIp || '0.0.0.0').slice(0, 45),
            destinationIp: (row.destinationIp || '10.10.0.1').slice(0, 45),
            userId: (row.userId || 'unknown').slice(0, 64),
            deviceId: (row.deviceId || 'DEV-UNKNOWN').slice(0, 64),
            sessionId: (row.sessionId || 'SES-CSV').slice(0, 64),
            eventType: VALID_TYPES.includes(et) ? et : 'network_activity',
            severity: VALID_SEVERITIES.includes(sev) ? sev : 'Low',
            description: (row.description || 'Uploaded CSV security event').slice(0, 300),
            sourceSystem: (row.sourceSystem || 'CSV Upload').slice(0, 80),
            evidenceOrigin: 'Observed Synthetic',
          };
        });
      } else {
        throw new Error('Only .json and .csv files are supported.');
      }

      if (parsed.length === 0) throw new Error('No valid events found in file.');
      onAddEvents(parsed, file.name);
      setUploadStatus({ type: 'ok', text: `Validated and ingested ${parsed.length} event(s) from ${file.name}.` });
      setPage(1);
    } catch (err) {
      setUploadStatus({ type: 'err', text: err instanceof Error ? err.message : 'Failed to parse uploaded file.' });
    } finally {
      e.target.value = '';
    }
  };

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Security Alerts &amp; Events</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 tabular-nums">
            Showing {filtered.length} of {events.length} synthetic events · {events.filter((e) => e.isDuplicate).length} duplicate(s) flagged
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.csv"
            className="hidden"
            onChange={handleFileUpload}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <Upload className="w-3.5 h-3.5" />
            Upload JSON / CSV
          </button>
          <button
            type="button"
            onClick={onLoadSampleDataset}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Load Sample Dataset
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-700 text-white rounded hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {uploadStatus && (
        <div
          className={`px-4 py-2.5 text-xs rounded border ${
            uploadStatus.type === 'ok'
              ? 'border-green-200 bg-green-50 text-green-800 dark:border-green-900 dark:bg-green-950/50 dark:text-green-300'
              : 'border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300'
          }`}
        >
          {uploadStatus.text}
        </div>
      )}

      {/* Filters */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search ID, IP, user, description..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="w-full pl-9 pr-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
          />
        </div>
        <select
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
        >
          <option value="ALL">All severities</option>
          {VALID_SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select
          aria-label="Filter by event type"
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
        >
          <option value="ALL">All event types</option>
          {VALID_TYPES.map((t) => (
            <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>
          ))}
        </select>
        <input
          type="date"
          aria-label="Filter by date"
          value={dateFilter}
          onChange={(e) => {
            setDateFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
        />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className={`${selectedEvent ? 'xl:col-span-8' : 'xl:col-span-12'} border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    <button type="button" onClick={() => toggleSort('eventId')} className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white">
                      Event ID <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    <button type="button" onClick={() => toggleSort('timestamp')} className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white">
                      Timestamp <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">Source IP</th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">Dest IP</th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">User / Device</th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">Event Type</th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    <button type="button" onClick={() => toggleSort('severity')} className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white">
                      Severity <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {paged.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                      No security events match your current filters.
                    </td>
                  </tr>
                ) : (
                  paged.map((ev) => (
                    <tr
                      key={ev.eventId}
                      onClick={() => setSelectedEvent(ev)}
                      className={`cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                        selectedEvent?.eventId === ev.eventId ? 'bg-blue-50/70 dark:bg-blue-950/30' : ''
                      }`}
                    >
                      <td className="px-3 py-2.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {ev.eventId}
                        {ev.isDuplicate && <span className="ml-1.5 text-[10px] text-amber-600 dark:text-amber-400">(dup)</span>}
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ev.timestamp.replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">{ev.sourceIp}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">{ev.destinationIp}</td>
                      <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        <span className="font-mono">{ev.userId}</span> · <span className="text-slate-500">{ev.deviceId}</span>
                      </td>
                      <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">{ev.eventType.replace(/_/g, ' ')}</td>
                      <td
                        className={`px-3 py-2.5 font-medium whitespace-nowrap ${
                          ev.severity === 'Critical'
                            ? 'text-red-600 dark:text-red-400'
                            : ev.severity === 'High'
                              ? 'text-orange-600 dark:text-orange-400'
                              : ev.severity === 'Medium'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-sky-600 dark:text-sky-400'
                        }`}
                      >
                        {ev.severity}
                      </td>
                      <td className="px-3 py-2.5 text-slate-500 dark:text-slate-400 whitespace-nowrap">{ev.evidenceOrigin}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
            <span className="tabular-nums">Page {page} of {totalPages}</span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>

        {selectedEvent && (
          <aside className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-2">
              <h2 className="text-sm font-semibold font-mono text-slate-900 dark:text-slate-100">{selectedEvent.eventId}</h2>
              <button type="button" onClick={() => setSelectedEvent(null)} className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200">
                Close
              </button>
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">{selectedEvent.description}</p>
            <dl className="grid grid-cols-2 gap-y-2 gap-x-3 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
              <dt className="text-slate-500">Timestamp</dt><dd className="font-mono text-slate-800 dark:text-slate-200 truncate">{selectedEvent.timestamp}</dd>
              <dt className="text-slate-500">Source IP</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedEvent.sourceIp}</dd>
              <dt className="text-slate-500">Destination IP</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedEvent.destinationIp}</dd>
              <dt className="text-slate-500">User ID</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedEvent.userId}</dd>
              <dt className="text-slate-500">Device ID</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedEvent.deviceId}</dd>
              <dt className="text-slate-500">Session ID</dt><dd className="font-mono text-slate-800 dark:text-slate-200">{selectedEvent.sessionId}</dd>
              <dt className="text-slate-500">Source System</dt><dd className="text-slate-800 dark:text-slate-200">{selectedEvent.sourceSystem}</dd>
              <dt className="text-slate-500">Evidence Origin</dt><dd className="text-slate-800 dark:text-slate-200">{selectedEvent.evidenceOrigin}</dd>
              <dt className="text-slate-500">Incident</dt><dd className="font-mono text-blue-700 dark:text-blue-400">{selectedEvent.incidentId || 'Unassigned'}</dd>
            </dl>
          </aside>
        )}
      </div>
    </div>
  );
}
