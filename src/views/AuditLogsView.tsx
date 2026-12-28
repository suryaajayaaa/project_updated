import { useMemo, useState } from 'react';
import { AuditLog } from '../types/adm';

interface AuditLogsViewProps {
  logs: AuditLog[];
}

export function AuditLogsView({ logs }: AuditLogsViewProps) {
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((l) => {
      if (statusFilter !== 'ALL' && l.status !== statusFilter) return false;
      if (q && !`${l.logId} ${l.category} ${l.description}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, statusFilter, search]);

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Audit Logs</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Chronological record of event loading, investigations, suspicion evaluations, safety checks, graph transforms, and reports.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            type="text"
            placeholder="Filter logs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-3 py-1.5"
          />
          <select
            aria-label="Filter audit status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            <option value="ALL">All statuses</option>
            <option value="Success">Success</option>
            <option value="Info">Info</option>
            <option value="Warning">Warning</option>
            <option value="Error">Error</option>
          </select>
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-3 py-2.5 font-medium">Log ID</th>
                <th className="px-3 py-2.5 font-medium">Timestamp</th>
                <th className="px-3 py-2.5 font-medium">Category</th>
                <th className="px-3 py-2.5 font-medium">Description</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filtered.map((l) => (
                <tr key={l.logId}>
                  <td className="px-3 py-2.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">{l.logId}</td>
                  <td className="px-3 py-2.5 font-mono tabular-nums text-slate-500 whitespace-nowrap">{l.timestamp.replace('T', ' ').slice(0, 19)}</td>
                  <td className="px-3 py-2.5 font-medium whitespace-nowrap">{l.category}</td>
                  <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300">{l.description}</td>
                  <td className={`px-3 py-2.5 font-medium whitespace-nowrap ${
                    l.status === 'Success' ? 'text-green-700 dark:text-green-400'
                      : l.status === 'Error' ? 'text-red-600 dark:text-red-400'
                        : l.status === 'Warning' ? 'text-amber-600 dark:text-amber-400'
                          : 'text-blue-700 dark:text-blue-400'
                  }`}>
                    {l.status}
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
