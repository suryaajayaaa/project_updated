import { useMemo, useState } from 'react';
import { EvidenceOrigin, TimelineItem } from '../types/adm';

interface TimelineViewProps {
  items: TimelineItem[];
}

export function TimelineView({ items }: TimelineViewProps) {
  const [originFilter, setOriginFilter] = useState<'ALL' | EvidenceOrigin>('ALL');
  const [incidentFilter, setIncidentFilter] = useState('ALL');

  const incidentIds = useMemo(
    () => Array.from(new Set(items.map((i) => i.incidentId))).sort(),
    [items],
  );

  const filtered = useMemo(() => {
    return items
      .filter((i) => (originFilter === 'ALL' ? true : i.origin === originFilter))
      .filter((i) => (incidentFilter === 'ALL' ? true : i.incidentId === incidentFilter))
      .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }, [items, originFilter, incidentFilter]);

  return (
    <div className="space-y-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Incident Timeline</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Chronological sequence clearly separating observed synthetic events, inferred conclusions, and simulated decoy telemetry.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <select
            aria-label="Filter timeline by incident"
            value={incidentFilter}
            onChange={(e) => setIncidentFilter(e.target.value)}
            className="text-xs font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            <option value="ALL">All incidents</option>
            {incidentIds.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
          <select
            aria-label="Filter timeline by evidence origin"
            value={originFilter}
            onChange={(e) => setOriginFilter(e.target.value as 'ALL' | EvidenceOrigin)}
            className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-2.5 py-1.5"
          >
            <option value="ALL">All origins</option>
            <option value="Observed Synthetic">Observed Synthetic</option>
            <option value="Inferred Conclusion">Inferred Conclusion</option>
            <option value="Simulated Decoy Telemetry">Simulated Decoy Telemetry</option>
          </select>
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md divide-y divide-slate-200 dark:divide-slate-800">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No timeline entries match the selected filters.</div>
        ) : (
          filtered.map((item) => (
            <div key={item.id} className="p-4 flex flex-col sm:flex-row sm:items-start justify-between gap-2">
              <div className="space-y-1 max-w-3xl">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono tabular-nums text-slate-500">{item.timestamp.replace('T', ' ').slice(0, 19)} UTC</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">{item.incidentId}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-medium text-slate-700 dark:text-slate-300">{item.stage}</span>
                </div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{item.title}</h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">{item.detail}</p>
              </div>
              <span
                className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                  item.origin === 'Observed Synthetic'
                    ? 'text-blue-700 dark:text-blue-400'
                    : item.origin === 'Simulated Decoy Telemetry'
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-slate-600 dark:text-slate-400 italic'
                }`}
              >
                {item.origin}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
