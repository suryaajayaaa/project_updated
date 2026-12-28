import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { ThreatIndicator } from '../types/adm';

interface ThreatIntelViewProps {
  indicators: ThreatIndicator[];
}

export function ThreatIntelView({ indicators }: ThreatIntelViewProps) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [selected, setSelected] = useState<ThreatIndicator | null>(indicators[0] ?? null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return indicators.filter((ind) => {
      if (typeFilter !== 'ALL' && ind.type !== typeFilter) return false;
      if (q && !`${ind.value} ${ind.type} ${ind.classification} ${ind.source}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [indicators, search, typeFilter]);

  return (
    <div className="space-y-5 pb-8">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Threat Intelligence</h1>
        <p className="text-xs text-amber-700 dark:text-amber-400 mt-1">
          Demonstration intelligence only — sample indicators (RFC 5737 IPs, .invalid domains, stub hashes) are not externally verified.
        </p>
      </div>

      <div className="flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search indicator, source, classification..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded"
          />
        </div>
        <select
          aria-label="Filter indicator type"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 rounded px-3 py-2"
        >
          <option value="ALL">All indicator types</option>
          {['IP Address', 'Domain', 'URL', 'File Hash', 'User Account', 'Device'].map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-2.5 font-medium">Indicator Value</th>
                  <th className="px-3 py-2.5 font-medium">Type</th>
                  <th className="px-3 py-2.5 font-medium">Classification</th>
                  <th className="px-3 py-2.5 font-medium">Incidents</th>
                  <th className="px-3 py-2.5 font-medium">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filtered.map((ind) => (
                  <tr
                    key={ind.id}
                    onClick={() => setSelected(ind)}
                    className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                      selected?.id === ind.id ? 'bg-blue-50/70 dark:bg-blue-950/30' : ''
                    }`}
                  >
                    <td className="px-3 py-2.5 font-mono text-slate-900 dark:text-slate-100 max-w-xs truncate">{ind.value}</td>
                    <td className="px-3 py-2.5 whitespace-nowrap">{ind.type}</td>
                    <td className="px-3 py-2.5 font-medium whitespace-nowrap">{ind.classification}</td>
                    <td className="px-3 py-2.5 font-mono whitespace-nowrap">{ind.associatedIncidents.join(', ')}</td>
                    <td className="px-3 py-2.5 text-slate-500 whitespace-nowrap">{ind.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <aside className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 border-b border-slate-200 dark:border-slate-800 pb-2">
            Indicator Details
          </h2>
          {selected ? (
            <>
              <p className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">{selected.value}</p>
              <dl className="grid grid-cols-2 gap-y-2">
                <dt className="text-slate-500">Type</dt><dd>{selected.type}</dd>
                <dt className="text-slate-500">Classification</dt><dd className="font-medium">{selected.classification}</dd>
                <dt className="text-slate-500">Incidents</dt><dd className="font-mono">{selected.associatedIncidents.join(', ')}</dd>
                <dt className="text-slate-500">Source</dt><dd>{selected.source}</dd>
              </dl>
              <p className="text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">{selected.supportingEvidence}</p>
              <p className="text-[11px] text-amber-700 dark:text-amber-400">{selected.demoLabel}</p>
            </>
          ) : (
            <p className="text-slate-500">Select an indicator to inspect provenance.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
