import {
  AlertTriangle,
  ChevronRight,
  Download,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {useMemo, useState} from 'react';
import type {HistoryItem, Verdict} from '../types';

interface HistoryViewProps {
  items: HistoryItem[];
  onOpenItem: (item: HistoryItem) => void;
  onDeleteItem: (id: string) => void;
  onClearAll: () => void;
  onExportCsv: () => void;
}

const VERDICT_FILTERS: {id: 'all' | Verdict; label: string}[] = [
  {id: 'all', label: 'All'},
  {id: 'high', label: 'High risk'},
  {id: 'suspicious', label: 'Suspicious'},
  {id: 'low', label: 'Low risk'},
];

function VerdictIcon({verdict}: {verdict: Verdict}) {
  if (verdict === 'high') {
    return <ShieldAlert className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0" aria-hidden="true" />;
  }
  if (verdict === 'suspicious') {
    return <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0" aria-hidden="true" />;
  }
  return <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />;
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  const now = new Date();
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) {
    return d.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit'});
  }
  return d.toLocaleDateString(undefined, {month: 'short', day: 'numeric'});
}

export function HistoryView({
  items,
  onOpenItem,
  onDeleteItem,
  onClearAll,
  onExportCsv,
}: HistoryViewProps) {
  const [filter, setFilter] = useState<'all' | Verdict>('all');
  const [query, setQuery] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (filter !== 'all' && item.verdict !== filter) return false;
      if (!q) return true;
      return (
        item.hostname.toLowerCase().includes(q) ||
        item.defangedUrl.toLowerCase().includes(q) ||
        item.topSignalTitle.toLowerCase().includes(q)
      );
    });
  }, [items, filter, query]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Scan history
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Saved privately on this phone (capped at 80 entries to keep storage light).
          </p>
        </div>

        {items.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onExportCsv}
              className="min-h-[42px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-sm font-medium inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              <span>Export CSV</span>
            </button>
            {confirmClear ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    onClearAll();
                    setConfirmClear(false);
                  }}
                  className="min-h-[42px] px-3.5 rounded-xl bg-red-700 text-white text-sm font-semibold whitespace-nowrap"
                >
                  Clear all
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(false)}
                  className="min-h-[42px] px-3 rounded-xl border border-slate-300 dark:border-slate-700 text-sm"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="min-h-[42px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 text-sm font-medium inline-flex items-center gap-1.5 hover:text-red-700 dark:hover:text-red-400 whitespace-nowrap"
              >
                <Trash2 className="w-4 h-4" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>
        )}
      </div>

      {items.length > 0 && (
        <div className="flex flex-col sm:flex-row sm:items-center gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by domain or reason..."
              className="w-full min-h-[44px] pl-10 pr-3 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-sm text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800/80 rounded-xl overflow-x-auto">
            {VERDICT_FILTERS.map((tab) => {
              const active = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`min-h-[36px] px-3 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-50 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>
      )}

      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        {items.length === 0 ? (
          <div className="p-10 text-center">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              No scans saved yet
            </h2>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Every link you check will appear here so you can review it later without using data.
            </p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No history entries match your filter.
          </div>
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {filtered.map((item) => (
              <li key={item.id} className="flex items-center gap-2 pr-2 sm:pr-3">
                <button
                  type="button"
                  onClick={() => onOpenItem(item)}
                  className="flex-1 min-w-0 px-4 sm:px-5 py-3.5 min-h-[64px] flex items-center gap-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors"
                >
                  <VerdictIcon verdict={item.verdict} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline justify-between gap-2">
                      <p className="text-sm font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {item.hostname}
                      </p>
                      <span className="text-xs font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-300 shrink-0">
                        {item.score}/100
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {formatTime(item.timestamp)} · {item.topSignalTitle}
                    </p>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onDeleteItem(item.id)}
                  aria-label={`Remove ${item.hostname} from history`}
                  className="min-h-[44px] min-w-[44px] inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 shrink-0 transition-colors"
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
