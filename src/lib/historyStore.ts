import type {AnalysisResult, HistoryItem} from '../types';

const HISTORY_KEY = 'linkcheck_scan_history_v1';
const MAX_HISTORY_ITEMS = 80;

export function loadHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as HistoryItem[]) : [];
  } catch {
    return [];
  }
}

export function saveHistory(items: HistoryItem[]): void {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY_ITEMS)));
  } catch {
    // Low storage fallback: keep newest 25 items
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 25)));
    } catch {
      // ignore
    }
  }
}

export function addResultToHistory(
  current: HistoryItem[],
  result: AnalysisResult
): HistoryItem[] {
  const newItem: HistoryItem = {
    id: result.id,
    timestamp: result.timestamp,
    hostname: result.anatomy.hostname || result.anatomy.scheme,
    registrableDomain: result.anatomy.registrableDomain || result.anatomy.scheme,
    defangedUrl: result.defangedUrl,
    rawUrl: result.anatomy.extractedUrl,
    verdict: result.verdict,
    score: result.score,
    headline: result.headline,
    topSignalTitle: result.signals[0]?.title || 'Local check completed',
    result,
  };

  // Deduplicate immediate identical re-scan at the top
  const filtered = current.filter(
    (item, idx) => !(idx === 0 && item.defangedUrl === newItem.defangedUrl)
  );
  const next = [newItem, ...filtered].slice(0, MAX_HISTORY_ITEMS);
  saveHistory(next);
  return next;
}

export function exportHistoryCsv(items: HistoryItem[]): string {
  const escape = (val: string) => `"${val.replace(/"/g, '""')}"`;
  const rows = [
    ['Timestamp', 'Verdict', 'Score', 'Domain', 'Defanged Link', 'Top Signal'].join(','),
  ];
  for (const item of items) {
    rows.push(
      [
        escape(new Date(item.timestamp).toISOString()),
        escape(item.verdict),
        String(item.score),
        escape(item.registrableDomain),
        escape(item.defangedUrl),
        escape(item.topSignalTitle),
      ].join(',')
    );
  }
  return rows.join('\n');
}
