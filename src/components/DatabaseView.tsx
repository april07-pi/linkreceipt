import {Download, Plus, RotateCcw, Search, Trash2, Upload, X} from 'lucide-react';
import {useMemo, useRef, useState} from 'react';
import {formatBytes} from '../lib/signatureDb';
import type {DatabaseMeta, SignatureEntry, SignatureType} from '../types';

interface DatabaseViewProps {
  entries: SignatureEntry[];
  meta: DatabaseMeta;
  onAddEntry: (entry: {type: SignatureType; value: string; label: string; category: string; note?: string}) => void;
  onToggleEntry: (id: string) => void;
  onDeleteEntry: (id: string) => void;
  onExportPack: () => void;
  onImportPackJson: (jsonText: string) => Promise<{addedCount: number; skippedCount: number}>;
  onResetDefaults: () => void;
}

const FILTER_TABS: {id: 'all' | SignatureType; label: string}[] = [
  {id: 'all', label: 'All'},
  {id: 'blocklist', label: 'Blocklist'},
  {id: 'allowlist', label: 'Allowlist'},
  {id: 'brand', label: 'Brands'},
  {id: 'shortener', label: 'Shorteners'},
  {id: 'keyword', label: 'Keywords'},
];

const TYPE_LABELS: Record<SignatureType, string> = {
  blocklist: 'Blocklist',
  allowlist: 'Allowlist',
  brand: 'Brand',
  shortener: 'Shortener',
  keyword: 'Keyword',
};

export function DatabaseView({
  entries,
  meta,
  onAddEntry,
  onToggleEntry,
  onDeleteEntry,
  onExportPack,
  onImportPackJson,
  onResetDefaults,
}: DatabaseViewProps) {
  const [filter, setFilter] = useState<'all' | SignatureType>('all');
  const [query, setQuery] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [showImportPanel, setShowImportPanel] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);

  const [newType, setNewType] = useState<SignatureType>('blocklist');
  const [newValue, setNewValue] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [newCategory, setNewCategory] = useState('Custom');
  const [newNote, setNewNote] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const [importJson, setImportJson] = useState('');
  const [packUrl, setPackUrl] = useState('');
  const [isFetchingUrl, setIsFetchingUrl] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{tone: 'ok' | 'err'; text: string} | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((item) => {
      if (filter !== 'all' && item.type !== filter) return false;
      if (!q) return true;
      return (
        item.value.toLowerCase().includes(q) ||
        item.label.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [entries, filter, query]);

  const handleSubmitNew = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const cleaned = newValue
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '');
    if (!cleaned) {
      setFormError('Enter a domain, shortener, brand name, or keyword.');
      return;
    }
    onAddEntry({
      type: newType,
      value: cleaned,
      label: newLabel.trim() || cleaned,
      category: newCategory.trim() || 'Custom',
      note: newNote.trim() || undefined,
    });
    setNewValue('');
    setNewLabel('');
    setNewNote('');
    setShowAddForm(false);
    setStatusMessage({tone: 'ok', text: `Added "${cleaned}" to your local ${TYPE_LABELS[newType].toLowerCase()}.`});
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const {addedCount, skippedCount} = await onImportPackJson(text);
      setStatusMessage({
        tone: 'ok',
        text: `Imported ${addedCount} new rules (${skippedCount} duplicates skipped).`,
      });
      setShowImportPanel(false);
    } catch (err) {
      setStatusMessage({
        tone: 'err',
        text: err instanceof Error ? err.message : 'Could not read that JSON file.',
      });
    } finally {
      e.target.value = '';
    }
  };

  const handlePasteImport = async () => {
    if (!importJson.trim()) return;
    try {
      const {addedCount, skippedCount} = await onImportPackJson(importJson);
      setStatusMessage({
        tone: 'ok',
        text: `Merged ${addedCount} new rules (${skippedCount} duplicates skipped).`,
      });
      setImportJson('');
      setShowImportPanel(false);
    } catch (err) {
      setStatusMessage({
        tone: 'err',
        text: err instanceof Error ? err.message : 'Invalid JSON pack.',
      });
    }
  };

  const handleFetchPack = async () => {
    if (!packUrl.trim()) return;
    setIsFetchingUrl(true);
    setStatusMessage(null);
    try {
      const res = await fetch(packUrl.trim());
      if (!res.ok) throw new Error(`Server returned HTTP ${res.status}.`);
      const text = await res.text();
      const {addedCount, skippedCount} = await onImportPackJson(text);
      setStatusMessage({
        tone: 'ok',
        text: `Updated from URL: ${addedCount} new rules added (${skippedCount} skipped).`,
      });
      setPackUrl('');
      setShowImportPanel(false);
    } catch {
      setStatusMessage({
        tone: 'err',
        text: 'Could not download pack. Check your connection or import a saved JSON file offline.',
      });
    } finally {
      setIsFetchingUrl(false);
    }
  };

  const lastUpdatedLabel = new Date(meta.lastUpdated).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Signature database
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Compact local rules stored on this device. Works offline and supports tiny JSON updates.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setShowAddForm((prev) => !prev);
              setShowImportPanel(false);
            }}
            className="min-h-[42px] px-4 rounded-xl bg-blue-700 text-white text-sm font-semibold inline-flex items-center gap-1.5 hover:bg-blue-800 transition-colors whitespace-nowrap"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            <span>Add rule</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowImportPanel((prev) => !prev);
              setShowAddForm(false);
            }}
            className="min-h-[42px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-sm font-medium inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Upload className="w-4 h-4" aria-hidden="true" />
            <span>Import pack</span>
          </button>
          <button
            type="button"
            onClick={onExportPack}
            className="min-h-[42px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-sm font-medium inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Download className="w-4 h-4" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Unboxed summary metrics row */}
      <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-4 border-y border-slate-200 dark:border-slate-800">
        <div>
          <dt className="text-xs text-slate-500 dark:text-slate-400">Active rules</dt>
          <dd className="mt-1 text-xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
            {meta.enabledCount}{' '}
            <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
              of {meta.totalCount}
            </span>
          </dd>
        </div>
        <div>
          <dt className="text-xs text-slate-500 dark:text-slate-400">Database size</dt>
          <dd className="mt-1 text-xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
            {formatBytes(meta.sizeBytes)}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-slate-500 dark:text-slate-400">Pack version</dt>
          <dd className="mt-1 text-xl font-bold text-slate-900 dark:text-slate-50 font-mono tabular-nums">
            {meta.version}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-slate-500 dark:text-slate-400">Last updated</dt>
          <dd className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-50 tabular-nums pt-0.5">
            {lastUpdatedLabel}
          </dd>
        </div>
      </dl>

      {statusMessage && (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm ${
            statusMessage.tone === 'ok'
              ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50/70 dark:bg-emerald-950/35 text-emerald-900 dark:text-emerald-200'
              : 'border-red-200 dark:border-red-900 bg-red-50/70 dark:bg-red-950/35 text-red-900 dark:text-red-200'
          }`}
        >
          <span>{statusMessage.text}</span>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            aria-label="Dismiss message"
            className="min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-lg"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Add rule form */}
      {showAddForm && (
        <form
          onSubmit={handleSubmitNew}
          className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Add custom local rule
            </h2>
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 min-h-[36px] px-2"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Rule type</span>
              <select
                value={newType}
                onChange={(e) => setNewType(e.target.value as SignatureType)}
                className="w-full min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm text-slate-900 dark:text-slate-100"
              >
                <option value="blocklist">Blocklist domain</option>
                <option value="allowlist">Allowlist domain</option>
                <option value="keyword">Lure keyword</option>
                <option value="brand">Protected brand</option>
                <option value="shortener">URL shortener</option>
              </select>
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Domain or keyword
              </span>
              <input
                type="text"
                value={newValue}
                onChange={(e) => setNewValue(e.target.value)}
                placeholder={newType === 'keyword' ? 'claim-voucher' : 'bad-example.xyz'}
                className="w-full min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm font-mono text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Label</span>
              <input
                type="text"
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="Short description"
                className="w-full min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Category</span>
              <input
                type="text"
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value)}
                placeholder="SMS Scam"
                className="w-full min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
          </div>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Note (optional) — for brands, enter official domains separated by commas
            </span>
            <input
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder={newType === 'brand' ? 'officialbank.com, mybank.co.za' : 'Reported in local group chat'}
              className="w-full min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm text-slate-900 dark:text-slate-100"
            />
          </label>
          {formError && <p className="text-xs text-red-700 dark:text-red-400">{formError}</p>}
          <div className="flex justify-end">
            <button
              type="submit"
              className="min-h-[44px] px-5 rounded-xl bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 transition-colors"
            >
              Save rule
            </button>
          </div>
        </form>
      )}

      {/* Import pack panel */}
      {showImportPanel && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Update or merge a signature pack
            </h2>
            <button
              type="button"
              onClick={() => setShowImportPanel(false)}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 min-h-[36px] px-2"
            >
              Close
            </button>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileChange}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="min-h-[44px] px-4 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-medium text-slate-800 dark:text-slate-100 inline-flex items-center justify-center gap-2 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Upload className="w-4 h-4" aria-hidden="true" />
              <span>Choose .json file</span>
            </button>
            <div className="flex-1 flex gap-2">
              <input
                type="url"
                value={packUrl}
                onChange={(e) => setPackUrl(e.target.value)}
                placeholder="Or paste HTTPS pack URL (when online)"
                className="flex-1 min-w-0 min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 text-sm text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                disabled={isFetchingUrl || !packUrl.trim()}
                onClick={handleFetchPack}
                className="min-h-[44px] px-4 rounded-xl bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-sm font-semibold disabled:opacity-40 whitespace-nowrap"
              >
                {isFetchingUrl ? 'Loading...' : 'Fetch'}
              </button>
            </div>
          </div>

          <div className="space-y-2 pt-3 border-t border-slate-100 dark:border-slate-800">
            <label htmlFor="json-paste" className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Or paste compact JSON pack directly
            </label>
            <textarea
              id="json-paste"
              rows={3}
              value={importJson}
              onChange={(e) => setImportJson(e.target.value)}
              placeholder='{"format":"linkcheck-signatures-v1","entries":[...]}'
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 resize-none"
            />
            <button
              type="button"
              disabled={!importJson.trim()}
              onClick={handlePasteImport}
              className="min-h-[42px] px-4 rounded-xl bg-blue-700 text-white text-xs font-semibold disabled:opacity-40"
            >
              Merge pasted rules
            </button>
          </div>
        </div>
      )}

      {/* Search + filter tabs */}
      <div className="flex flex-col md:flex-row md:items-center gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search rules..."
            className="w-full min-h-[44px] pl-10 pr-3 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-sm text-slate-900 dark:text-slate-100"
          />
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800/80 rounded-xl overflow-x-auto">
          {FILTER_TABS.map((tab) => {
            const count = tab.id === 'all' ? meta.totalCount : meta.countsByType[tab.id];
            const active = filter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`min-h-[36px] px-3 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors tabular-nums ${
                  active
                    ? 'bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tab.label} ({count})
              </button>
            );
          })}
        </div>
      </div>

      {/* Rules list */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No matching signature rules found.
          </div>
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {filtered.map((entry) => (
              <li
                key={entry.id}
                className="px-4 sm:px-5 py-3.5 flex items-center justify-between gap-3"
              >
                <div className={`min-w-0 flex-1 ${entry.enabled ? '' : 'opacity-50'}`}>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-semibold text-slate-700 dark:text-slate-300">
                      {TYPE_LABELS[entry.type]}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{entry.category}</span>
                    {entry.source !== 'builtin' && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-blue-700 dark:text-blue-400 font-medium">
                          {entry.source === 'user' ? 'Added by you' : 'Imported'}
                        </span>
                      </>
                    )}
                  </div>
                  <p className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {entry.label}
                  </p>
                  <p className="text-xs font-mono text-slate-600 dark:text-slate-400 truncate">
                    {entry.value}
                  </p>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={entry.enabled}
                    aria-label={`${entry.enabled ? 'Disable' : 'Enable'} rule ${entry.label}`}
                    onClick={() => onToggleEntry(entry.id)}
                    className={`min-h-[36px] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                      entry.enabled
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-100 hover:bg-slate-200 dark:hover:bg-slate-700'
                        : 'border border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {entry.enabled ? 'On' : 'Off'}
                  </button>
                  {entry.source !== 'builtin' && (
                    <button
                      type="button"
                      onClick={() => onDeleteEntry(entry.id)}
                      aria-label={`Delete rule ${entry.label}`}
                      className="min-h-[40px] min-w-[40px] inline-flex items-center justify-center rounded-lg text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                    >
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400 pt-1">
        <span>
          Stored locally in {meta.storageEngine === 'indexeddb' ? 'IndexedDB' : 'browser storage'}.
        </span>
        {confirmReset ? (
          <div className="flex items-center gap-2">
            <span className="text-red-700 dark:text-red-400 font-medium">Reset all rules?</span>
            <button
              type="button"
              onClick={() => {
                onResetDefaults();
                setConfirmReset(false);
                setStatusMessage({tone: 'ok', text: 'Restored built-in signature pack.'});
              }}
              className="min-h-[36px] px-3 rounded-lg bg-red-700 text-white font-semibold"
            >
              Confirm
            </button>
            <button
              type="button"
              onClick={() => setConfirmReset(false)}
              className="min-h-[36px] px-3 rounded-lg border border-slate-300 dark:border-slate-700"
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setConfirmReset(true)}
            className="min-h-[36px] inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Restore built-in pack</span>
          </button>
        )}
      </div>
    </div>
  );
}
