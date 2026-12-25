import {
  BookOpen,
  Database,
  History,
  Moon,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {DatabaseView} from './components/DatabaseView';
import {GuideView} from './components/GuideView';
import {HistoryView} from './components/HistoryView';
import {OfflineBanner} from './components/OfflineBanner';
import {PWAInstallButton} from './components/PWAInstallButton';
import {ScannerView} from './components/ScannerView';
import {usePWAInstall} from './hooks/usePWAInstall';
import {
  addResultToHistory,
  exportHistoryCsv,
  loadHistory,
  saveHistory,
} from './lib/historyStore';
import {analyzeUrl} from './lib/phishingEngine';
import {
  computeDatabaseMeta,
  exportSignaturePack,
  formatBytes,
  loadSignatures,
  parseAndMergeSignaturePack,
  persistSignatures,
  resetSignaturesToDefault,
} from './lib/signatureDb';
import type {
  ActiveTab,
  AnalysisResult,
  HistoryItem,
  SignatureEntry,
  SignatureType,
} from './types';

const NAV_ITEMS: {id: ActiveTab; label: string; Icon: typeof ShieldCheck}[] = [
  {id: 'scanner', label: 'Scanner', Icon: ShieldCheck},
  {id: 'database', label: 'Database', Icon: Database},
  {id: 'history', label: 'History', Icon: History},
  {id: 'guide', label: 'Guide', Icon: BookOpen},
];

const THEME_STORAGE_KEY = 'linkcheck_theme';

function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], {type: mimeType});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [signatures, setSignatures] = useState<SignatureEntry[]>([]);
  const [storageEngine, setStorageEngine] = useState<'indexeddb' | 'localstorage'>('indexeddb');
  const [dbReady, setDbReady] = useState(false);

  const [input, setInput] = useState('');
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [sharedNotice, setSharedNotice] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>(() => loadHistory());

  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    if (typeof document !== 'undefined' && document.documentElement.classList.contains('dark')) {
      return 'dark';
    }
    return 'light';
  });

  const {isInstallable, isInstalled, isIOS} = usePWAInstall();
  const hasHandledInitialShare = useRef(false);

  useEffect(() => {
    let active = true;
    loadSignatures().then(({entries, engine}) => {
      if (!active) return;
      setSignatures(entries);
      setStorageEngine(engine);
      setDbReady(true);
    });
    return () => {
      active = false;
    };
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      document.documentElement.classList.toggle('dark', next === 'dark');
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const runAnalysis = useCallback(
    (overrideText?: string, sigOverride?: SignatureEntry[]) => {
      const target = (overrideText ?? input).trim();
      if (!target) return;
      const activeSigs = sigOverride ?? signatures;
      const analysis = analyzeUrl(target, activeSigs);
      setResult(analysis);
      setHistory((prev) => addResultToHistory(prev, analysis));
    },
    [input, signatures]
  );

  // Handle Web Share Target launch (?url=..., ?text=..., ?title=...) and shortcuts (?tab=...)
  useEffect(() => {
    if (!dbReady || hasHandledInitialShare.current) return;
    hasHandledInitialShare.current = true;

    const params = new URLSearchParams(window.location.search);
    const tabParam = params.get('tab');
    if (
      tabParam === 'scanner' ||
      tabParam === 'database' ||
      tabParam === 'history' ||
      tabParam === 'guide'
    ) {
      setActiveTab(tabParam);
    }

    const sharedUrl = params.get('url') || '';
    const sharedText = params.get('text') || '';
    const sharedTitle = params.get('title') || '';
    const combined = [sharedUrl, sharedText, sharedTitle].filter(Boolean).join(' ').trim();

    if (combined) {
      setActiveTab('scanner');
      setInput(combined);
      const analysis = analyzeUrl(combined, signatures);
      setResult(analysis);
      setHistory((prev) => addResultToHistory(prev, analysis));
      setSharedNotice(
        sharedTitle
          ? `Received "${sharedTitle}" from your device share menu.`
          : 'Received automatically from your device share menu.'
      );
      window.history.replaceState({}, document.title, window.location.pathname);
    }
  }, [dbReady, signatures]);

  const dbMeta = useMemo(
    () => computeDatabaseMeta(signatures, storageEngine),
    [signatures, storageEngine]
  );

  const hasDomainRule = useCallback(
    (domain: string): SignatureType | null => {
      const target = domain.toLowerCase();
      for (const s of signatures) {
        if (!s.enabled) continue;
        if (s.type === 'blocklist' && s.value.toLowerCase() === target) return 'blocklist';
        if (s.type === 'allowlist' && s.value.toLowerCase() === target) return 'allowlist';
      }
      return null;
    },
    [signatures]
  );

  const handleAddEntry = useCallback(
    async (entryInput: {
      type: SignatureType;
      value: string;
      label: string;
      category: string;
      note?: string;
    }) => {
      const newEntry: SignatureEntry = {
        id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        type: entryInput.type,
        value: entryInput.value.toLowerCase().trim(),
        label: entryInput.label.trim() || entryInput.value.trim(),
        category: entryInput.category.trim() || 'Custom',
        source: 'user',
        enabled: true,
        addedAt: Date.now(),
        note: entryInput.note,
      };
      const updated = [newEntry, ...signatures];
      setSignatures(updated);
      const engine = await persistSignatures(updated);
      setStorageEngine(engine);
      return updated;
    },
    [signatures]
  );

  const handleQuickAddRule = useCallback(
    async (type: SignatureType, value: string, label: string) => {
      // Remove conflicting opposite rule for same domain if present
      const clean = value.toLowerCase().trim();
      const deduped = signatures.filter(
        (s) => !((s.type === 'blocklist' || s.type === 'allowlist') && s.value.toLowerCase() === clean)
      );
      const newEntry: SignatureEntry = {
        id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        type,
        value: clean,
        label,
        category: 'User Rule',
        source: 'user',
        enabled: true,
        addedAt: Date.now(),
      };
      const updated = [newEntry, ...deduped];
      setSignatures(updated);
      const engine = await persistSignatures(updated);
      setStorageEngine(engine);

      // Re-run current scan immediately so verdict reflects the new rule
      if (input.trim()) {
        const refreshed = analyzeUrl(input, updated);
        setResult(refreshed);
        setHistory((prev) => addResultToHistory(prev, refreshed));
      }
    },
    [input, signatures]
  );

  const handleToggleEntry = useCallback(
    async (id: string) => {
      const updated = signatures.map((e) => (e.id === id ? {...e, enabled: !e.enabled} : e));
      setSignatures(updated);
      const engine = await persistSignatures(updated);
      setStorageEngine(engine);
    },
    [signatures]
  );

  const handleDeleteEntry = useCallback(
    async (id: string) => {
      const updated = signatures.filter((e) => e.id !== id);
      setSignatures(updated);
      const engine = await persistSignatures(updated);
      setStorageEngine(engine);
    },
    [signatures]
  );

  const handleExportPack = useCallback(() => {
    const pack = exportSignaturePack(signatures);
    triggerFileDownload(
      `linkcheck-signatures-${pack.version}.json`,
      JSON.stringify(pack, null, 2),
      'application/json'
    );
  }, [signatures]);

  const handleImportPackJson = useCallback(
    async (jsonText: string) => {
      const {merged, addedCount, skippedCount} = parseAndMergeSignaturePack(jsonText, signatures);
      setSignatures(merged);
      const engine = await persistSignatures(merged);
      setStorageEngine(engine);
      return {addedCount, skippedCount};
    },
    [signatures]
  );

  const handleResetDefaults = useCallback(async () => {
    const {entries, engine} = await resetSignaturesToDefault();
    setSignatures(entries);
    setStorageEngine(engine);
  }, []);

  const handleOpenHistoryItem = useCallback((item: HistoryItem) => {
    setInput(item.rawUrl);
    setResult(item.result);
    setSharedNotice(null);
    setActiveTab('scanner');
    window.scrollTo({top: 0, behavior: 'smooth'});
  }, []);

  const handleDeleteHistoryItem = useCallback((id: string) => {
    setHistory((prev) => {
      const next = prev.filter((item) => item.id !== id);
      saveHistory(next);
      return next;
    });
  }, []);

  const handleClearHistory = useCallback(() => {
    setHistory([]);
    saveHistory([]);
  }, []);

  const handleExportHistoryCsv = useCallback(() => {
    const csv = exportHistoryCsv(history);
    triggerFileDownload('linkcheck-history-defanged.csv', csv, 'text/csv;charset=utf-8');
  }, [history]);

  const handleSimulateShare = useCallback(() => {
    const sampleSharedText =
      'SA Post Office: Final notice for parcel ZA9921. Settle R25 duty at hxxps://sars-refund-portal[.]xyz/pay-now';
    setActiveTab('scanner');
    setInput(sampleSharedText);
    const analysis = analyzeUrl(sampleSharedText, signatures);
    setResult(analysis);
    setHistory((prev) => addResultToHistory(prev, analysis));
    setSharedNotice('Simulated an Android Share menu payload from a messaging app.');
    window.scrollTo({top: 0, behavior: 'smooth'});
  }, [signatures]);

  const showInstallInHeader = !isInstalled && (isInstallable || isIOS);

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Compact sticky header (48px mobile / 60px desktop — strictly 3 zones) */}
      <header className="sticky top-0 z-30 h-12 lg:h-15 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm border-b border-slate-200 dark:border-slate-800 pt-safe">
        <div className="max-w-6xl mx-auto h-full px-4 sm:px-6 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line Brand Wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('scanner')}
            className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0"
          >
            LinkCheck
          </button>

          {/* Zone 2: Desktop Navigation Links */}
          <nav
            aria-label="Primary"
            className="hidden lg:flex items-center gap-7 text-sm font-medium"
          >
            {NAV_ITEMS.map(({id, label}) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className={`py-1.5 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'border-blue-700 dark:border-blue-400 text-slate-900 dark:text-slate-50'
                      : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="flex items-center shrink-0">
            {showInstallInHeader ? (
              <PWAInstallButton compact label="Install app" />
            ) : (
              <button
                type="button"
                onClick={toggleTheme}
                aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
                className="min-h-[38px] px-3 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                {theme === 'dark' ? (
                  <>
                    <Sun className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Light</span>
                  </>
                ) : (
                  <>
                    <Moon className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Dark</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>
      </header>

      <OfflineBanner />

      {/* Main Content */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 pt-5 sm:pt-8 pb-24 lg:pb-14">
        {activeTab === 'scanner' && (
          <ScannerView
            input={input}
            onInputChange={setInput}
            onAnalyze={(text) => runAnalysis(text)}
            result={result}
            sharedNotice={sharedNotice}
            onDismissSharedNotice={() => setSharedNotice(null)}
            onQuickAddRule={handleQuickAddRule}
            dbMetaSummary={{
              totalCount: dbMeta.enabledCount,
              sizeLabel: formatBytes(dbMeta.sizeBytes),
            }}
            hasDomainRule={hasDomainRule}
          />
        )}

        {activeTab === 'database' && (
          <DatabaseView
            entries={signatures}
            meta={dbMeta}
            onAddEntry={handleAddEntry}
            onToggleEntry={handleToggleEntry}
            onDeleteEntry={handleDeleteEntry}
            onExportPack={handleExportPack}
            onImportPackJson={handleImportPackJson}
            onResetDefaults={handleResetDefaults}
          />
        )}

        {activeTab === 'history' && (
          <HistoryView
            items={history}
            onOpenItem={handleOpenHistoryItem}
            onDeleteItem={handleDeleteHistoryItem}
            onClearAll={handleClearHistory}
            onExportCsv={handleExportHistoryCsv}
          />
        )}

        {activeTab === 'guide' && (
          <GuideView
            theme={theme}
            onToggleTheme={toggleTheme}
            onSimulateShare={handleSimulateShare}
          />
        )}
      </main>

      {/* Desktop footer */}
      <footer className="hidden lg:block border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>LinkCheck · Offline-first phishing and scam-link analyzer</span>
          <span className="tabular-nums">
            Local pack {dbMeta.version} · {formatBytes(dbMeta.sizeBytes)}
          </span>
        </div>
      </footer>

      {/* Mobile bottom thumb-zone tab bar (56px height — total fixed = 104px, <=15% cap) */}
      <nav
        aria-label="Mobile navigation"
        className="lg:hidden fixed bottom-0 left-0 right-0 z-40 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm border-t border-slate-200 dark:border-slate-800 pb-safe"
      >
        <div className="grid grid-cols-4 h-14 items-center">
          {NAV_ITEMS.map(({id, label, Icon}) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setActiveTab(id);
                  window.scrollTo({top: 0});
                }}
                aria-current={active ? 'page' : undefined}
                className={`h-full min-h-[44px] flex flex-col items-center justify-center gap-0.5 transition-colors ${
                  active
                    ? 'text-blue-700 dark:text-blue-400 font-semibold'
                    : 'text-slate-500 dark:text-slate-400 font-medium'
                }`}
              >
                <Icon className="w-5 h-5" strokeWidth={active ? 2.25 : 1.75} aria-hidden="true" />
                <span className="text-[11px] leading-none">{label}</span>
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
