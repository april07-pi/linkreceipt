import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Info,
  Share2,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {useMemo, useState} from 'react';
import type {AnalysisResult, HeuristicSignal, SignatureType, Verdict} from '../types';

interface ScannerViewProps {
  input: string;
  onInputChange: (val: string) => void;
  onAnalyze: (text?: string) => void;
  result: AnalysisResult | null;
  sharedNotice: string | null;
  onDismissSharedNotice: () => void;
  onQuickAddRule: (type: SignatureType, value: string, label: string) => void;
  dbMetaSummary: {totalCount: number; sizeLabel: string};
  hasDomainRule: (domain: string) => SignatureType | null;
}

const SAMPLE_LINKS = [
  {
    label: 'SMS parcel scam',
    value: 'URGENT: Your parcel is held. Pay customs fee now at hxxps://dhl-customs-fee[.]xyz/verify-otp?id=4821',
  },
  {
    label: 'Homoglyph spoof',
    value: 'https://pаypal.com/signin/security-check',
  },
  {
    label: 'Fake @ redirect',
    value: 'https://capitecbank.co.za@198.51.100.42:8080/login.php',
  },
  {
    label: 'Shortened link',
    value: 'https://bit.ly/3free-airtime',
  },
  {
    label: 'Official domain',
    value: 'https://www.wikipedia.org/wiki/Phishing',
  },
];

function getVerdictTheme(verdict: Verdict) {
  if (verdict === 'high') {
    return {
      label: 'High risk',
      text: 'text-red-700 dark:text-red-400',
      surface: 'bg-red-50/70 dark:bg-red-950/35 border-red-200 dark:border-red-900/70',
      bar: 'bg-red-600 dark:bg-red-500',
      Icon: ShieldAlert,
    };
  }
  if (verdict === 'suspicious') {
    return {
      label: 'Suspicious',
      text: 'text-amber-700 dark:text-amber-400',
      surface: 'bg-amber-50/70 dark:bg-amber-950/35 border-amber-200 dark:border-amber-900/70',
      bar: 'bg-amber-600 dark:bg-amber-500',
      Icon: AlertTriangle,
    };
  }
  return {
    label: 'Low risk',
    text: 'text-emerald-700 dark:text-emerald-400',
    surface: 'bg-emerald-50/70 dark:bg-emerald-950/35 border-emerald-200 dark:border-emerald-900/70',
    bar: 'bg-emerald-600 dark:bg-emerald-500',
    Icon: ShieldCheck,
  };
}

function getSignalIcon(severity: HeuristicSignal['severity']) {
  if (severity === 'danger') {
    return <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" aria-hidden="true" />;
  }
  if (severity === 'warning') {
    return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />;
  }
  if (severity === 'safe') {
    return <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />;
  }
  return <Info className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />;
}

function HighlightedHost({hostname, homoglyphIndices}: {hostname: string; homoglyphIndices: number[]}) {
  const indexSet = useMemo(() => new Set(homoglyphIndices), [homoglyphIndices]);
  if (!hostname) return null;
  if (indexSet.size === 0) {
    return <span className="break-all">{hostname}</span>;
  }
  const chars = Array.from(hostname);
  return (
    <span className="break-all">
      {chars.map((ch, idx) =>
        indexSet.has(idx) ? (
          <mark
            key={`${idx}-${ch}`}
            title={`Non-Latin character U+${(ch.codePointAt(0) || 0).toString(16).toUpperCase()}`}
            className="bg-red-200 dark:bg-red-900/80 text-red-900 dark:text-red-100 underline decoration-red-600 decoration-2 underline-offset-2 rounded-[2px] px-[1px]"
          >
            {ch}
          </mark>
        ) : (
          <span key={`${idx}-${ch}`}>{ch}</span>
        )
      )}
    </span>
  );
}

export function ScannerView({
  input,
  onInputChange,
  onAnalyze,
  result,
  sharedNotice,
  onDismissSharedNotice,
  onQuickAddRule,
  dbMetaSummary,
  hasDomainRule,
}: ScannerViewProps) {
  const [pasteFeedback, setPasteFeedback] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<'defanged' | 'report' | null>(null);
  const [ruleFeedback, setRuleFeedback] = useState<string | null>(null);

  const handlePaste = async () => {
    setPasteFeedback(null);
    try {
      if (!navigator.clipboard?.readText) {
        setPasteFeedback('Clipboard access is blocked here — long-press the box and tap Paste.');
        return;
      }
      const text = await navigator.clipboard.readText();
      if (!text.trim()) {
        setPasteFeedback('Your clipboard is empty.');
        return;
      }
      onInputChange(text);
      onAnalyze(text);
    } catch {
      setPasteFeedback('Allow clipboard permission, or long-press the box and tap Paste.');
    }
  };

  const handleCopy = async (text: string, key: 'defanged' | 'report') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setPasteFeedback('Could not copy automatically. Select the text manually.');
    }
  };

  const handleShareResult = async () => {
    if (!result) return;
    const summaryText = `LinkCheck offline verdict: ${result.verdict.toUpperCase()} (${result.score}/100)\nLink: ${result.defangedUrl}\nReason: ${result.signals[0]?.title || result.headline}`;
    if (navigator.share) {
      try {
        await navigator.share({title: 'LinkCheck verdict', text: summaryText});
        return;
      } catch {
        // user canceled or unsupported payload
      }
    }
    await handleCopy(summaryText, 'report');
  };

  const handleRuleAction = (type: SignatureType, domain: string) => {
    onQuickAddRule(type, domain, type === 'blocklist' ? `Blocked ${domain}` : `Trusted ${domain}`);
    setRuleFeedback(
      type === 'blocklist'
        ? `Added ${domain} to your local blocklist.`
        : `Added ${domain} to your local allowlist.`
    );
    window.setTimeout(() => setRuleFeedback(null), 2600);
  };

  const existingRuleType =
    result && result.anatomy.registrableDomain && !result.anatomy.isIpAddress
      ? hasDomainRule(result.anatomy.registrableDomain)
      : null;

  const verdictTheme = result ? getVerdictTheme(result.verdict) : null;

  return (
    <div className="space-y-6">
      {sharedNotice && (
        <div className="flex items-start justify-between gap-3 rounded-xl border border-blue-200 dark:border-blue-900 bg-blue-50/70 dark:bg-blue-950/40 px-4 py-3 text-sm text-blue-950 dark:text-blue-100">
          <div className="min-w-0">
            <p className="font-semibold">Shared link analyzed offline</p>
            <p className="text-xs text-blue-800 dark:text-blue-300 mt-0.5 break-words">{sharedNotice}</p>
          </div>
          <button
            type="button"
            onClick={onDismissSharedNotice}
            aria-label="Dismiss shared link notice"
            className="min-h-[40px] min-w-[40px] -mt-1 -mr-2 inline-flex items-center justify-center rounded-lg text-blue-700 dark:text-blue-300 hover:bg-blue-100 dark:hover:bg-blue-900/50 shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
        {/* Left column: Input & quick samples */}
        <section className="lg:col-span-5 space-y-5">
          <div>
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50 [text-wrap:balance]">
              Check any link offline
            </h1>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed max-w-md">
              Paste a web address or a full SMS or WhatsApp message. Everything runs locally on your phone with zero data sent out.
            </p>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              onAnalyze();
            }}
            className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="url-input"
                className="text-sm font-semibold text-slate-900 dark:text-slate-100"
              >
                Link or message text
              </label>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {dbMetaSummary.totalCount} rules · {dbMetaSummary.sizeLabel}
              </span>
            </div>

            <textarea
              id="url-input"
              rows={4}
              value={input}
              onChange={(e) => onInputChange(e.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  e.preventDefault();
                  onAnalyze();
                }
              }}
              placeholder="Paste https://example.com or a suspicious message..."
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-3 text-sm font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-blue-600 dark:focus:border-blue-500 focus:bg-white dark:focus:bg-slate-950 focus:outline-none resize-none transition-colors"
            />

            {pasteFeedback && (
              <p className="text-xs text-amber-700 dark:text-amber-400" role="status">
                {pasteFeedback}
              </p>
            )}

            <div className="flex items-center gap-2.5">
              <button
                type="submit"
                disabled={!input.trim()}
                className="flex-1 min-h-[48px] px-5 rounded-xl bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 disabled:bg-slate-300 dark:disabled:bg-slate-800 disabled:text-slate-500 dark:disabled:text-slate-500 active:scale-[0.99] transition-colors whitespace-nowrap"
              >
                Analyze link
              </button>
              <button
                type="button"
                onClick={handlePaste}
                className="min-h-[48px] min-w-[48px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 text-sm font-medium inline-flex items-center justify-center gap-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 active:scale-[0.99] transition-colors whitespace-nowrap shrink-0"
                aria-label="Paste from clipboard"
              >
                <ClipboardPaste className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Paste</span>
              </button>
              {input && (
                <button
                  type="button"
                  onClick={() => {
                    onInputChange('');
                    setPasteFeedback(null);
                  }}
                  aria-label="Clear input"
                  className="min-h-[48px] min-w-[48px] rounded-xl border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 inline-flex items-center justify-center hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              )}
            </div>
          </form>

          <div className="space-y-2.5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Try a safe example
            </p>
            <div className="flex flex-wrap gap-2">
              {SAMPLE_LINKS.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => {
                    onInputChange(sample.value);
                    onAnalyze(sample.value);
                  }}
                  className="min-h-[40px] px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-blue-400 dark:hover:border-blue-600 hover:text-blue-700 dark:hover:text-blue-400 active:scale-[0.98] transition-colors whitespace-nowrap"
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Checks run locally: lookalike Unicode letters, punycode, brand spoofing, raw IP tricks, “@” redirects, shortened URLs, risky endings, APK lures, and your local signature list.
          </div>
        </section>

        {/* Right column: Analysis report */}
        <section className="lg:col-span-7" aria-live="polite">
          {!result || !verdictTheme ? (
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8 flex flex-col justify-center min-h-[280px]">
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Ready to inspect a link
              </h2>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 max-w-md leading-relaxed">
                Tap Paste, pick a sample on the left, or share any link directly from Chrome, WhatsApp, or your SMS app after installing LinkCheck.
              </p>
              <dl className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 grid grid-cols-3 gap-4">
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Network use</dt>
                  <dd className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    0 KB
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Local rules</dt>
                  <dd className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {dbMetaSummary.totalCount}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">DB size</dt>
                  <dd className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {dbMetaSummary.sizeLabel}
                  </dd>
                </div>
              </dl>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Verdict Summary */}
              <div className={`rounded-2xl border p-5 sm:p-6 ${verdictTheme.surface}`}>
                <div className="flex items-start justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0">
                    <verdictTheme.Icon
                      className={`w-7 h-7 shrink-0 mt-0.5 ${verdictTheme.text}`}
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs font-medium text-slate-600 dark:text-slate-400">
                        <span className={`font-semibold ${verdictTheme.text}`}>
                          {verdictTheme.label}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums">Checked in {result.durationMs} ms</span>
                        {result.wasExtractedFromText && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>Extracted from message</span>
                          </>
                        )}
                        {result.wasDefangedInput && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>Defanged input normalized</span>
                          </>
                        )}
                      </div>
                      <h2 className="mt-1.5 text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50 [text-wrap:balance]">
                        {result.headline}
                      </h2>
                      <p className="mt-1 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                        {result.summary}
                      </p>
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className={`text-3xl font-bold font-mono tabular-nums leading-none ${verdictTheme.text}`}>
                      {result.score}
                    </div>
                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mt-1 tabular-nums">
                      / 100 risk
                    </div>
                  </div>
                </div>

                {/* Risk meter */}
                <div className="mt-4 h-2 w-full rounded-full bg-slate-900/10 dark:bg-white/10 overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-transform duration-200 origin-left ${verdictTheme.bar}`}
                    style={{transform: `scaleX(${Math.max(0.03, result.score / 100)})`}}
                  />
                </div>

                {/* What to do next */}
                <div className="mt-5 pt-4 border-t border-slate-900/10 dark:border-white/10">
                  <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    What to do next
                  </h3>
                  <ul className="mt-2 space-y-1.5 text-sm text-slate-800 dark:text-slate-200">
                    {result.advice.map((tip) => (
                      <li key={tip} className="leading-snug flex gap-2">
                        <span className="text-slate-400 dark:text-slate-500 select-none" aria-hidden="true">
                          •
                        </span>
                        <span>{tip}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                {/* Safe Actions */}
                <div className="mt-5 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopy(result.defangedUrl, 'defanged')}
                    className="min-h-[42px] px-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    {copiedKey === 'defanged' ? (
                      <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="w-4 h-4" aria-hidden="true" />
                    )}
                    <span>{copiedKey === 'defanged' ? 'Copied safe text' : 'Copy safe link'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleShareResult}
                    className="min-h-[42px] px-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    <Share2 className="w-4 h-4" aria-hidden="true" />
                    <span>{copiedKey === 'report' ? 'Report copied' : 'Share warning'}</span>
                  </button>

                  {result.anatomy.registrableDomain && !result.anatomy.isIpAddress && (
                    <>
                      {existingRuleType !== 'blocklist' && (
                        <button
                          type="button"
                          onClick={() => handleRuleAction('blocklist', result.anatomy.registrableDomain)}
                          className="min-h-[42px] px-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold text-red-700 dark:text-red-400 inline-flex items-center gap-1.5 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap"
                        >
                          <Ban className="w-4 h-4" aria-hidden="true" />
                          <span>Block domain</span>
                        </button>
                      )}
                      {existingRuleType !== 'allowlist' && result.verdict !== 'high' && (
                        <button
                          type="button"
                          onClick={() => handleRuleAction('allowlist', result.anatomy.registrableDomain)}
                          className="min-h-[42px] px-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold text-emerald-700 dark:text-emerald-400 inline-flex items-center gap-1.5 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 transition-colors whitespace-nowrap"
                        >
                          <Check className="w-4 h-4" aria-hidden="true" />
                          <span>Trust domain</span>
                        </button>
                      )}
                    </>
                  )}
                </div>

                {ruleFeedback && (
                  <p className="mt-2.5 text-xs font-medium text-blue-700 dark:text-blue-400" role="status">
                    {ruleFeedback}
                  </p>
                )}
              </div>

              {/* URL Anatomy */}
              <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Link breakdown
                </h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Shown as safe text so you can’t tap it by mistake. Always check the real domain owner.
                </p>

                <dl className="mt-4 divide-y divide-slate-100 dark:divide-slate-800 text-sm">
                  <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                    <dt className="w-28 shrink-0 text-xs text-slate-500 dark:text-slate-400">Real domain</dt>
                    <dd className="font-mono font-semibold text-slate-900 dark:text-slate-50 break-all space-y-1">
                      {result.anatomy.homoglyphIndices.length > 0 || result.anatomy.isPunycode ? (
                        <>
                          <div>
                            <HighlightedHost
                              hostname={result.anatomy.hostname}
                              homoglyphIndices={result.anatomy.homoglyphIndices}
                            />
                          </div>
                          {result.anatomy.registrableDomain &&
                            result.anatomy.registrableDomain !== result.anatomy.hostname && (
                              <div className="text-xs font-normal text-red-700 dark:text-red-400">
                                Encoded as {result.anatomy.registrableDomain}
                              </div>
                            )}
                        </>
                      ) : result.anatomy.registrableDomain ? (
                        result.anatomy.registrableDomain
                      ) : (
                        result.anatomy.scheme
                      )}
                    </dd>
                  </div>
                  {result.anatomy.subdomain && (
                    <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                      <dt className="w-28 shrink-0 text-xs text-slate-500 dark:text-slate-400">Subdomain</dt>
                      <dd className="font-mono text-slate-700 dark:text-slate-300 break-all">
                        {result.anatomy.subdomain}
                      </dd>
                    </div>
                  )}
                  {result.anatomy.hasUserInfo && (
                    <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                      <dt className="w-28 shrink-0 text-xs text-red-700 dark:text-red-400">Decoy before @</dt>
                      <dd className="font-mono text-red-700 dark:text-red-400 break-all">
                        {result.anatomy.userInfo || 'present'}
                      </dd>
                    </div>
                  )}
                  <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                    <dt className="w-28 shrink-0 text-xs text-slate-500 dark:text-slate-400">Protocol</dt>
                    <dd className="font-mono text-slate-700 dark:text-slate-300">
                      {result.anatomy.scheme}
                      {result.anatomy.port ? ` (port ${result.anatomy.port})` : ''}
                    </dd>
                  </div>
                  {(result.anatomy.path || result.anatomy.query) && (
                    <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                      <dt className="w-28 shrink-0 text-xs text-slate-500 dark:text-slate-400">Path & query</dt>
                      <dd className="font-mono text-xs text-slate-600 dark:text-slate-400 break-all">
                        {result.anatomy.path}
                        {result.anatomy.query}
                      </dd>
                    </div>
                  )}
                  <div className="py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4">
                    <dt className="w-28 shrink-0 text-xs text-slate-500 dark:text-slate-400">Defanged copy</dt>
                    <dd className="font-mono text-xs text-slate-600 dark:text-slate-400 break-all">
                      {result.defangedUrl}
                    </dd>
                  </div>
                </dl>

                {result.nestedRedirect && (
                  <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300">
                    <span className="font-semibold">Nested redirect detected</span>{' '}
                    <span className="text-slate-500 dark:text-slate-400">
                      via ?{result.nestedRedirect.param}= →{' '}
                    </span>
                    <span className="font-mono break-all">{result.nestedRedirect.hostname}</span>{' '}
                    <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                      ({result.nestedRedirect.score}/100)
                    </span>
                  </div>
                )}

                {result.otherUrlsFound.length > 0 && (
                  <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                    <p className="text-xs font-medium text-slate-600 dark:text-slate-400">
                      Other links found in this message
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {result.otherUrlsFound.map((other) => (
                        <button
                          key={other}
                          type="button"
                          onClick={() => {
                            onInputChange(other);
                            onAnalyze(other);
                          }}
                          className="min-h-[38px] px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-mono text-slate-700 dark:text-slate-300 hover:border-blue-500 max-w-full truncate"
                        >
                          {other}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Signals list */}
              <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Checks triggered ({result.signals.length})
                  </h3>
                  <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                    Score impact
                  </span>
                </div>

                <ul className="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
                  {result.signals.map((signal) => (
                    <li key={signal.id} className="py-3.5 flex items-start gap-3">
                      {getSignalIcon(signal.severity)}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-baseline justify-between gap-3">
                          <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                            {signal.title}
                          </p>
                          <span
                            className={`text-xs font-mono font-semibold tabular-nums shrink-0 ${
                              signal.points > 0
                                ? signal.severity === 'danger'
                                  ? 'text-red-700 dark:text-red-400'
                                  : 'text-amber-700 dark:text-amber-400'
                                : signal.points < 0
                                  ? 'text-emerald-700 dark:text-emerald-400'
                                  : 'text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {signal.points > 0 ? `+${signal.points}` : signal.points}
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {signal.explanation}
                        </p>
                        {signal.evidence && (
                          <p className="mt-1.5 text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                            Matched: {signal.evidence}
                          </p>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
