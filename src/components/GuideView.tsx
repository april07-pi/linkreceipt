import {Moon, Share2, Sun} from 'lucide-react';
import {PWAInstallButton} from './PWAInstallButton';

interface GuideViewProps {
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onSimulateShare: () => void;
}

const RED_FLAGS = [
  {
    title: '01. Read the real domain from the right',
    body: 'In "paypal.com.verify-login.xyz", the part right before the ending (.xyz) is the real owner: verify-login.xyz — not PayPal.',
  },
  {
    title: '02. Watch for the "@" decoy',
    body: 'Browsers ignore everything before "@". A link like "https://yourbank.com@198.51.100.42" secretly takes you to the IP address.',
  },
  {
    title: '03. Lookalike letters from other alphabets',
    body: 'Scammers swap Latin "a", "e", or "o" with identical Cyrillic letters or digits like "paypa1.com". LinkCheck highlights those letters in red.',
  },
  {
    title: '04. Never install apps sent by message',
    body: 'Links ending in .apk, .exe, or double extensions like "receipt.pdf.apk" can silently install banking trojans or spyware on Android phones.',
  },
  {
    title: '05. Urgency, small fees, and OTP codes',
    body: 'Fake parcel fees, tax rebates, free airtime, and "account suspended" threats are designed to make you tap before thinking.',
  },
];

export function GuideView({theme, onToggleTheme, onSimulateShare}: GuideViewProps) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          Share setup & guide
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Send suspicious links straight from any browser, WhatsApp, or SMS app into LinkCheck.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 space-y-6">
          <section className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Instant URL sharing on Android
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              When installed to your home screen, LinkCheck registers with Android’s Share menu using Web Share Target. No background service or extra RAM is required.
            </p>
            <ol className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 list-decimal list-inside leading-relaxed">
              <li>Install LinkCheck using Chrome, Edge, or Samsung Internet.</li>
              <li>Long-press any link or message in your browser, SMS, or WhatsApp.</li>
              <li>Tap Share and choose LinkCheck — it scans immediately, even in Airplane Mode.</li>
            </ol>
            <div className="pt-2 flex flex-wrap items-center gap-2.5">
              <PWAInstallButton />
              <button
                type="button"
                onClick={onSimulateShare}
                className="min-h-[44px] px-4 rounded-xl border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 text-sm font-medium inline-flex items-center gap-2 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Share2 className="w-4 h-4" aria-hidden="true" />
                <span>Test share flow</span>
              </button>
            </div>
          </section>

          <section className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Display & privacy
            </h2>
            <div className="flex items-center justify-between gap-4 py-2 border-b border-slate-100 dark:border-slate-800">
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Appearance</p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Dark mode saves battery on OLED Android screens.
                </p>
              </div>
              <button
                type="button"
                onClick={onToggleTheme}
                className="min-h-[42px] px-3.5 rounded-xl border border-slate-300 dark:border-slate-700 text-sm font-medium text-slate-800 dark:text-slate-100 inline-flex items-center gap-2 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                {theme === 'dark' ? (
                  <>
                    <Sun className="w-4 h-4" aria-hidden="true" />
                    <span>Light</span>
                  </>
                ) : (
                  <>
                    <Moon className="w-4 h-4" aria-hidden="true" />
                    <span>Dark</span>
                  </>
                )}
              </button>
            </div>
            <div className="space-y-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              <p className="font-medium text-slate-900 dark:text-slate-100">Zero tracking & low storage</p>
              <p>
                LinkCheck never uploads your pasted URLs, phone messages, or scan history to any server. All heuristics run directly on your device using a compact local rule database.
              </p>
            </div>
          </section>
        </div>

        <section className="lg:col-span-6 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            5-second scam link check
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Quick habits for spotting phishing messages before you tap.
          </p>
          <ul className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
            {RED_FLAGS.map((item) => (
              <li key={item.title} className="py-3.5 space-y-1">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {item.title}
                </h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                  {item.body}
                </p>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
