import {WifiOff} from 'lucide-react';
import {useOnlineStatus} from '../hooks/useOnlineStatus';

export function OfflineBanner() {
  const isOnline = useOnlineStatus();

  if (isOnline) {
    return null;
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className="bg-amber-50 dark:bg-amber-950/60 border-b border-amber-200 dark:border-amber-900/80 text-amber-900 dark:text-amber-200"
    >
      <div className="max-w-6xl mx-auto px-4 sm:px-6 py-2 flex items-center gap-2 text-xs font-medium">
        <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>You’re offline — link scanning and your local signature database work normally.</span>
      </div>
    </div>
  );
}
