import { useState } from 'react';
import { ScanHistoryItem } from '../utils/historyStorage';
import { defangUrl } from '../utils/defang';

interface RecentScansSectionProps {
  history: ScanHistoryItem[];
  onClearHistory: () => void;
  onSelectUrl: (url: string) => void;
}

export function RecentScansSection({
  history,
  onClearHistory,
  onSelectUrl,
}: RecentScansSectionProps) {
  const [showConfirmModal, setShowConfirmModal] = useState(false);

  const getRiskStyle = (level: string) => {
    switch (level) {
      case 'High':
        return {
          code: 'HIGH',
          cls: 'bg-danger-container text-on-danger-container border-danger',
        };
      case 'Medium':
        return {
          code: 'MED',
          cls: 'bg-warning-container text-on-warning-container border-warning',
        };
      default:
        return {
          code: 'LOW',
          cls: 'bg-success-container text-on-success-container border-success',
        };
    }
  };

  const handleConfirmClear = () => {
    onClearHistory();
    setShowConfirmModal(false);
  };

  return (
    <section
      aria-labelledby="recent-scans-heading"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
    >
      {/* Header */}
      <header className="flex flex-wrap items-center justify-between gap-gutter-sm border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
        <div>
          <h3
            id="recent-scans-heading"
            className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
          >
            Recent Local Scans
          </h3>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
            Stored locally in browser ({history.length} / 10) · Click any item to re-inspect
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={() => setShowConfirmModal(true)}
            aria-label="Clear scan history"
            className="px-gutter-md py-gutter-xs rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-error dark:hover:border-danger font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-error dark:hover:text-danger transition-colors transition-transform duration-state-change active:scale-[0.98] cursor-pointer"
          >
            Clear History
          </button>
        )}
      </header>

      {/* Content */}
      {history.length === 0 ? (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-xl text-center flex flex-col items-center gap-gutter-sm">
          <span
            className="material-symbols-outlined text-[24px] text-light-outline dark:text-dark-outline"
            aria-hidden="true"
          >
            history
          </span>
          <p className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface">
            No recent scans recorded yet
          </p>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant max-w-sm">
            Scanned URLs are saved locally in browser localStorage (up to 10 entries) with sensitive tokens redacted.
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-gutter-sm">
          {history.map((item) => {
            const badge = getRiskStyle(item.level);
            const defanged = defangUrl(item.displayUrl);
            const formattedScore = String(item.score).padStart(2, '0');

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectUrl(item.displayUrl)}
                aria-label={`Re-inspect ${item.hostname}`}
                className="w-full text-left bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary rounded-sm p-gutter-md flex items-center justify-between gap-gutter-md transition-colors transition-transform duration-state-change active:scale-[0.99] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary"
              >
                <div className="min-w-0 flex-1">
                  <span
                    className="font-mono text-mono-md text-light-on-surface dark:text-dark-on-surface truncate block"
                    title={defanged}
                  >
                    {defanged}
                  </span>
                  <span className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums block truncate">
                    {item.scannedAt} · {item.hostname}
                  </span>
                </div>

                <span
                  className={`font-label text-label-sm px-gutter-sm py-gutter-xs rounded-sm border shrink-0 tabular-nums ${badge.cls}`}
                >
                  {badge.code} {formattedScore}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Confirmation Modal Dialog */}
      {showConfirmModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="clear-history-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-gutter-lg bg-black/70"
        >
          <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded max-w-md w-full p-gutter-xl space-y-gutter-md">
            <div className="flex items-start gap-gutter-md">
              <div className="w-10 h-10 rounded bg-danger-container border border-danger text-on-danger-container flex items-center justify-center shrink-0">
                <span className="material-symbols-outlined text-[20px]" aria-hidden="true">delete_forever</span>
              </div>
              <div>
                <h3 id="clear-history-title" className="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">
                  Clear Scan History?
                </h3>
                <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant mt-gutter-xs leading-relaxed">
                  This permanently deletes all locally stored scan records from browser storage. This action cannot be undone.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-gutter-sm pt-gutter-sm">
              <button
                type="button"
                onClick={() => setShowConfirmModal(false)}
                className="px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high border border-light-outline-variant dark:border-dark-outline-variant font-label text-label-lg text-light-on-surface dark:text-dark-on-surface hover:border-light-primary dark:hover:border-dark-primary transition-colors cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmClear}
                className="px-gutter-md py-gutter-sm rounded bg-danger-container text-on-danger-container border border-danger font-label text-label-lg hover:opacity-90 transition-opacity cursor-pointer"
              >
                Clear All History
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
