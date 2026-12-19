import React from 'react';

export type WorkspaceView = 'triage-queue' | 'active-scan';
export type ThemeMode = 'dark' | 'light';

interface HeaderProps {
  activeView: WorkspaceView;
  onSelectView: (view: WorkspaceView) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  feedsSummary?: string;
  children?: React.ReactNode;
}

export function Header({
  activeView,
  onSelectView,
  theme,
  onToggleTheme,
  feedsSummary = '3/3 Intel Feeds Ready',
  children,
}: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 lg:static border-b border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest transition-colors duration-surface-enter ease-surface-enter">
      <div className="max-w-[1440px] mx-auto px-gutter-lg sm:px-page-margin py-gutter-sm sm:py-gutter-md flex items-center justify-between gap-gutter-sm sm:gap-gutter-lg">
        {/* Brand Mark & Title */}
        <div className="flex items-center gap-gutter-sm sm:gap-gutter-md min-w-0">
          <div className="w-8 h-8 sm:w-9 sm:h-9 rounded bg-light-primary-container dark:bg-dark-primary-container border border-light-primary dark:border-dark-primary flex items-center justify-center text-light-on-primary-container dark:text-dark-on-primary-container transition-colors duration-state-change shrink-0">
            <span className="material-symbols-outlined text-[18px] sm:text-[20px]" aria-hidden="true">
              shield_lock
            </span>
          </div>
          <div className="min-w-0">
            <h1 className="font-headline text-title-sm sm:text-headline-md text-light-on-surface dark:text-dark-on-surface truncate">
              Fraud Link Detector
            </h1>
            <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate hidden sm:block">
              Signal SOC · Suspicious URL Triage Workbench
            </p>
          </div>
        </div>

        {/* Workspace Navigation, Theme Switch & Intel Telemetry Status */}
        <nav aria-label="Workspace views" className="flex items-center gap-gutter-xs sm:gap-gutter-sm shrink-0">
          <button
            type="button"
            onClick={() => onSelectView('active-scan')}
            aria-label="Active Scan"
            aria-pressed={activeView === 'active-scan'}
            className={`px-gutter-sm sm:px-gutter-md py-gutter-xs sm:py-gutter-sm rounded font-label text-label-sm sm:text-label-lg border transition-colors transition-transform duration-state-change active:scale-[0.98] whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary ${
              activeView === 'active-scan'
                ? 'bg-light-surface-container-high dark:bg-dark-surface-container-high border-light-primary dark:border-dark-primary text-light-primary dark:text-dark-primary'
                : 'bg-light-surface-container-low dark:bg-dark-surface-container-low border-light-outline-variant dark:border-dark-outline-variant text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface hover:border-light-primary dark:hover:border-dark-primary'
            }`}
          >
            <span className="sm:hidden">Scan</span>
            <span className="hidden sm:inline">Active Scan</span>
          </button>

          <button
            type="button"
            onClick={() => onSelectView('triage-queue')}
            aria-label="Triage Queue"
            aria-pressed={activeView === 'triage-queue'}
            className={`px-gutter-sm sm:px-gutter-md py-gutter-xs sm:py-gutter-sm rounded font-label text-label-sm sm:text-label-lg border transition-colors transition-transform duration-state-change active:scale-[0.98] whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary ${
              activeView === 'triage-queue'
                ? 'bg-light-surface-container-high dark:bg-dark-surface-container-high border-light-primary dark:border-dark-primary text-light-primary dark:text-dark-primary'
                : 'bg-light-surface-container-low dark:bg-dark-surface-container-low border-light-outline-variant dark:border-dark-outline-variant text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface hover:border-light-primary dark:hover:border-dark-primary'
            }`}
          >
            <span className="sm:hidden">Queue</span>
            <span className="hidden sm:inline">Triage Queue</span>
          </button>

          <button
            type="button"
            id="theme-toggle-btn"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex items-center gap-gutter-xs px-gutter-sm sm:px-gutter-md py-gutter-xs sm:py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-lg text-light-on-surface dark:text-dark-on-surface transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary"
          >
            <span
              className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary"
              aria-hidden="true"
            >
              {theme === 'dark' ? 'light_mode' : 'dark_mode'}
            </span>
            <span className="hidden sm:inline">{theme === 'dark' ? 'Light' : 'Dark'}</span>
          </button>

          <div className="hidden lg:flex items-center gap-gutter-sm pl-gutter-md border-l border-light-outline-variant dark:border-dark-outline-variant shrink-0">
            <span
              role="status"
              aria-label="Telemetry ready"
              className="inline-block w-2 h-2 rounded-full bg-light-primary dark:bg-success"
            />
            <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums whitespace-nowrap">
              {feedsSummary}
            </span>
          </div>
        </nav>
      </div>

      {/* Optional desktop command bar slot */}
      {children}
    </header>
  );
}
