import { useState } from 'react';

export function SafetyNotice() {
  const [showPrivacyDetails, setShowPrivacyDetails] = useState(false);

  return (
    <article
      aria-label="Safety and Privacy Architecture Notice"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
    >
      <header className="flex items-center justify-between border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
        <h3 className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface">
          Safety &amp; Privacy Notice
        </h3>
        <span className="material-symbols-outlined text-[18px] text-light-secondary dark:text-warning" aria-hidden="true">
          verified_user
        </span>
      </header>

      <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm space-y-1.5">
        <p className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface font-medium">
          Security checks identify suspicious indicators but cannot guarantee a website is safe.
        </p>
        <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          Initial URL structural scoring runs locally in your browser. Server-side DNS/RDAP, redirect headers, and optional threat feeds run on demand with <code className="font-mono">Cache-Control: no-store</code>.
        </p>
      </div>

      <button
        type="button"
        onClick={() => setShowPrivacyDetails((prev) => !prev)}
        aria-expanded={showPrivacyDetails}
        className="w-full flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors cursor-pointer"
      >
        <span>Data Handling &amp; Architecture</span>
        <span
          className={`material-symbols-outlined text-[16px] transition-transform duration-state-change ${
            showPrivacyDetails ? 'rotate-180' : ''
          }`}
          aria-hidden="true"
        >
          expand_more
        </span>
      </button>

      {showPrivacyDetails && (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm space-y-2.5 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          <div>
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary block">
              Client-Side Structural Analysis
            </span>
            <p>Normalization, protocol parsing, credential extraction, Punycode decoding, and heuristic scoring execute 100% in browser memory.</p>
          </div>
          <div>
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary block">
              Backend Reconnaissance &amp; Redirects
            </span>
            <p>Express routes run DNS/RDAP queries and headers-only redirect inspection (max 5 hops) with strict private-IP SSRF guards and zero database logging.</p>
          </div>
          <div>
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary block">
              Threat Feeds &amp; Previews
            </span>
            <p>Configured external providers (Safe Browsing v5, URLhaus, PhishTank) receive the URL; visual previews transmit the URL to Microlink only when clicked.</p>
          </div>
          <div>
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary block">
              Local Browser Storage
            </span>
            <p>History is retained in device localStorage (max 10 entries, sensitive query tokens redacted). Avoid submitting password-reset or private token links.</p>
          </div>
        </div>
      )}
    </article>
  );
}
