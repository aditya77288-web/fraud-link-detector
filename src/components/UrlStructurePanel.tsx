import { useState } from 'react';
import { ParsedUrlDetails } from '../utils/urlParser';
import { BrandImpersonationAnalysis } from '../types/brand';

interface UrlStructurePanelProps {
  scannedResult: ParsedUrlDetails;
  impersonation?: BrandImpersonationAnalysis | null;
  copied: boolean;
  onCopyUrl: (url: string) => void;
}

export function UrlStructurePanel({
  scannedResult,
  impersonation,
  copied,
  onCopyUrl,
}: UrlStructurePanelProps) {
  const [showDetails, setShowDetails] = useState(false);

  const hasHostRisk =
    scannedResult.isIpAddress ||
    scannedResult.hasPunycode ||
    scannedResult.hasAuthorityCredentials ||
    (impersonation && !impersonation.isLegitimateOfficial && impersonation.status !== 'No Similarity Detected');

  const hostLabel = impersonation?.status === 'Unicode Homograph Detected'
    ? 'Hostname (Homograph)'
    : impersonation?.status === 'Possible Brand Impersonation'
    ? 'Hostname (Impersonation)'
    : impersonation?.status === 'Potential Lookalike'
    ? 'Hostname (Typosquat)'
    : scannedResult.hasPunycode
    ? 'Hostname (Punycode)'
    : scannedResult.isIpAddress
    ? 'Hostname (IP Literal)'
    : 'Hostname';

  const deceptiveChar = impersonation?.homoglyphDetails?.deceptiveChars?.[0];

  return (
    <article
      aria-labelledby="url-structure-heading"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
    >
      <header className="flex items-center justify-between gap-gutter-sm border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
        <div className="min-w-0">
          <h3
            id="url-structure-heading"
            className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
          >
            URL Structure Breakdown
          </h3>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Parsed client-side without external network execution
          </p>
        </div>

        <div className="flex items-center gap-gutter-sm shrink-0">
          <button
            type="button"
            onClick={() => onCopyUrl(scannedResult.normalizedUrl)}
            aria-label="Copy inspected URL"
            className="inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface dark:text-dark-on-surface transition-colors cursor-pointer"
          >
            <span className="material-symbols-outlined text-[14px] text-light-primary dark:text-dark-primary" aria-hidden="true">
              {copied ? 'check' : 'content_copy'}
            </span>
            <span>{copied ? 'Copied' : 'Copy Raw URL'}</span>
          </button>
          <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary hidden sm:inline-block" aria-hidden="true">
            token
          </span>
        </div>
      </header>

      {/* 4-Tile Token Breakdown */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-sm">
        <div
          className={`bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest rounded-sm p-gutter-sm border transition-colors duration-surface-enter ${
            scannedResult.isHttps
              ? 'border-light-outline-variant dark:border-dark-outline-variant'
              : 'border-light-secondary dark:border-warning'
          }`}
        >
          <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
            Protocol
          </span>
          <span
            className={`font-mono text-mono-md ${
              scannedResult.isHttps
                ? 'text-light-primary dark:text-success'
                : 'text-light-secondary dark:text-warning'
            }`}
          >
            {scannedResult.protocol}//
          </span>
        </div>

        <div
          className={`bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest rounded-sm p-gutter-sm border transition-colors duration-surface-enter ${
            hasHostRisk
              ? 'border-light-error dark:border-danger'
              : 'border-light-outline-variant dark:border-dark-outline-variant'
          }`}
        >
          <span
            className={`font-label text-label-sm block ${
              hasHostRisk
                ? 'text-light-error dark:text-danger'
                : 'text-light-on-surface-variant dark:text-dark-on-surface-variant'
            }`}
          >
            {hostLabel}
          </span>
          <span
            className="font-mono text-mono-md text-light-on-surface dark:text-dark-on-surface break-all"
            title={scannedResult.hostname}
          >
            {scannedResult.hostname}
          </span>
        </div>

        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm transition-colors duration-surface-enter">
          <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
            Path
          </span>
          <span
            className="font-mono text-mono-md text-light-on-surface dark:text-dark-on-surface break-all"
            title={scannedResult.pathname}
          >
            {scannedResult.pathname}
          </span>
        </div>

        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm transition-colors duration-surface-enter">
          <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
            Query String
          </span>
          <span
            className={`font-mono text-mono-md break-all ${
              scannedResult.search
                ? 'text-light-secondary dark:text-warning'
                : 'text-light-on-surface-variant dark:text-dark-on-surface-variant'
            }`}
            title={scannedResult.search || 'No query parameters'}
          >
            {scannedResult.search || 'None'}
          </span>
        </div>
      </div>

      {/* Key Structural Observation Callout */}
      <div className="bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md flex items-start gap-gutter-sm transition-colors duration-surface-enter">
        <span
          className={`material-symbols-outlined text-[18px] shrink-0 mt-0.5 ${
            hasHostRisk || !scannedResult.isHttps
              ? 'text-light-secondary dark:text-warning'
              : 'text-light-primary dark:text-dark-primary'
          }`}
          aria-hidden="true"
        >
          {hasHostRisk || !scannedResult.isHttps ? 'warning' : 'check_circle'}
        </span>
        <p className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface text-pretty leading-relaxed">
          {deceptiveChar ? (
            <>
              Unicode homoglyph substitution detected: character{' '}
              <code className="font-mono text-mono-sm text-light-error dark:text-danger">{deceptiveChar.char}</code> ({deceptiveChar.codePoint}, {deceptiveChar.script}) replaces Latin{' '}
              <code className="font-mono text-mono-sm text-light-primary dark:text-dark-primary">{deceptiveChar.replacesLatin}</code>.
            </>
          ) : impersonation && !impersonation.isLegitimateOfficial && impersonation.reasons.length > 0 ? (
            impersonation.reasons[0]
          ) : scannedResult.hasAuthorityCredentials ? (
            <>
              Embedded authority credentials detected (<code className="font-mono text-mono-sm text-light-error dark:text-danger">{scannedResult.username}@</code>). True network destination is{' '}
              <code className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface">{scannedResult.hostname}</code>.
            </>
          ) : scannedResult.hasPunycode ? (
            'Internationalized domain encoding (xn--) detected in hostname; inspect decoded Unicode target carefully before trusting.'
          ) : scannedResult.isIpAddress ? (
            `Direct numeric IP destination (${scannedResult.hostname}) bypasses standard registered domain attribution.`
          ) : scannedResult.isNonStandardPort ? (
            `Explicit non-standard network port :${scannedResult.explicitPort} configured on destination host.`
          ) : (
            `Standard domain host (${scannedResult.hostname}) on default port ${scannedResult.port} with ${scannedResult.subdomainCount} subdomain level(s).`
          )}
        </p>
      </div>

      {/* Expandable Parameters & Structural Markers */}
      <button
        type="button"
        onClick={() => setShowDetails((prev) => !prev)}
        aria-expanded={showDetails}
        className="w-full flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors cursor-pointer"
      >
        <span>
          Technical Structure &amp; Query Parameters ({scannedResult.paramCount})
        </span>
        <span
          className={`material-symbols-outlined text-[16px] transition-transform duration-state-change ${
            showDetails ? 'rotate-180' : ''
          }`}
          aria-hidden="true"
        >
          expand_more
        </span>
      </button>

      {showDetails && (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md flex flex-col gap-gutter-md">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-sm font-mono text-mono-sm">
            <div>
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                Subdomains
              </span>
              <span className="text-light-on-surface dark:text-dark-on-surface tabular-nums">
                {scannedResult.subdomainCount} level(s)
              </span>
            </div>
            <div>
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                Network Port
              </span>
              <span className="text-light-on-surface dark:text-dark-on-surface tabular-nums">
                {scannedResult.port}
              </span>
            </div>
            <div>
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                Encoding
              </span>
              <span className="text-light-on-surface dark:text-dark-on-surface">
                {scannedResult.hasPunycode ? 'Punycode (xn--)' : 'Standard ASCII'}
              </span>
            </div>
          </div>

          {scannedResult.paramsList.length > 0 && (
            <div className="overflow-x-auto border-t border-light-outline-variant dark:border-dark-outline-variant pt-gutter-sm">
              <table className="w-full text-left font-mono text-mono-sm">
                <thead>
                  <tr className="border-b border-light-outline-variant dark:border-dark-outline-variant text-light-on-surface-variant dark:text-dark-on-surface-variant">
                    <th className="py-1.5 pr-4 font-semibold">Parameter Key</th>
                    <th className="py-1.5 font-semibold">Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-light-outline-variant/40 dark:divide-dark-outline-variant/40">
                  {scannedResult.paramsList.map((param, i) => (
                    <tr key={i}>
                      <td className="py-1.5 pr-4 text-light-primary dark:text-dark-primary font-semibold whitespace-nowrap">
                        {param.key}
                      </td>
                      <td className="py-1.5 text-light-on-surface dark:text-dark-on-surface break-all">
                        {param.value}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </article>
  );
}
