import { useState } from 'react';
import { ParsedUrlDetails } from '../utils/urlParser';
import { assessUrlRisk, RiskAssessment } from '../utils/riskEngine';
import { ThreatIntelligenceState } from '../types/threat';
import { ReconClientState } from '../types/recon';
import { RedirectClientState } from '../types/redirect';
import { ThreatIntelClientState, ProviderThreatStatus } from '../types/threatIntel';
import { ScreenshotPreviewCard } from './ScreenshotPreviewCard';
import { UrlStructurePanel } from './UrlStructurePanel';
import { generateScamAwarenessReport } from '../utils/warningEngine';
import { ScamAwarenessReport } from '../types/warning';
import { BrandImpersonationAnalysis } from '../types/brand';
import { analyzeBrandImpersonation } from '../utils/lookalikeEngine';
import { defangUrl } from '../utils/defang';

interface ScanResultsSectionProps {
  scannedResult: ParsedUrlDetails | null;
  threatState?: ThreatIntelligenceState;
  reconState?: ReconClientState;
  redirectState?: RedirectClientState;
  impersonationState?: BrandImpersonationAnalysis | null;
  threatIntelState?: ThreatIntelClientState;
  sharedSourceLabel?: string | null;
  onReturnToQueue?: () => void;
}

export function ScanResultsSection({
  scannedResult,
  threatState = { status: 'idle' },
  reconState = { status: 'idle', data: null },
  redirectState = { status: 'idle', data: null },
  impersonationState,
  threatIntelState = { status: 'idle', data: null },
  sharedSourceLabel = null,
  onReturnToQueue,
}: ScanResultsSectionProps) {
  const [copiedDefanged, setCopiedDefanged] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);
  const [copiedHopIndex, setCopiedHopIndex] = useState<number | null>(null);
  const [showRdapRaw, setShowRdapRaw] = useState(false);
  const [showIntelDetails, setShowIntelDetails] = useState(false);
  const [showHeuristicDetails, setShowHeuristicDetails] = useState(false);
  const [expandedWarnings, setExpandedWarnings] = useState<Record<string, boolean>>({});

  const toggleWarningExpanded = (warnId: string, defaultOpen: boolean) => {
    setExpandedWarnings((prev) => ({
      ...prev,
      [warnId]: prev[warnId] !== undefined ? !prev[warnId] : !defaultOpen,
    }));
  };

  const handleCopyDefanged = (defanged: string) => {
    navigator.clipboard?.writeText(defanged);
    setCopiedDefanged(true);
    setTimeout(() => setCopiedDefanged(false), 1800);
  };

  const handleCopyRaw = (url: string) => {
    navigator.clipboard?.writeText(url);
    setCopiedRaw(true);
    setTimeout(() => setCopiedRaw(false), 1800);
  };

  const handleCopyHopUrl = (url: string, index: number) => {
    navigator.clipboard?.writeText(defangUrl(url));
    setCopiedHopIndex(index);
    setTimeout(() => setCopiedHopIndex(null), 1800);
  };

  // Initial Empty Workbench State
  if (!scannedResult) {
    return (
      <section
        aria-labelledby="workbench-empty-heading"
        className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-xl text-center flex flex-col items-center gap-gutter-md"
      >
        <div className="w-12 h-12 rounded bg-light-surface-container-high dark:bg-dark-surface-container-high border border-light-outline-variant dark:border-dark-outline-variant flex items-center justify-center text-light-primary dark:text-dark-primary">
          <span className="material-symbols-outlined text-[24px]" aria-hidden="true">
            radar
          </span>
        </div>
        <div className="max-w-md space-y-1.5">
          <h2
            id="workbench-empty-heading"
            className="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface"
          >
            Paste a URL above to begin your security check
          </h2>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Inspect URL tokens, multi-source threat feeds, redirect hops, and RDAP registration records without visiting the destination link.
          </p>
        </div>
        {onReturnToQueue && (
          <button
            type="button"
            onClick={onReturnToQueue}
            className="px-gutter-lg py-gutter-sm rounded bg-light-primary dark:bg-dark-primary text-light-on-primary dark:text-dark-on-primary font-label text-label-lg border border-light-primary dark:border-dark-primary hover:bg-light-primary-container dark:hover:bg-dark-primary-container hover:text-light-on-primary-container dark:hover:text-dark-on-primary-container transition-colors cursor-pointer"
          >
            Open Triage Queue &amp; Sample Vectors
          </button>
        )}
      </section>
    );
  }

  // Invalid URL State
  if (!scannedResult.isValid) {
    return (
      <section aria-labelledby="validation-notice-heading" className="w-full">
        <div className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-secondary dark:border-warning rounded p-gutter-lg flex items-start gap-gutter-md">
          <span className="material-symbols-outlined text-[22px] text-light-secondary dark:text-warning shrink-0 mt-0.5" aria-hidden="true">
            warning
          </span>
          <div className="min-w-0 flex-1 space-y-2">
            <h2
              id="validation-notice-heading"
              className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
            >
              Validation Notice: Unable to parse URL
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
              The provided input could not be parsed as an HTTP or HTTPS web address. Verify the URL format or paste a complete link.
            </p>
            <div className="p-gutter-sm rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface break-all">
              {scannedResult.rawInput}
            </div>
          </div>
        </div>
      </section>
    );
  }

  const impersonation: BrandImpersonationAnalysis | null =
    impersonationState !== undefined
      ? impersonationState
      : analyzeBrandImpersonation(scannedResult);

  const assessment: RiskAssessment = assessUrlRisk(scannedResult, impersonation);
  const scamReport: ScamAwarenessReport = generateScamAwarenessReport({
    parsedUrl: scannedResult,
    assessment,
    threatState,
    reconState,
    redirectState,
    impersonationAnalysis: impersonation,
    threatCorrelationReport: threatIntelState?.data,
  });

  const defanged = defangUrl(scannedResult.normalizedUrl);
  const isConfirmedThreat =
    threatState.status === 'threat_detected' ||
    threatIntelState?.data?.assessment === 'Confirmed Threat';

  const effectiveLevel: 'High' | 'Medium' | 'Low' =
    isConfirmedThreat || assessment.level === 'High'
      ? 'High'
      : assessment.level === 'Medium'
      ? 'Medium'
      : 'Low';

  const effectiveScore = isConfirmedThreat
    ? Math.max(assessment.score, 90)
    : assessment.score;

  const verdictBorderClass =
    effectiveLevel === 'High'
      ? 'border-light-error dark:border-danger'
      : effectiveLevel === 'Medium'
      ? 'border-light-secondary dark:border-warning'
      : 'border-light-outline-variant dark:border-dark-outline-variant';

  const verdictBadgeClass =
    effectiveLevel === 'High'
      ? 'bg-danger-container text-on-danger-container border-danger'
      : effectiveLevel === 'Medium'
      ? 'bg-warning-container text-on-warning-container border-warning'
      : 'bg-success-container text-on-success-container border-success';

  const verdictIconName =
    effectiveLevel === 'High'
      ? 'gpp_bad'
      : effectiveLevel === 'Medium'
      ? 'gpp_maybe'
      : 'verified_user';

  const lookalikeSummary = impersonation?.isLegitimateOfficial
    ? `Official ${impersonation.suspectedBrand || 'domain'}`
    : impersonation?.suspectedBrand
    ? `${impersonation.suspectedBrand} (${impersonation.status})`
    : impersonation?.status && impersonation.status !== 'No Similarity Detected'
    ? impersonation.status
    : 'No match detected';

  const lookalikeTextClass = impersonation?.isLegitimateOfficial
    ? 'text-light-primary dark:text-success'
    : impersonation?.suspectedBrand ||
      (impersonation?.status && impersonation.status !== 'No Similarity Detected')
    ? 'text-light-error dark:text-danger'
    : 'text-light-on-surface dark:text-dark-on-surface';

  const domainAgeSummary =
    reconState.status === 'checking'
      ? 'Resolving RDAP...'
      : reconState.status === 'completed' && reconState.data
      ? reconState.data.rdap.status === 'available' &&
        typeof reconState.data.rdap.domainAgeDays === 'number'
        ? `${reconState.data.rdap.domainAgeDays.toLocaleString()} days${
            reconState.data.rdap.registrationDate
              ? ` (${new Date(reconState.data.rdap.registrationDate).toISOString().slice(0, 10)})`
              : ''
          }`
        : reconState.data.isIpAddress
        ? 'Direct IP host'
        : reconState.data.rdap.status === 'redacted'
        ? 'Date redacted'
        : 'Unavailable'
      : 'Unavailable';

  const isYoungDomain =
    reconState.status === 'completed' &&
    typeof reconState.data?.rdap.domainAgeDays === 'number' &&
    reconState.data.rdap.domainAgeDays <= 30;

  const redirectDurationMs =
    redirectState.status === 'completed' && redirectState.data
      ? redirectState.data.hops.reduce((sum, hop) => sum + (hop.durationMs || 0), 0)
      : 0;

  const redirectSummary =
    redirectState.status === 'checking'
      ? 'Tracing hops...'
      : redirectState.status === 'completed' && redirectState.data
      ? redirectState.data.status === 'BLOCKED_SPECIAL_USE_IP'
        ? 'Blocked destination'
        : redirectState.data.totalRedirects === 0
        ? redirectDurationMs > 0
          ? `Direct (0 redirects · ${redirectDurationMs}ms)`
          : 'Direct (0 redirects)'
        : redirectDurationMs > 0
        ? `${redirectState.data.totalRedirects} redirect(s) · ${redirectDurationMs}ms`
        : `${redirectState.data.totalRedirects} redirect(s)`
      : 'Unavailable';

  const formatProviderBadge = (status: ProviderThreatStatus, threatTypes?: string[]) => {
    switch (status) {
      case 'threat_detected':
        return {
          text: threatTypes?.[0] || 'THREAT MATCH',
          cls: 'bg-danger-container text-on-danger-container border-danger',
        };
      case 'suspicious':
        return {
          text: 'SUSPICIOUS',
          cls: 'bg-warning-container text-on-warning-container border-warning',
        };
      case 'clean':
        return {
          text: 'CLEAN',
          cls: 'bg-success-container text-on-success-container border-success',
        };
      case 'unconfigured':
        return {
          text: 'UNCONFIGURED',
          cls: 'bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant border-light-outline-variant dark:border-dark-outline-variant',
        };
      default:
        return {
          text: 'UNAVAILABLE',
          cls: 'bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-secondary dark:text-warning border-light-outline-variant dark:border-dark-outline-variant',
        };
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-start">
      {/* Left Primary Column (8 cols / ~66%) */}
      <div className="lg:col-span-8 flex flex-col gap-gutter-lg min-w-0">
        {/* Optional Shared Source Context Bar */}
        {sharedSourceLabel && (
          <div className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-md flex items-center justify-between gap-gutter-sm">
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary flex items-center gap-gutter-xs">
              <span className="material-symbols-outlined text-[16px]" aria-hidden="true">share</span>
              <span>{sharedSourceLabel}</span>
            </span>
            <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
              {scannedResult.scannedAt}
            </span>
          </div>
        )}

        {/* 1. Risk Verdict Banner */}
        <section
          aria-labelledby="verdict-heading"
          className={`bg-light-surface-container-low dark:bg-dark-surface-container-low border ${verdictBorderClass} rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter ease-surface-enter`}
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-md">
            <div className="flex items-start gap-gutter-md min-w-0">
              <div
                className={`w-10 h-10 rounded border flex items-center justify-center shrink-0 ${verdictBadgeClass}`}
              >
                <span className="material-symbols-outlined text-[22px]" aria-hidden="true">
                  {verdictIconName}
                </span>
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-gutter-sm mb-gutter-xs">
                  <span
                    role="status"
                    className={`inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm border font-label text-label-sm ${verdictBadgeClass}`}
                  >
                    {effectiveLevel.toUpperCase()} RISK
                  </span>
                  <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
                    Score {effectiveScore} / 100 · Evaluated {scannedResult.scannedAt}
                  </span>
                </div>
                <h2
                  id="verdict-heading"
                  className="font-headline text-headline-md sm:text-headline-lg text-light-on-surface dark:text-dark-on-surface text-balance"
                >
                  {isConfirmedThreat
                    ? 'Confirmed threat feed match detected for this destination'
                    : assessment.summaryMessage}
                </h2>
              </div>
            </div>

            <div className="flex items-center gap-gutter-sm shrink-0">
              <button
                type="button"
                id="copy-defanged-btn"
                onClick={() => handleCopyDefanged(defanged)}
                className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-lg text-light-on-surface dark:text-dark-on-surface transition-colors transition-transform duration-state-change active:scale-[0.98] whitespace-nowrap cursor-pointer"
              >
                <span
                  className="material-symbols-outlined text-[16px] text-light-primary dark:text-dark-primary"
                  aria-hidden="true"
                >
                  {copiedDefanged ? 'check' : 'content_copy'}
                </span>
                <span>{copiedDefanged ? 'Copied Defanged URL' : 'Copy Defanged URL'}</span>
              </button>
            </div>
          </div>

          {/* Defanged URL Strip */}
          <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm">
            <code
              className={`font-mono text-mono-md break-all select-all ${
                effectiveLevel === 'High'
                  ? 'text-light-error dark:text-danger'
                  : effectiveLevel === 'Medium'
                  ? 'text-light-secondary dark:text-warning'
                  : 'text-light-primary dark:text-success'
              }`}
            >
              {defanged}
            </code>
            <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">
              Defanged for safe sharing
            </span>
          </div>

          {/* Key Triggered Signals 3-column Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-sm">
            <div className="bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md">
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-gutter-xs">
                Lookalike Match
              </span>
              <span className={`font-title text-title-sm block truncate ${lookalikeTextClass}`} title={lookalikeSummary}>
                {lookalikeSummary}
              </span>
            </div>

            <div className="bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md">
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-gutter-xs">
                Domain Age
              </span>
              <span
                className={`font-title text-title-sm tabular-nums block truncate ${
                  isYoungDomain
                    ? 'text-light-secondary dark:text-warning'
                    : 'text-light-on-surface dark:text-dark-on-surface'
                }`}
                title={domainAgeSummary}
              >
                {domainAgeSummary}
              </span>
            </div>

            <div className="bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md">
              <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-gutter-xs">
                Redirect Chain
              </span>
              <span
                className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface tabular-nums block truncate"
                title={redirectSummary}
              >
                {redirectSummary}
              </span>
            </div>
          </div>

          {/* Expandable Heuristic Rules & Scam Awareness Guidance */}
          <button
            type="button"
            onClick={() => setShowHeuristicDetails((prev) => !prev)}
            aria-expanded={showHeuristicDetails}
            className="w-full flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors cursor-pointer"
          >
            <span className="tabular-nums">
              Heuristic Rules ({assessment.indicators.length}) &amp; Scam Warnings ({scamReport.warnings.length})
            </span>
            <span
              className={`material-symbols-outlined text-[16px] transition-transform duration-state-change ${
                showHeuristicDetails ? 'rotate-180' : ''
              }`}
              aria-hidden="true"
            >
              expand_more
            </span>
          </button>

          {showHeuristicDetails && (
            <div className="flex flex-col gap-gutter-md pt-gutter-xs">
              {/* Triggered Heuristic Rules */}
              <div className="flex flex-col gap-gutter-sm">
                <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                  Triggered Structural Rules ({assessment.indicators.length})
                </span>
                {assessment.indicators.length === 0 ? (
                  <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                    No suspicious structural rules triggered locally. Note that clean structural scoring does not guarantee a site is trustworthy.
                  </div>
                ) : (
                  <div className="flex flex-col gap-gutter-xs">
                    {assessment.indicators.map((ind) => (
                      <div
                        key={ind.id}
                        className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm flex items-start justify-between gap-gutter-md"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-gutter-sm">
                            <span className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface">
                              Rule {ind.ruleNumber}: {ind.name}
                            </span>
                            {ind.evidence && (
                              <code className="font-mono text-mono-sm text-light-primary dark:text-dark-primary break-all">
                                {ind.evidence}
                              </code>
                            )}
                          </div>
                          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                            {ind.explanation}
                          </p>
                        </div>
                        <span className="font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-sm bg-warning-container text-on-warning-container border border-warning shrink-0 tabular-nums">
                          +{ind.points}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Brand & Domain Impersonation Analysis */}
              {impersonation && (
                <div className="flex flex-col gap-gutter-sm border-t border-light-outline-variant dark:border-dark-outline-variant pt-gutter-md">
                  <div className="flex items-center justify-between gap-gutter-sm">
                    <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                      Brand &amp; Domain Impersonation Analysis
                    </span>
                    <span className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface">
                      {impersonation.status}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-xs font-mono text-mono-sm">
                    <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                      <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                        Registrable (eTLD+1)
                      </span>
                      <span className="text-light-on-surface dark:text-dark-on-surface break-all">
                        {impersonation.registrableDomain || 'N/A'}
                      </span>
                    </div>
                    <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                      <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                        Target Brand
                      </span>
                      <span className="text-light-on-surface dark:text-dark-on-surface">
                        {impersonation.suspectedBrand || 'None detected'}
                      </span>
                    </div>
                    <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                      <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                        Official Domain
                      </span>
                      <span className="text-light-on-surface dark:text-dark-on-surface">
                        {impersonation.officialDomain || 'N/A'}
                      </span>
                    </div>
                  </div>
                  {impersonation.homoglyphDetails &&
                    impersonation.homoglyphDetails.deceptiveChars.length > 0 && (
                      <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-error dark:border-danger rounded-sm p-gutter-sm font-mono text-mono-sm text-light-error dark:text-danger">
                        Decoded: {impersonation.homoglyphDetails.decodedUnicode} → Normalized: {impersonation.homoglyphDetails.normalizedRepresentation}
                      </div>
                    )}
                </div>
              )}

              {/* Scam Awareness Warnings */}
              <div className="flex flex-col gap-gutter-sm border-t border-light-outline-variant dark:border-dark-outline-variant pt-gutter-md">
                <div className="flex items-center justify-between gap-gutter-sm">
                  <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                    Scam Awareness Guidance
                  </span>
                  <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
                    {scamReport.warnings.length} finding(s)
                  </span>
                </div>
                <p className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                  {scamReport.summaryGuidance}
                </p>
                {scamReport.warnings.map((warn) => {
                  const defaultOpen = warn.severity === 'critical';
                  const isOpen =
                    expandedWarnings[warn.id] !== undefined
                      ? expandedWarnings[warn.id]
                      : defaultOpen;
                  const sevBadge =
                    warn.severity === 'critical' || warn.severity === 'high'
                      ? 'bg-danger-container text-on-danger-container border-danger'
                      : warn.severity === 'medium'
                      ? 'bg-warning-container text-on-warning-container border-warning'
                      : 'bg-success-container text-on-success-container border-success';

                  return (
                    <div
                      key={warn.id}
                      className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-md flex flex-col gap-gutter-sm"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                        <span className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface">
                          {warn.title}
                        </span>
                        <span className={`font-label text-label-sm px-gutter-sm py-gutter-xs rounded-sm border ${sevBadge}`}>
                          {warn.severity.toUpperCase()} · {warn.confidence}
                        </span>
                      </div>

                      {warn.evidence && warn.evidence.length > 0 && (
                        <div className="font-mono text-mono-sm text-light-primary dark:text-dark-primary break-all">
                          {warn.evidence.join(' · ')}
                        </div>
                      )}

                      <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                        <strong className="text-light-on-surface dark:text-dark-on-surface">Action: </strong>
                        {warn.recommendedAction}
                      </p>

                      {(warn.explanation || warn.potentialScamScenario) && (
                        <div>
                          <button
                            type="button"
                            onClick={() => toggleWarningExpanded(warn.id, defaultOpen)}
                            aria-expanded={isOpen}
                            className="font-label text-label-sm text-light-primary dark:text-dark-primary hover:underline cursor-pointer"
                          >
                            {isOpen ? 'Hide technical context' : 'Show technical context'}
                          </button>
                          {isOpen && (
                            <div className="mt-gutter-xs space-y-1.5 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant border-t border-light-outline-variant dark:border-dark-outline-variant pt-gutter-xs">
                              {warn.explanation && <p>{warn.explanation}</p>}
                              {warn.potentialScamScenario && (
                                <p>
                                  <strong className="text-light-secondary dark:text-warning">Scenario: </strong>
                                  {warn.potentialScamScenario}
                                </p>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </section>

        {/* 2. URL Structure Breakdown */}
        <UrlStructurePanel
          scannedResult={scannedResult}
          impersonation={impersonation}
          copied={copiedRaw}
          onCopyUrl={handleCopyRaw}
        />

        {/* 3. Redirect Chain Inspector */}
        {redirectState.status !== 'idle' && (
          <article
            aria-labelledby="redirect-inspection-heading"
            className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
          >
            <header className="flex items-center justify-between gap-gutter-sm border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
              <div className="min-w-0">
                <h3
                  id="redirect-inspection-heading"
                  className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
                >
                  Redirect Chain Inspector
                </h3>
                <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                  Server-side HEAD/GET trace without executing page scripts
                </p>
              </div>
              <span
                role="status"
                className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface border border-light-outline-variant dark:border-dark-outline-variant font-mono text-mono-sm tabular-nums shrink-0"
              >
                {redirectState.status === 'checking'
                  ? 'Tracing...'
                  : redirectState.status === 'completed' && redirectState.data
                  ? `${redirectState.data.hops.length} hop(s)${redirectDurationMs > 0 ? ` · ${redirectDurationMs}ms` : ''}`
                  : 'Unavailable'}
              </span>
            </header>

            {redirectState.status === 'checking' && (
              <div className="py-gutter-md flex items-center gap-gutter-sm font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                <span className="material-symbols-outlined text-[18px] animate-spin text-light-primary dark:text-dark-primary" aria-hidden="true">
                  sync
                </span>
                <span>Analyzing HTTP redirect headers safely (max 5 hops, SSRF guards active)...</span>
              </div>
            )}

            {redirectState.status === 'unavailable' && (
              <div className="p-gutter-md rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                {redirectState.errorMessage || 'Redirect inspection service is temporarily offline.'}
              </div>
            )}

            {redirectState.status === 'completed' && redirectState.data && (
              <div className="flex flex-col gap-gutter-sm">
                {redirectState.data.hops.map((hop, idx) => {
                  const isLast = idx === redirectState.data!.hops.length - 1;
                  const isRedirectStatus = [301, 302, 303, 307, 308].includes(hop.statusCode);
                  const isBlocked = hop.statusCode === 0;
                  const hopDefanged = defangUrl(hop.url);

                  const statusChipClass = isBlocked
                    ? 'bg-danger-container text-on-danger-container border-danger'
                    : isRedirectStatus
                    ? 'bg-warning-container text-on-warning-container border-warning'
                    : 'bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface border-light-outline-variant dark:border-dark-outline-variant';

                  const hopRoleLabel = isBlocked
                    ? `Hop ${hop.hopIndex} · Blocked Destination`
                    : isRedirectStatus
                    ? `Hop ${hop.hopIndex} · Redirect Relay`
                    : isLast
                    ? `Hop ${hop.hopIndex} · Final Destination`
                    : `Hop ${hop.hopIndex} · Intermediate`;

                  return (
                    <div
                      key={hop.hopIndex}
                      className={`bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border rounded-sm p-gutter-md flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm transition-colors duration-state-change ${
                        isBlocked
                          ? 'border-light-error dark:border-danger'
                          : 'border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary'
                      }`}
                    >
                      <div className="flex items-center gap-gutter-md min-w-0">
                        <span
                          className={`font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-sm border shrink-0 tabular-nums ${statusChipClass}`}
                        >
                          {isBlocked ? 'BLK' : hop.statusCode}
                        </span>
                        <div className="min-w-0">
                          <span
                            className={`font-label text-label-sm block ${
                              isBlocked
                                ? 'text-light-error dark:text-danger'
                                : 'text-light-on-surface-variant dark:text-dark-on-surface-variant'
                            }`}
                          >
                            {hopRoleLabel} {hop.isHttps ? '· HTTPS' : '· HTTP'}
                          </span>
                          <span
                            className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate block"
                            title={hopDefanged}
                          >
                            {hopDefanged}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-gutter-sm shrink-0">
                        {hop.durationMs > 0 && (
                          <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
                            {hop.durationMs}ms
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={() => handleCopyHopUrl(hop.url, hop.hopIndex)}
                          aria-label={`Copy defanged URL for Hop ${hop.hopIndex}`}
                          className="p-gutter-xs rounded-sm border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-primary dark:hover:text-dark-primary transition-colors cursor-pointer"
                        >
                          <span className="material-symbols-outlined text-[14px]" aria-hidden="true">
                            {copiedHopIndex === hop.hopIndex ? 'check' : 'content_copy'}
                          </span>
                        </button>
                      </div>
                    </div>
                  );
                })}

                {redirectState.data.findings.length > 0 && (
                  <div className="bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm space-y-1">
                    {redirectState.data.findings.map((f) => (
                      <p key={f.id} className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                        <strong className="text-light-on-surface dark:text-dark-on-surface">{f.title}: </strong>
                        {f.description}
                      </p>
                    ))}
                  </div>
                )}
              </div>
            )}
          </article>
        )}
      </div>

      {/* Right Secondary Telemetry Column (4 cols / ~34%) */}
      <aside className="lg:col-span-4 flex flex-col gap-gutter-lg min-w-0">
        {/* 1. Multi-Source Threat Intelligence */}
        <article
          aria-labelledby="threat-intel-heading"
          className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
        >
          <header className="flex items-center justify-between border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
            <div>
              <h3
                id="threat-intel-heading"
                className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
              >
                Threat Intelligence
              </h3>
              <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                Multi-provider correlation
              </p>
            </div>
            <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
              hub
            </span>
          </header>

          {threatIntelState.status === 'checking' && (
            <div className="flex items-center gap-gutter-sm py-gutter-sm font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
              <span className="material-symbols-outlined text-[16px] animate-spin text-light-primary dark:text-dark-primary" aria-hidden="true">
                sync
              </span>
              <span>Querying threat feeds...</span>
            </div>
          )}

          {threatIntelState.status === 'error' && (
            <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-secondary dark:border-warning rounded-sm p-gutter-sm font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
              {threatIntelState.errorMessage || 'Threat intelligence correlation temporarily unavailable.'}
            </div>
          )}

          {threatIntelState.status === 'completed' && threatIntelState.data ? (
            <div className="flex flex-col gap-gutter-sm">
              {threatIntelState.data.providers.map((p) => {
                const badge = formatProviderBadge(p.status, p.threatTypes);
                return (
                  <div
                    key={p.providerId}
                    className="flex items-center justify-between gap-gutter-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm"
                  >
                    <span className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface truncate">
                      {p.providerName}
                    </span>
                    <span
                      className={`font-label text-label-sm px-gutter-sm py-gutter-xs rounded-sm border shrink-0 ${badge.cls}`}
                    >
                      {badge.text}
                    </span>
                  </div>
                );
              })}

              <button
                type="button"
                onClick={() => setShowIntelDetails((prev) => !prev)}
                aria-expanded={showIntelDetails}
                className="w-full flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors cursor-pointer"
              >
                <span className="tabular-nums">
                  {threatIntelState.data.assessment} ({threatIntelState.data.confidenceScore}/100)
                </span>
                <span
                  className={`material-symbols-outlined text-[16px] transition-transform duration-state-change ${
                    showIntelDetails ? 'rotate-180' : ''
                  }`}
                  aria-hidden="true"
                >
                  expand_more
                </span>
              </button>

              {showIntelDetails && (
                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm space-y-2 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                  <p className="text-light-on-surface dark:text-dark-on-surface">
                    {threatIntelState.data.summary}
                  </p>
                  {threatIntelState.data.providers.map((p) => (
                    <div key={p.providerId} className="border-t border-light-outline-variant/50 dark:border-dark-outline-variant/50 pt-1.5">
                      <span className="font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">
                        {p.providerName}
                      </span>
                      <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant ml-2 tabular-nums">
                        {p.responseTimeMs !== undefined ? `${p.responseTimeMs}ms` : ''}
                      </span>
                      {p.evidence.length > 0 && (
                        <p className="mt-0.5">{p.evidence[0]}</p>
                      )}
                    </div>
                  ))}
                  <p className="pt-1 border-t border-light-outline-variant/50 dark:border-dark-outline-variant/50">
                    {threatIntelState.data.disclaimer}
                  </p>
                </div>
              )}
            </div>
          ) : threatState.status !== 'idle' && threatIntelState.status !== 'checking' ? (
            <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm flex items-center justify-between gap-gutter-sm">
              <span className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface">
                Google Safe Browsing
              </span>
              <span className="font-label text-label-sm px-gutter-sm py-gutter-xs rounded-sm border border-light-outline-variant dark:border-dark-outline-variant text-light-on-surface-variant dark:text-dark-on-surface-variant">
                {threatState.status.replace('_', ' ').toUpperCase()}
              </span>
            </div>
          ) : null}
        </article>

        {/* 2. DNS & RDAP Reconnaissance */}
        <article
          aria-labelledby="recon-heading"
          className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
        >
          <header className="flex items-center justify-between border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
            <div>
              <h3
                id="recon-heading"
                className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
              >
                DNS &amp; RDAP Recon
              </h3>
              <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
                Domain registration &amp; records
              </p>
            </div>
            <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
              dns
            </span>
          </header>

          {reconState.status === 'checking' && (
            <div className="flex items-center gap-gutter-sm py-gutter-sm font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
              <span className="material-symbols-outlined text-[16px] animate-spin text-light-primary dark:text-dark-primary" aria-hidden="true">
                sync
              </span>
              <span>Resolving DNS &amp; RDAP...</span>
            </div>
          )}

          {reconState.status === 'error' && (
            <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
              {reconState.errorMessage || 'DNS and RDAP reconnaissance unavailable.'}
            </div>
          )}

          {reconState.status === 'completed' && reconState.data && (
            <>
              <div className="grid grid-cols-2 gap-gutter-sm">
                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                  <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                    Registered
                  </span>
                  <span
                    className={`font-mono text-mono-sm tabular-nums block truncate ${
                      isYoungDomain
                        ? 'text-light-secondary dark:text-warning'
                        : 'text-light-on-surface dark:text-dark-on-surface'
                    }`}
                  >
                    {reconState.data.rdap.registrationDate
                      ? new Date(reconState.data.rdap.registrationDate).toISOString().slice(0, 10)
                      : reconState.data.isIpAddress
                      ? 'Direct IP'
                      : 'Undisclosed'}
                  </span>
                </div>

                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                  <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                    Registrar
                  </span>
                  <span
                    className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate block"
                    title={reconState.data.rdap.registrar || 'Unavailable'}
                  >
                    {reconState.data.rdap.registrar || 'Unavailable'}
                  </span>
                </div>

                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                  <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                    IPv4 (A)
                  </span>
                  <span
                    className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface tabular-nums truncate block"
                    title={reconState.data.dns.aRecords[0] || reconState.data.dns.status}
                  >
                    {reconState.data.dns.aRecords[0] ||
                      (reconState.data.isIpAddress ? scannedResult.hostname : 'None resolved')}
                  </span>
                </div>

                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm">
                  <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block">
                    MX / Mail
                  </span>
                  <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate block">
                    {reconState.data.dns.hasMailExchange
                      ? `${reconState.data.dns.mxCount} MX configured`
                      : 'None configured'}
                  </span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setShowRdapRaw((prev) => !prev)}
                aria-expanded={showRdapRaw}
                className="w-full flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-light-surface-container dark:bg-dark-surface-container border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors transition-transform duration-state-change active:scale-[0.99] cursor-pointer"
              >
                <span>Raw Nameservers &amp; RDAP</span>
                <span
                  className={`material-symbols-outlined text-[16px] transition-transform duration-state-change ease-state-change ${
                    showRdapRaw ? 'rotate-180' : ''
                  }`}
                  aria-hidden="true"
                >
                  expand_more
                </span>
              </button>

              {showRdapRaw && (
                <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant space-y-1">
                  <div>DNS Status: {reconState.data.dns.status}</div>
                  <div>
                    IPv4 Count: {reconState.data.dns.aCount} · IPv6 Count: {reconState.data.dns.aaaaCount}
                  </div>
                  {reconState.data.dns.mxRecords[0]?.exchange && (
                    <div className="truncate">MX: {reconState.data.dns.mxRecords[0].exchange}</div>
                  )}
                  <div>RDAP Status: {reconState.data.rdap.status}</div>
                  {reconState.data.findings.map((finding) => (
                    <div key={finding.id} className="pt-1 border-t border-light-outline-variant/40 dark:border-dark-outline-variant/40">
                      {finding.title}: {finding.explanation}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </article>

        {/* 3. Sandboxed Screenshot Preview */}
        <ScreenshotPreviewCard targetUrl={scannedResult.normalizedUrl} />
      </aside>
    </div>
  );
}
