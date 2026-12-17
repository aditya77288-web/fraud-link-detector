import {
  ThreatCorrelationReport,
  NormalizedProviderResult,
  OverallThreatAssessment,
  InfrastructureCorrelation,
} from '../types/threatIntel.js';
import { ThreatProvider, getDefaultThreatProviders } from './threatProviders/index.js';
import { ReconResult } from '../types/recon.js';

export interface CorrelateThreatOptions {
  providers?: ThreatProvider[];
  fetchFn?: typeof fetch;
  reconData?: ReconResult | null;
  /** Allows reconnaissance to run concurrently with provider checks. */
  reconDataPromise?: Promise<ReconResult | null>;
  timeoutMs?: number;
  apiKeyOverrides?: Record<string, string>;
}

export const THREAT_INTEL_DISCLAIMER =
  'Threat intelligence records reflect cataloged indicators from monitored security feeds. The displayed score is a rule-based summary, not a calibrated probability. Feeds may overlap in coverage and are not necessarily statistically independent. The absence of threat records does not guarantee that a link is safe, as zero-day exploits, fast-flux domains, and targeted spear-phishing campaigns may not yet be indexed.';

/**
 * Builds infrastructure correlation data based on available DNS and RDAP reconnaissance.
 * Note: Infrastructure attributes (e.g. newly registered domain) alone NEVER classify
 * a domain as malicious; they provide objective contextual intelligence.
 */
export function buildInfrastructureCorrelation(
  hostname: string,
  reconData?: ReconResult | null
): InfrastructureCorrelation {
  const observations: string[] = [];
  const rdap = reconData?.rdap;
  const dns = reconData?.dns;

  const domainAgeDays = typeof rdap?.domainAgeDays === 'number' ? rdap.domainAgeDays : undefined;
  const registrationDate = rdap?.registrationDate;
  const isNewlyRegistered = Boolean(domainAgeDays !== undefined && domainAgeDays <= 30);
  const isUltraRecent = Boolean(domainAgeDays !== undefined && domainAgeDays <= 7);

  if (isUltraRecent && domainAgeDays !== undefined) {
    observations.push(
      `Domain was registered ${domainAgeDays} day(s) ago (ultra-recent; high statistical correlation with disposable phishing/malware campaigns).`
    );
  } else if (isNewlyRegistered && domainAgeDays !== undefined) {
    observations.push(
      `Domain was registered ${domainAgeDays} day(s) ago (newly registered domain under 30 days).`
    );
  } else if (domainAgeDays !== undefined) {
    observations.push(`Established domain: registered ${domainAgeDays} days ago.`);
  }

  const resolvedIps: string[] = [
    ...(dns?.aRecords || []),
    ...(dns?.aaaaRecords || []),
  ];

  let dnsStatus: InfrastructureCorrelation['dnsStatus'] = 'unresolved';
  if (dns) {
    if (dns.status === 'nxdomain') {
      dnsStatus = 'nxdomain';
      observations.push('Domain fails DNS resolution (NXDOMAIN: domain does not exist in DNS).');
    } else if (dns.status === 'nodata' || (dns.aCount === 0 && dns.aaaaCount === 0)) {
      dnsStatus = 'no_records';
      observations.push('Domain has no active A or AAAA address records in DNS.');
    } else if (resolvedIps.length > 0) {
      dnsStatus = 'resolved';
      observations.push(
        `Domain resolves to ${resolvedIps.length} active IP address(es) (${resolvedIps.slice(0, 3).join(', ')}${resolvedIps.length > 3 ? '...' : ''}).`
      );
    }
  }

  const hasMailExchange = Boolean(dns?.hasMailExchange);
  if (dns && !hasMailExchange) {
    observations.push('Domain has no Mail Exchange (MX) records configured.');
  }

  if (reconData?.isIpAddress) {
    observations.push(`Target uses a direct numeric IP address (${hostname}) rather than a domain name.`);
  }

  return {
    domainAgeDays,
    registrationDate,
    isNewlyRegistered,
    isUltraRecent,
    dnsStatus,
    resolvedIps,
    hasMailExchange,
    observations,
  };
}

/**
 * Executes multi-provider threat intelligence collection, normalizes responses,
 * resolves intelligence consensus/conflicts, and correlates with domain infrastructure.
 */
export async function correlateThreatIntelligence(
  url: string,
  options?: CorrelateThreatOptions
): Promise<ThreatCorrelationReport> {
  const evaluatedAt = new Date().toISOString();
  const providers = options?.providers ?? getDefaultThreatProviders();
  const timeoutMs = options?.timeoutMs ?? 4000;

  let hostname = '';
  try {
    hostname = new URL(url).hostname;
  } catch {
    hostname = url;
  }

  // 1. Concurrently query all threat intelligence providers with controlled timeouts
  const checkPromises = providers.map(async (provider) => {
    try {
      const apiKey = options?.apiKeyOverrides?.[provider.id];
      return await provider.checkUrl(url, {
        signal: AbortSignal.timeout(timeoutMs),
        fetchFn: options?.fetchFn,
        apiKey,
        timeoutMs,
      });
    } catch (err: unknown) {
      const isTimeout =
        err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const errorMsg = isTimeout
        ? `${provider.name} request timed out (${timeoutMs}ms limit).`
        : err instanceof Error
        ? err.message
        : 'Unknown provider execution failure.';

      const result: NormalizedProviderResult = {
        providerId: provider.id,
        providerName: provider.name,
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: [`${provider.name} query failed: ${errorMsg}`],
        evaluatedAt,
        error: errorMsg,
      };
      return result;
    }
  });

  const settled = await Promise.allSettled(checkPromises);
  const normalizedProviders: NormalizedProviderResult[] = settled.map((item, index) => {
    if (item.status === 'fulfilled') {
      return item.value;
    }
    const provider = providers[index];
    return {
      providerId: provider?.id || `provider_${index}`,
      providerName: provider?.name || 'Unknown Provider',
      status: 'unavailable',
      threatTypes: [],
      confidence: 0,
      evidence: ['Provider rejected unexpectedly.'],
      evaluatedAt,
      error: item.reason instanceof Error ? item.reason.message : 'Execution rejected',
    };
  });

  // 2. Count provider response classifications
  let confirmedMaliciousCount = 0;
  let suspiciousSourceCount = 0;
  let cleanSourceCount = 0;
  let unavailableCount = 0;
  let unconfiguredCount = 0;

  for (const p of normalizedProviders) {
    if (p.status === 'threat_detected') confirmedMaliciousCount += 1;
    else if (p.status === 'suspicious') suspiciousSourceCount += 1;
    else if (p.status === 'clean') cleanSourceCount += 1;
    else if (p.status === 'unavailable') unavailableCount += 1;
    else if (p.status === 'unconfigured') unconfiguredCount += 1;
  }

  // 3. Correlate findings, detect conflicts, and derive overall threat assessment
  let assessment: OverallThreatAssessment;
  let confidenceScore = 0;
  let summary = '';

  const activeProvidersCount = confirmedMaliciousCount + suspiciousSourceCount + cleanSourceCount;

  if (confirmedMaliciousCount >= 2) {
    // Multiple configured feeds report a threat; feed independence is not assumed.
    assessment = 'Confirmed Threat';
    confidenceScore = Math.min(100, Math.max(92, 85 + confirmedMaliciousCount * 5));
    const maliciousNames = normalizedProviders
      .filter((p) => p.status === 'threat_detected')
      .map((p) => p.providerName);
    summary = `Multiple threat intelligence feeds (${maliciousNames.join(', ')}) report this URL as an active malicious threat. Feed coverage may overlap.`;
  } else if (confirmedMaliciousCount === 1) {
    const maliciousProvider = normalizedProviders.find((p) => p.status === 'threat_detected');
    const providerName = maliciousProvider?.providerName || 'Threat Feed';

    if (cleanSourceCount >= 1) {
      // Conflict: one provider detected a threat, but another found no record
      // Clean records NEVER override confirmed malicious findings!
      assessment = 'Conflicting Intelligence';
      confidenceScore = 75;
      summary = `Divergent threat intelligence: ${providerName} flagged this destination as an active threat, while other responding source(s) reported no current listing. In security analysis, clean records from one database do not negate confirmed threat records from another.`;
    } else {
      // 1 threat detected, others unconfigured or unavailable
      assessment = 'High-Risk Intelligence Match';
      confidenceScore = 85;
      summary = `A verified threat intelligence feed (${providerName}) flagged this URL as an active threat.`;
    }
  } else if (suspiciousSourceCount >= 1) {
    assessment = 'Suspicious Intelligence';
    confidenceScore = Math.min(75, 50 + suspiciousSourceCount * 15);
    summary = `${suspiciousSourceCount} threat intelligence source(s) flagged suspicious or unverified phishing indicators for this address.`;
  } else if (cleanSourceCount > 0) {
    if (unavailableCount === 0 && unconfiguredCount === 0) {
      assessment = 'No Known Threat Records';
      confidenceScore = Math.min(75, 50 + cleanSourceCount * 10);
      summary = `None of the active threat intelligence providers (${cleanSourceCount} queried) currently catalog threat records for this destination. Note: This does not guarantee safety, as novel, targeted, or zero-day links may not yet be indexed.`;
    } else {
      assessment = 'Partially Available';
      confidenceScore = Math.min(60, 40 + cleanSourceCount * 10);
      const unavailableNote = unavailableCount > 0
        ? `${unavailableCount} feed(s) were temporarily unreachable`
        : '';
      const unconfiguredNote = unconfiguredCount > 0
        ? `${unconfiguredCount} feed(s) are not configured`
        : '';
      const gaps = [unavailableNote, unconfiguredNote].filter(Boolean).join(' and ');
      summary = `Partial threat intelligence available: responding provider(s) found no active threat records, but ${gaps}.`;
    }
  } else {
    // No clean, no suspicious, no confirmed threat
    if (unavailableCount > 0) {
      assessment = 'Intelligence Unavailable';
      confidenceScore = 0;
      summary = 'External threat intelligence feeds are temporarily unreachable. Local heuristic analysis remains fully active.';
    } else {
      assessment = 'Insufficient Intelligence';
      confidenceScore = 0;
      summary = 'No external threat intelligence providers are configured on this server. Running in offline structural heuristic mode.';
    }
  }

  // Safety invariant: Ensure confidenceScore is strictly bounded [0, 100]
  confidenceScore = Math.min(100, Math.max(0, Math.round(confidenceScore)));

  // If no active providers succeeded, confidence is strictly 0
  if (activeProvidersCount === 0) {
    confidenceScore = 0;
  }

  // 4. Build infrastructure correlation
  const reconData = options?.reconData ?? (options?.reconDataPromise
    ? await options.reconDataPromise.catch(() => null)
    : null);
  const infrastructureCorrelation = buildInfrastructureCorrelation(
    hostname,
    reconData
  );

  return {
    url,
    assessment,
    confidenceScore,
    summary,
    confirmedMaliciousCount,
    suspiciousSourceCount,
    cleanSourceCount,
    unavailableCount,
    unconfiguredCount,
    providers: normalizedProviders,
    infrastructureCorrelation,
    evaluatedAt,
    disclaimer: THREAT_INTEL_DISCLAIMER,
  };
}
