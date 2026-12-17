import type { ReconResult } from './recon.js';

export type ThreatProviderId =
  | 'google_safe_browsing'
  | 'urlhaus'
  | 'phishtank'
  | string;

export type ProviderThreatStatus =
  | 'clean'
  | 'threat_detected'
  | 'suspicious'
  | 'unconfigured'
  | 'unavailable';

export interface NormalizedProviderResult {
  providerId: ThreatProviderId;
  providerName: string;
  status: ProviderThreatStatus;
  threatTypes: string[];
  confidence: number; // Application-defined rule score (0-100), not a calibrated probability.
  evidence: string[];
  evaluatedAt: string;
  rawReference?: string;
  error?: string;
  responseTimeMs?: number;
}

export type OverallThreatAssessment =
  | 'Confirmed Threat'
  | 'High-Risk Intelligence Match'
  | 'Suspicious Intelligence'
  | 'Conflicting Intelligence'
  | 'No Known Threat Records'
  | 'Insufficient Intelligence'
  | 'Partially Available'
  | 'Intelligence Unavailable';

export interface InfrastructureCorrelation {
  domainAgeDays?: number;
  registrationDate?: string;
  isNewlyRegistered: boolean;
  isUltraRecent: boolean;
  dnsStatus: 'resolved' | 'no_records' | 'nxdomain' | 'unresolved';
  resolvedIps: string[];
  hasMailExchange: boolean;
  observations: string[];
}

export interface ThreatCorrelationReport {
  url: string;
  assessment: OverallThreatAssessment;
  confidenceScore: number; // Application-defined rule score (0-100), not a calibrated probability.
  summary: string;
  confirmedMaliciousCount: number;
  suspiciousSourceCount: number;
  cleanSourceCount: number;
  unavailableCount: number;
  unconfiguredCount: number;
  providers: NormalizedProviderResult[];
  infrastructureCorrelation: InfrastructureCorrelation;
  /** Full DNS/RDAP result used to build infrastructureCorrelation. */
  reconData?: ReconResult | null;
  evaluatedAt: string;
  disclaimer: string;
}

export interface ThreatIntelClientState {
  status: 'idle' | 'checking' | 'completed' | 'error';
  data: ThreatCorrelationReport | null;
  errorMessage?: string;
}
