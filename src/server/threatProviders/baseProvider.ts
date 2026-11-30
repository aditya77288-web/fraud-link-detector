import {
  NormalizedProviderResult,
  ThreatProviderId,
} from '../../types/threatIntel.js';

export interface ProviderCheckOptions {
  signal?: AbortSignal;
  fetchFn?: typeof fetch;
  apiKey?: string;
  timeoutMs?: number;
}

export interface ThreatProvider {
  readonly id: ThreatProviderId;
  readonly name: string;
  isConfigured(): boolean;
  checkUrl(url: string, options?: ProviderCheckOptions): Promise<NormalizedProviderResult>;
}
