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

/**
 * Release unread provider response streams on non-success status codes.
 * Provider error bodies are intentionally not parsed or exposed.
 */
export async function cancelProviderResponseBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // The stream may already be closed or errored; cleanup is best-effort.
  }
}

