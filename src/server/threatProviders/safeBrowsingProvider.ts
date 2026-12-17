import { ThreatProvider, ProviderCheckOptions } from './baseProvider.js';
import { NormalizedProviderResult } from '../../types/threatIntel.js';
import { querySafeBrowsing } from '../safeBrowsing.js';

export class SafeBrowsingProvider implements ThreatProvider {
  readonly id = 'google_safe_browsing';
  readonly name = 'Google Safe Browsing v5';

  isConfigured(): boolean {
    return Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim());
  }

  async checkUrl(url: string, options?: ProviderCheckOptions): Promise<NormalizedProviderResult> {
    const startTime = Date.now();
    const evaluatedAt = new Date().toISOString();
    const apiKey = options?.apiKey ?? process.env.GOOGLE_SAFE_BROWSING_API_KEY;

    try {
      const result = await querySafeBrowsing(url, apiKey, options?.fetchFn, {
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      });
      const responseTimeMs = Date.now() - startTime;

      if (!result.body.configured || result.body.status === 'unconfigured') {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unconfigured',
          threatTypes: [],
          confidence: 0,
          evidence: ['Google Safe Browsing API key is not configured on this server.'],
          evaluatedAt,
          responseTimeMs,
        };
      }

      if (result.status === 200 && result.body.checked) {
        if (result.body.isThreat) {
          const types = result.body.threatTypes && result.body.threatTypes.length > 0
            ? result.body.threatTypes
            : ['THREAT_MATCH'];
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'threat_detected',
            threatTypes: types,
            confidence: 92,
            evidence: [
              `Google Safe Browsing v5 flagged this URL as an active threat (${types.join(', ')}).`,
            ],
            evaluatedAt,
            responseTimeMs,
          };
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: 'clean',
          threatTypes: [],
          confidence: 75,
          evidence: ['No threat records found in Google Safe Browsing database.'],
          evaluatedAt,
          responseTimeMs,
        };
      }

      // If status != 200 or error returned
      const errorMsg = result.body.error || 'Safe Browsing check failed.';
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: [`Google Safe Browsing unavailable: ${errorMsg}`],
        evaluatedAt,
        error: errorMsg,
        responseTimeMs,
      };
    } catch (err: unknown) {
      const responseTimeMs = Date.now() - startTime;
      const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const errorMsg = isTimeout
        ? 'Safe Browsing request timed out.'
        : 'Safe Browsing request failed. Technical details were omitted.';
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: [`Google Safe Browsing check failed: ${errorMsg}`],
        evaluatedAt,
        error: errorMsg,
        responseTimeMs,
      };
    }
  }
}
