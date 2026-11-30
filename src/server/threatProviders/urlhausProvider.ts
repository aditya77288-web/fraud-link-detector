import { ThreatProvider, ProviderCheckOptions } from './baseProvider.js';
import { NormalizedProviderResult } from '../../types/threatIntel.js';

export class UrlhausProvider implements ThreatProvider {
  readonly id = 'urlhaus';
  readonly name = 'URLhaus (abuse.ch)';
  private static readonly ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';

  isConfigured(): boolean {
    // URLhaus provides an open public threat query API
    return true;
  }

  async checkUrl(url: string, options?: ProviderCheckOptions): Promise<NormalizedProviderResult> {
    const startTime = Date.now();
    const evaluatedAt = new Date().toISOString();
    const fetchFn = options?.fetchFn ?? fetch;
    const timeoutMs = options?.timeoutMs ?? 4000;

    try {
      const controller = new AbortController();
      let timeoutId: NodeJS.Timeout | undefined;

      // Combine user signal with timeout signal
      if (options?.signal) {
        options.signal.addEventListener('abort', () => controller.abort());
      }
      if (!options?.signal?.aborted) {
        timeoutId = setTimeout(() => controller.abort(), timeoutMs);
      } else {
        controller.abort();
      }

      const bodyData = new URLSearchParams();
      bodyData.append('url', url);

      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      };
      const apiKey = options?.apiKey ?? process.env.URLHAUS_API_KEY;
      if (apiKey?.trim()) {
        headers['Auth-Key'] = apiKey.trim();
      }

      let response: Response;
      try {
        response = await fetchFn(UrlhausProvider.ENDPOINT, {
          method: 'POST',
          headers,
          body: bodyData.toString(),
          signal: controller.signal,
        });
      } finally {
        if (timeoutId) clearTimeout(timeoutId);
      }

      const responseTimeMs = Date.now() - startTime;

      if (!response.ok) {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: [`URLhaus query returned HTTP status ${response.status}.`],
          evaluatedAt,
          error: `HTTP ${response.status}`,
          responseTimeMs,
        };
      }

      const json = await response.json() as {
        query_status?: string;
        threat?: string;
        url_status?: string;
        urlhaus_reference?: string;
        tags?: string[];
      };

      if (json.query_status === 'ok') {
        const threatType = json.threat || 'malware_url';
        const evidence: string[] = [
          `URLhaus (abuse.ch) verified this URL as an active malware distribution source (${threatType}).`,
          `URL status in feed: ${json.url_status || 'online'}.`,
        ];

        if (Array.isArray(json.tags) && json.tags.length > 0) {
          evidence.push(`Associated malware tags: ${json.tags.slice(0, 5).join(', ')}.`);
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: 'threat_detected',
          threatTypes: [threatType],
          confidence: 95,
          evidence,
          evaluatedAt,
          rawReference: json.urlhaus_reference,
          responseTimeMs,
        };
      }

      if (json.query_status === 'no_results') {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'clean',
          threatTypes: [],
          confidence: 75,
          evidence: ['No malware distribution records found in URLhaus (abuse.ch) database.'],
          evaluatedAt,
          responseTimeMs,
        };
      }

      return {
        providerId: this.id,
        providerName: this.name,
        status: 'clean',
        threatTypes: [],
        confidence: 70,
        evidence: [`URLhaus lookup reported status "${json.query_status}".`],
        evaluatedAt,
        responseTimeMs,
      };
    } catch (err: unknown) {
      const responseTimeMs = Date.now() - startTime;
      const isTimeout =
        err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const errorMsg = isTimeout
        ? 'URLhaus threat intelligence request timed out.'
        : err instanceof Error
        ? err.message
        : 'Network error connecting to URLhaus.';

      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: [`URLhaus check unavailable: ${errorMsg}`],
        evaluatedAt,
        error: errorMsg,
        responseTimeMs,
      };
    }
  }
}
