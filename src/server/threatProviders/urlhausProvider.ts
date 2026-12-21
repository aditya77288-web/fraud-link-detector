import { ThreatProvider, ProviderCheckOptions, cancelProviderResponseBody, readLimitedProviderJson } from './baseProvider.js';
import { NormalizedProviderResult } from '../../types/threatIntel.js';

export class UrlhausProvider implements ThreatProvider {
  readonly id = 'urlhaus';
  readonly name = 'URLhaus (abuse.ch)';
  private static readonly ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';

  isConfigured(): boolean {
    // URLhaus Community API requires an abuse.ch Auth-Key.
    return Boolean(process.env.URLHAUS_API_KEY?.trim());
  }

  async checkUrl(url: string, options?: ProviderCheckOptions): Promise<NormalizedProviderResult> {
    const startTime = Date.now();
    const evaluatedAt = new Date().toISOString();
    const fetchFn = options?.fetchFn ?? fetch;
    const timeoutMs = options?.timeoutMs ?? 4000;
    const apiKey = options?.apiKey ?? process.env.URLHAUS_API_KEY;

    if (!apiKey?.trim()) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unconfigured',
        threatTypes: [],
        confidence: 0,
        evidence: ['URLhaus Auth-Key is not configured on this server.'],
        evaluatedAt,
        responseTimeMs: 0,
      };
    }

    try {
      // Keep the deadline active through response-body parsing, not only until headers arrive.
      const requestSignal = options?.signal
        ? AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs);

      const bodyData = new URLSearchParams();
      bodyData.append('url', url);

      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      };
      headers['Auth-Key'] = apiKey.trim();

      const response = await fetchFn(UrlhausProvider.ENDPOINT, {
          method: 'POST',
          headers,
          body: bodyData.toString(),
          signal: requestSignal,
        });
      const responseTimeMs = Date.now() - startTime;

      if (!response.ok) {
        await cancelProviderResponseBody(response);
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

      const json: unknown = await readLimitedProviderJson(response);
      if (
        !json ||
        typeof json !== 'object' ||
        typeof (json as { query_status?: unknown }).query_status !== 'string'
      ) {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: ['URLhaus returned an invalid response format.'],
          evaluatedAt,
          error: 'Invalid URLhaus response',
          responseTimeMs,
        };
      }
      const data = json as {
        query_status: string;
        threat?: string;
        url_status?: string;
        urlhaus_reference?: string;
        tags?: string[];
      };

      if (data.query_status === 'ok') {
        const threatType = data.threat || 'malware_url';
        const feedUrlStatus = data.url_status === 'online' || data.url_status === 'offline'
          ? data.url_status
          : 'not specified';
        const evidence: string[] = [
          `URLhaus (abuse.ch) lists this URL as a malware distribution source (${threatType}).`,
          feedUrlStatus === 'offline'
            ? 'URL status in feed: offline. This does not establish that the destination is currently serving malware.'
            : `URL status in feed: ${feedUrlStatus}.`,
        ];

        if (Array.isArray(data.tags) && data.tags.length > 0) {
          evidence.push(`Associated malware tags: ${data.tags.slice(0, 5).join(', ')}.`);
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: 'threat_detected',
          threatTypes: [threatType],
          confidence: 95,
          evidence,
          evaluatedAt,
          rawReference: data.urlhaus_reference,
          responseTimeMs,
        };
      }

      if (data.query_status === 'no_results') {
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
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: ['URLhaus returned an unrecognized query status.'],
        evaluatedAt,
        error: 'Unrecognized URLhaus query status.',
        responseTimeMs,
      };
    } catch (err: unknown) {
      const responseTimeMs = Date.now() - startTime;
      const isTimeout =
        err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const errorMsg = isTimeout
        ? 'URLhaus threat intelligence request timed out.'
        : 'URLhaus request failed. Technical details were omitted.';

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
