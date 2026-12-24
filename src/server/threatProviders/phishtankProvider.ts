import { ThreatProvider, ProviderCheckOptions, cancelProviderResponseBody, readLimitedProviderJson } from './baseProvider.js';
import { NormalizedProviderResult } from '../../types/threatIntel.js';

export class PhishtankProvider implements ThreatProvider {
  readonly id = 'phishtank';
  readonly name = 'PhishTank Community Feed';
  private static readonly ENDPOINT = 'https://checkurl.phishtank.com/checkurl/';

  // The individual Check URL endpoint supports keyless lookups. A key only
  // increases the rate limit, so this provider is available without one.
  isConfigured(): boolean {
    return true;
  }

  async checkUrl(url: string, options?: ProviderCheckOptions): Promise<NormalizedProviderResult> {
    const startTime = Date.now();
    const evaluatedAt = new Date().toISOString();
    const apiKey = options?.apiKey ?? process.env.PHISHTANK_API_KEY;

    const trimmedApiKey = apiKey?.trim();

    const fetchFn = options?.fetchFn ?? fetch;
    const timeoutMs = options?.timeoutMs ?? 4000;

    try {
      // Keep the deadline active through response-body parsing, not only until headers arrive.
      const requestSignal = options?.signal
        ? AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs);

      const bodyData = new URLSearchParams();
      bodyData.append('url', url);
      bodyData.append('format', 'json');
      if (trimmedApiKey) {
        bodyData.append('app_key', trimmedApiKey);
      }

      const response = await fetchFn(PhishtankProvider.ENDPOINT, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': 'phishtank/fraud-link-detector',
            Accept: 'application/json',
          },
          body: bodyData.toString(),
          signal: requestSignal,
        });
      const responseTimeMs = Date.now() - startTime;

      if (!response.ok) {
        await cancelProviderResponseBody(response);
        const isRateLimited = response.status === 509 || response.status === 429;
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: [
            isRateLimited
              ? `PhishTank rate limit reached (HTTP ${response.status}); retry later within the published limits.`
              : `PhishTank returned HTTP ${response.status}.`,
          ],
          evaluatedAt,
          error: isRateLimited ? `HTTP ${response.status} (rate limited)` : `HTTP ${response.status}`,
          responseTimeMs,
        };
      }

      const json = await readLimitedProviderJson(response) as {
        results?: {
          in_database?: boolean;
          valid?: boolean;
          verified?: boolean;
          phish_detail_page?: string;
          verified_at?: string;
        };
      };

      const res = json?.results;
      const parseFlag = (value: unknown): boolean | null => {
        if (value === true || value === 'y' || value === 'yes') return true;
        if (value === false || value === 'n' || value === 'no') return false;
        return null;
      };

      if (!res || typeof res !== 'object') {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: ['PhishTank returned an invalid response format.'],
          evaluatedAt,
          error: 'Invalid PhishTank response',
          responseTimeMs,
        };
      }

      const inDatabase = parseFlag(res.in_database);
      if (inDatabase === null) {
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: ['PhishTank response omitted a valid in_database flag.'],
          evaluatedAt,
          error: 'Invalid PhishTank in_database flag',
          responseTimeMs,
        };
      }

      if (inDatabase) {
        const isValid = parseFlag(res.valid);
        const isVerified = parseFlag(res.verified);
        if (isValid === true && isVerified === true) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'threat_detected',
            threatTypes: ['phishing'],
            confidence: 90,
            evidence: [
              'PhishTank verified active phishing URL in community feed.',
              res.verified_at ? `Verified at: ${res.verified_at}` : 'PhishTank community consensus: verified phishing',
            ],
            evaluatedAt,
            rawReference: res.phish_detail_page,
            responseTimeMs,
          };
        }

        if (isVerified === true && isValid === false) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'clean',
            threatTypes: [],
            confidence: 70,
            evidence: ['PhishTank reviewed a historical submission for this URL and marked it as not a phishing site.'],
            evaluatedAt,
            rawReference: res.phish_detail_page,
            responseTimeMs,
          };
        }

        if (isVerified === false) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'suspicious',
            threatTypes: ['unverified_phishing_submission'],
            confidence: 60,
            evidence: ['URL is present in PhishTank as an unverified submission pending community review.'],
            evaluatedAt,
            rawReference: res.phish_detail_page,
            responseTimeMs,
          };
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: 'unavailable',
          threatTypes: [],
          confidence: 0,
          evidence: ['PhishTank returned incomplete verification flags for a listed URL.'],
          evaluatedAt,
          error: 'Incomplete PhishTank verification flags',
          responseTimeMs,
        };
      }

      return {
        providerId: this.id,
        providerName: this.name,
        status: 'clean',
        threatTypes: [],
        confidence: 70,
        evidence: ['No phishing records found in PhishTank database.'],
        evaluatedAt,
        responseTimeMs,
      };
    } catch (err: unknown) {
      const responseTimeMs = Date.now() - startTime;
      const isTimeout =
        err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const errorMsg = isTimeout
        ? 'PhishTank request timed out.'
        : 'PhishTank request failed. Technical details were omitted.';

      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unavailable',
        threatTypes: [],
        confidence: 0,
        evidence: [`PhishTank check unavailable: ${errorMsg}`],
        evaluatedAt,
        error: errorMsg,
        responseTimeMs,
      };
    }
  }
}
