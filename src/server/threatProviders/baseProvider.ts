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


export const MAX_THREAT_PROVIDER_JSON_BYTES = 128 * 1024;

/**
 * Parse provider JSON with a hard streamed byte ceiling. Content-Length is only
 * an early rejection hint; the streamed count is authoritative.
 */
export async function readLimitedProviderJson(
  response: Response,
  maxBytes: number = MAX_THREAT_PROVIDER_JSON_BYTES
): Promise<unknown> {
  const contentLength = response.headers.get('content-length');
  if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > maxBytes) {
    await cancelProviderResponseBody(response);
    throw new Error('Provider response exceeded the maximum size limit.');
  }

  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      throw new Error('Provider response exceeded the maximum size limit.');
    }
    return JSON.parse(text) as unknown;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Provider response exceeded the maximum size limit.');
        throw new Error('Provider response exceeded the maximum size limit.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
}
