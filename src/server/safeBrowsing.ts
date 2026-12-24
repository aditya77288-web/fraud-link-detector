import { Request, Response, NextFunction } from 'express';
import { createHash } from 'node:crypto';

export interface ThreatCheckResult {
  configured: boolean;
  checked?: boolean;
  isThreat?: boolean;
  threatTypes?: string[];
  cacheDuration?: string;
  evaluatedAt?: string;
  status?: string;
  message?: string;
  error?: string;
}

export interface UrlValidationResult {
  valid: boolean;
  sanitizedUrl?: string;
  error?: string;
  status?: number;
}

/**
 * Validates a user-provided URL string:
 * - Must be a non-empty string
 * - Maximum length: 2048 characters
 * - Protocol must be http or https
 * - Strips any embedded username/password before sending upstream
 */
export function validateThreatCheckUrl(rawInput: unknown): UrlValidationResult {
  if (rawInput === undefined || rawInput === null || typeof rawInput !== 'string') {
    return {
      valid: false,
      error: 'URL is required and must be a valid string.',
      status: 400,
    };
  }

  const trimmed = rawInput.trim();
  if (trimmed.length === 0) {
    return {
      valid: false,
      error: 'URL cannot be empty.',
      status: 400,
    };
  }

  if (trimmed.length > 2048) {
    return {
      valid: false,
      error: 'URL exceeds maximum permitted length of 2048 characters.',
      status: 400,
    };
  }

  try {
    const parsed = new URL(trimmed);

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        error: `Unsupported protocol scheme "${parsed.protocol}". Only HTTP and HTTPS are permitted.`,
        status: 400,
      };
    }

    if (!parsed.hostname || parsed.hostname.length === 0) {
      return {
        valid: false,
        error: 'URL must contain a valid hostname.',
        status: 400,
      };
    }

    // Sanitize by removing embedded user credentials to prevent leaking auth info upstream
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
    }

    return {
      valid: true,
      sanitizedUrl: parsed.href,
    };
  } catch {
    return {
      valid: false,
      error: 'Invalid URL format.',
      status: 400,
    };
  }
}

/**
 * Canonicalize client IP addresses for rate-limit keying so IPv4-mapped IPv6
 * representations (dotted, expanded, or hex) share the same bucket as IPv4.
 */
export function canonicalizeClientIp(raw: string): string {
  const normalized = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!normalized) return 'unknown';

  // Direct dotted IPv4-mapped IPv6 (e.g. ::ffff:198.51.100.42 or 0:0:0:0:0:ffff:198.51.100.42)
  const dottedMapped = normalized.match(/^(?:::ffff:|(?:0{1,4}:){5}0*ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dottedMapped) return dottedMapped[1];

  // Canonical hex IPv4-mapped IPv6 (e.g. ::ffff:c633:642a or 0::ffff:c633:642a)
  if (normalized.includes(':')) {
    let input = normalized;
    if (input.includes('.')) {
      const separator = input.lastIndexOf(':');
      const octets = input.slice(separator + 1).split('.').map(Number);
      if (octets.length === 4 && octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255)) {
        const high = ((octets[0] << 8) | octets[1]).toString(16);
        const low = ((octets[2] << 8) | octets[3]).toString(16);
        input = `${input.slice(0, separator + 1)}${high}:${low}`;
      }
    }
    const halves = input.split('::');
    if (halves.length <= 2) {
      const left = halves[0] ? halves[0].split(':') : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
      const missing = 8 - left.length - right.length;
      if ((halves.length === 1 && missing === 0) || (halves.length === 2 && missing >= 1)) {
        const groups = halves.length === 1 ? left : [...left, ...Array(missing).fill('0'), ...right];
        if (groups.length === 8 && groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))) {
          const isMapped =
            groups.slice(0, 5).every((group) => parseInt(group, 16) === 0) &&
            parseInt(groups[5], 16) === 0xffff;
          if (isMapped) {
            const high = parseInt(groups[6], 16);
            const low = parseInt(groups[7], 16);
            return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
          }
        }
      }
    }
  }

  return normalized;
}

/**
 * Rate limit requests by client IP. Use Upstash Redis when configured for shared
 * counters across instances; otherwise fall back to a bounded local counter.
 */
export function createRateLimiter(maxRequests = 60, windowMs = 60000, maxClientRecords = 10000) {
  const clients = new Map<string, { count: number; resetTime: number }>();
  const redisUrlValue = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const redisToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  let redisUrl: URL | undefined;

  try {
    if (redisUrlValue && redisToken) {
      redisUrl = new URL(redisUrlValue);
      if (redisUrl.protocol !== 'https:') redisUrl = undefined;
    }
  } catch {
    redisUrl = undefined;
  }

  const redisConfigIncomplete = Boolean(redisUrlValue || redisToken) && !(redisUrl && redisToken);
  const script = "local count=redis.call('INCR',KEYS[1]); if count==1 then redis.call('PEXPIRE',KEYS[1],ARGV[1]) end; return {count,redis.call('PTTL',KEYS[1])}";

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, record] of clients.entries()) {
      if (now > record.resetTime) clients.delete(ip);
    }
  }, Math.max(windowMs, 30000));
  cleanupTimer.unref();

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const clientIp = canonicalizeClientIp(req.ip || req.socket.remoteAddress || 'unknown');

    if (redisConfigIncomplete) {
      res.status(503).json({
        error: 'Shared rate limiting is not configured. Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN.',
      });
      return;
    }

    if (redisUrl && redisToken) {
      try {
        const ipDigest = createHash('sha256').update(clientIp).digest('hex');
        const key = `fraud-link-detector:rate:${maxRequests}:${windowMs}:${ipDigest}`;
        const redisResponse = await fetch(`${redisUrl.origin}/`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${redisToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(['EVAL', script, '1', key, String(windowMs)]),
          signal: AbortSignal.timeout(2000),
        });
        if (!redisResponse.ok) throw new Error(`Redis returned HTTP ${redisResponse.status}`);
        const payload = await redisResponse.json() as { result?: unknown };
        const result = payload.result;
        if (
          !Array.isArray(result) ||
          typeof result[0] !== 'number' ||
          typeof result[1] !== 'number' ||
          !Number.isInteger(result[0]) ||
          result[0] < 1 ||
          !Number.isFinite(result[1])
        ) {
          throw new Error('Redis returned an invalid rate-limit result');
        }

        const [count, ttl] = result;
        if (count > maxRequests) {
          res.setHeader('Retry-After', String(Math.max(1, Math.ceil(ttl / 1000))));
          res.status(429).json({ error: 'Too many requests. Please try again later.' });
          return;
        }
        next();
        return;
      } catch {
        res.status(503).json({ error: 'Rate limiting is temporarily unavailable. Please try again later.' });
        return;
      }
    }

    const now = Date.now();
    const clientRecord = clients.get(clientIp);
    if (!clientRecord || now > clientRecord.resetTime) {
      if (clients.size >= maxClientRecords) {
        // Only expired records are safe to evict. Removing active records here
        // would let a stream of new IPs reset other clients' rate-limit counters.
        for (const [ip, record] of clients.entries()) {
          if (now > record.resetTime) clients.delete(ip);
          if (clients.size < maxClientRecords) break;
        }
      }
      if (clients.size >= maxClientRecords) {
        res.status(503).json({ error: 'Rate limiter is at capacity. Please retry shortly.' });
        return;
      }
      clients.set(clientIp, { count: 1, resetTime: now + windowMs });
      next();
      return;
    }

    if (clientRecord.count >= maxRequests) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((clientRecord.resetTime - now) / 1000))));
      res.status(429).json({ error: 'Too many requests. Please try again later.' });
      return;
    }

    clientRecord.count += 1;
    next();
  };
}

/**
 * Queries the official Google Safe Browsing v5 urls:search API.
 * Method: GET https://safebrowsing.googleapis.com/v5/urls:search?urls=...&key=...&alt=json
 * Never logs or exposes the API key or sensitive parameters.
 */
function isJsonContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(';', 1)[0].trim().toLowerCase();
  return mediaType === 'application/json' || mediaType.endsWith('+json');
}

const MAX_SAFE_BROWSING_RESPONSE_BYTES = 128 * 1024;

async function readLimitedSafeBrowsingBytes(response: globalThis.Response): Promise<Uint8Array> {
  const contentLength = response.headers.get('content-length');
  if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > MAX_SAFE_BROWSING_RESPONSE_BYTES) {
    try { await response.body?.cancel(); } catch {}
    throw new Error('Safe Browsing response exceeded the maximum size limit.');
  }
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > MAX_SAFE_BROWSING_RESPONSE_BYTES) {
      throw new Error('Safe Browsing response exceeded the maximum size limit.');
    }
    return bytes;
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
      if (total > MAX_SAFE_BROWSING_RESPONSE_BYTES) {
        await reader.cancel('Safe Browsing response exceeded the maximum size limit.');
        throw new Error('Safe Browsing response exceeded the maximum size limit.');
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
  return bytes;
}

type ProtoField = { number: number; wireType: number; value: bigint | Uint8Array };

function readProtoVarint(bytes: Uint8Array, state: { offset: number }): bigint {
  let value = 0n;
  for (let shift = 0n; shift < 70n; shift += 7n) {
    if (state.offset >= bytes.length) throw new Error('Truncated protobuf varint');
    const byte = bytes[state.offset++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value;
  }
  throw new Error('Invalid protobuf varint');
}

function readProtoFields(bytes: Uint8Array): ProtoField[] {
  const fields: ProtoField[] = [];
  const state = { offset: 0 };
  while (state.offset < bytes.length) {
    const key = readProtoVarint(bytes, state);
    const number = Number(key >> 3n);
    const wireType = Number(key & 7n);
    if (number === 0) throw new Error('Invalid protobuf field number');
    let value: bigint | Uint8Array;
    if (wireType === 0) {
      value = readProtoVarint(bytes, state);
    } else if (wireType === 1) {
      if (state.offset + 8 > bytes.length) throw new Error('Truncated protobuf fixed64');
      value = bytes.slice(state.offset, state.offset + 8);
      state.offset += 8;
    } else if (wireType === 2) {
      const length = readProtoVarint(bytes, state);
      if (length > BigInt(bytes.length - state.offset)) throw new Error('Truncated protobuf field');
      const end = state.offset + Number(length);
      value = bytes.slice(state.offset, end);
      state.offset = end;
    } else if (wireType === 5) {
      if (state.offset + 4 > bytes.length) throw new Error('Truncated protobuf fixed32');
      value = bytes.slice(state.offset, state.offset + 4);
      state.offset += 4;
    } else {
      throw new Error('Unsupported protobuf wire type');
    }
    fields.push({ number, wireType, value });
  }
  return fields;
}

const SAFE_BROWSING_THREAT_TYPES: Record<number, string> = {
  1: 'MALWARE',
  2: 'SOCIAL_ENGINEERING',
  3: 'UNWANTED_SOFTWARE',
  4: 'POTENTIALLY_HARMFUL_APPLICATION',
};

function parseSafeBrowsingProto(bytes: Uint8Array): {
  threats: Array<{ threatTypes: string[] }>;
  cacheDuration?: string;
} {
  const fields = readProtoFields(bytes);
  const threats: Array<{ threatTypes: string[] }> = [];
  let cacheDuration: string | undefined;

  for (const field of fields) {
    if (field.number === 1 && field.wireType === 2) {
      const nested = readProtoFields(field.value as Uint8Array);
      const threatValues: number[] = [];
      for (const threatField of nested) {
        if (threatField.number === 2 && threatField.wireType === 0) {
          threatValues.push(Number(threatField.value));
        } else if (threatField.number === 2 && threatField.wireType === 2) {
          const packed = threatField.value as Uint8Array;
          const state = { offset: 0 };
          while (state.offset < packed.length) threatValues.push(Number(readProtoVarint(packed, state)));
        }
      }
      threats.push({
        threatTypes: Array.from(new Set(threatValues.map((value) =>
          SAFE_BROWSING_THREAT_TYPES[value] || `UNKNOWN_THREAT_TYPE_${value}`
        ))),
      });
    } else if (field.number === 2 && field.wireType === 2) {
      const durationFields = readProtoFields(field.value as Uint8Array);
      let seconds = 0n;
      let nanos = 0n;
      for (const durationField of durationFields) {
        if (durationField.number === 1 && durationField.wireType === 0) {
          seconds = BigInt.asIntN(64, durationField.value as bigint);
        } else if (durationField.number === 2 && durationField.wireType === 0) {
          nanos = BigInt.asIntN(32, durationField.value as bigint);
        }
      }
      if (nanos <= -1_000_000_000n || nanos >= 1_000_000_000n) {
        throw new Error('Invalid protobuf duration nanos');
      }
      const fraction = nanos === 0n ? '' : `.${String(nanos < 0n ? -nanos : nanos).padStart(9, '0').replace(/0+$/, '')}`;
      cacheDuration = `${seconds}${fraction}s`;
    }
  }

  return { threats, cacheDuration };
}

function isProtobufContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(';', 1)[0].trim().toLowerCase();
  return mediaType === 'application/x-protobuf' || mediaType === 'application/protobuf';
}

export async function querySafeBrowsing(
  sanitizedUrl: string,
  apiKey?: string,
  fetchFn: typeof fetch = fetch,
  options?: { signal?: AbortSignal; timeoutMs?: number }
): Promise<{ status: number; body: ThreatCheckResult }> {
  // If key is not configured, return an unconfigured fallback without erroring or inventing data
  if (!apiKey || !apiKey.trim()) {
    return {
      status: 200,
      body: {
        configured: false,
        status: 'unconfigured',
        message: 'Threat intelligence service is not configured on this server.',
      },
    };
  }

  const endpointUrl = new URL('https://safebrowsing.googleapis.com/v5/urls:search');
  endpointUrl.searchParams.append('urls', sanitizedUrl);
  endpointUrl.searchParams.append('key', apiKey.trim());
  const endpoint = endpointUrl.toString();

  const controller = new AbortController();
  const timeoutMs = options?.timeoutMs ?? 5000;
  const onAbort = () => controller.abort(options?.signal?.reason);
  if (options?.signal?.aborted) {
    controller.abort(options.signal.reason);
  } else {
    options?.signal?.addEventListener('abort', onAbort, { once: true });
  }
  const timeoutId = setTimeout(
    () => controller.abort(new DOMException('The operation timed out.', 'TimeoutError')),
    timeoutMs
  );

  try {
    const response = await fetchFn(endpoint, {
      method: 'GET',
      headers: { Accept: 'application/x-protobuf' },
      redirect: 'manual',
      signal: controller.signal,
    });

    const returnUnavailable = (): { status: number; body: ThreatCheckResult } => ({
      status: 502,
      body: {
        configured: true,
        checked: false,
        error: 'Threat intelligence service is temporarily unavailable.',
      },
    });

    if (!response.ok) {
      let errorCategory = 'UPSTREAM_ERROR';
      let errorDetail = '';
      let errorCode = response.status;
      let errorStatus = '';
      let errorMessage = '';
      const contentType = response.headers.get('content-type');

      if (!isJsonContentType(contentType)) {
        const safeContentType = (contentType || 'missing')
          .replace(/[^a-zA-Z0-9.+-]/g, '')
          .slice(0, 80);
        console.error(
          `Google Safe Browsing diagnostic classification [UNEXPECTED_CONTENT_TYPE]: HTTP ${response.status} (content type: ${safeContentType})`
        );
        try { await response.body?.cancel(); } catch {}
        return returnUnavailable();
      }

      try {
        const errorBytes = await readLimitedSafeBrowsingBytes(response);
        const errorJson = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(errorBytes)) as {
          error?: { code?: number; message?: string; status?: string };
        };
        if (errorJson?.error) {
          errorCode = errorJson.error.code || response.status;
          errorStatus = errorJson.error.status || '';
          errorMessage = errorJson.error.message || '';

          const lowerMsg = errorMessage.toLowerCase();
          const lowerStatus = errorStatus.toLowerCase();
          const hasReason = (reason: string) =>
            lowerMsg.includes(reason.toLowerCase()) ||
            lowerStatus.includes(reason.toLowerCase());

          if (hasReason('SERVICE_DISABLED') || lowerMsg.includes('not enabled') || lowerStatus === 'service_disabled') {
            errorCategory = 'API_NOT_ENABLED';
          } else if (
            hasReason('API_KEY_INVALID') ||
            hasReason('INVALID_API_KEY') ||
            lowerMsg.includes('api key not valid') ||
            lowerMsg.includes('api_key_invalid')
          ) {
            errorCategory = 'API_KEY_INVALID';
          } else if (
            hasReason('KEY_RESTRICTIONS') ||
            hasReason('API_KEY_RESTRICTED') ||
            lowerMsg.includes('restricted') ||
            lowerMsg.includes('restriction')
          ) {
            errorCategory = 'KEY_RESTRICTIONS';
          } else if (errorCode === 429 || hasReason('RESOURCE_EXHAUSTED') || lowerMsg.includes('quota') || lowerStatus === 'resource_exhausted') {
            errorCategory = 'QUOTA_EXCEEDED';
          } else if (errorCode === 400 || hasReason('INVALID_ARGUMENT') || lowerMsg.includes('invalid argument') || lowerStatus === 'invalid_argument') {
            errorCategory = 'INVALID_ARGUMENT';
          } else if (errorCode === 403 || hasReason('PERMISSION_DENIED') || lowerStatus === 'permission_denied') {
            errorCategory = 'PERMISSION_DENIED';
          }

          const sanitizedMsg = errorMessage
            .replace(/key=[^&\s]+/gi, 'key=[REDACTED]')
            .replace(/https?:\/\/[^\s]+/gi, '[URL_REDACTED]');
          errorDetail = ` (${errorStatus || errorCode}: ${sanitizedMsg})`;
        }
      } catch {
        errorCategory = 'MALFORMED_JSON';
        errorDetail = ' (upstream error response was not valid JSON)';
      }

      console.error(`Google Safe Browsing diagnostic classification [${errorCategory}]: HTTP ${response.status}${errorDetail}`);
      return returnUnavailable();
    }

    const successContentType = response.headers.get('content-type');
    let data: {
      threats?: Array<{ url?: string; threatTypes?: string[] }>;
      cacheDuration?: string;
    };

    if (isJsonContentType(successContentType)) {
      try {
        const bytes = await readLimitedSafeBrowsingBytes(response);
        const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Invalid Safe Browsing response object');
        }
        const candidate = parsed as {
          threats?: unknown;
          cacheDuration?: unknown;
        };
        if (
          (candidate.threats !== undefined &&
            (!Array.isArray(candidate.threats) ||
              candidate.threats.some((threat) =>
                !threat ||
                typeof threat !== 'object' ||
                Array.isArray(threat) ||
                !Array.isArray((threat as { threatTypes?: unknown }).threatTypes) ||
                (threat as { threatTypes: unknown[] }).threatTypes.length === 0 ||
                !(threat as { threatTypes: unknown[] }).threatTypes.every(
                  (type) => typeof type === 'string' && type.trim().length > 0
                )
              ))) ||
          (candidate.cacheDuration !== undefined && typeof candidate.cacheDuration !== 'string')
        ) {
          throw new Error('Invalid Safe Browsing response schema');
        }
        data = candidate as typeof data;
      } catch {
        console.error('Google Safe Browsing diagnostic classification [MALFORMED_JSON]: HTTP 200 (response body or schema was invalid)');
        return returnUnavailable();
      }
    } else if (isProtobufContentType(successContentType)) {
      try {
        const bytes = await readLimitedSafeBrowsingBytes(response);
        data = parseSafeBrowsingProto(bytes);
      } catch {
        console.error('Google Safe Browsing diagnostic classification [MALFORMED_PROTOBUF]: HTTP 200 (response body was not valid protobuf)');
        return returnUnavailable();
      }
    } else {
      const safeContentType = (successContentType || 'missing')
        .replace(/[^a-zA-Z0-9.+-]/g, '')
        .slice(0, 80);
      console.error(
        `Google Safe Browsing diagnostic classification [UNEXPECTED_CONTENT_TYPE]: HTTP ${response.status} (content type: ${safeContentType})`
      );
      try { await response.body?.cancel(); } catch {}
      return returnUnavailable();
    }

    const threats = Array.isArray(data.threats) ? data.threats : [];
    const isThreat = threats.length > 0;
    const threatTypes: string[] = Array.from(
      new Set(
        threats
          .flatMap((t) => (Array.isArray(t.threatTypes) ? t.threatTypes : []))
          .filter(Boolean)
      )
    );

    return {
      status: 200,
      body: {
        configured: true,
        checked: true,
        isThreat,
        threatTypes,
        cacheDuration: data.cacheDuration,
        evaluatedAt: new Date().toISOString(),
      },
    };
  } catch (err: unknown) {
    const isTimeout =
      err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    const errorCategory = isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR';
    // Transport errors can include the full request URL, including the API key.
    // Log only the classification; never reflect raw exception text into server logs.
    console.error(`Google Safe Browsing diagnostic classification [${errorCategory}]: request failed; details omitted`);

    return {
      status: isTimeout ? 504 : 502,
      body: {
        configured: true,
        checked: false,
        error: isTimeout
          ? 'Threat intelligence request timed out.'
          : 'Threat intelligence service is temporarily unavailable.',
      },
    };
  } finally {
    clearTimeout(timeoutId);
    options?.signal?.removeEventListener('abort', onAbort);
  }
}
