import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateThreatCheckUrl,
  querySafeBrowsing,
  createRateLimiter,
  canonicalizeClientIp,
} from './server/safeBrowsing.js';
import http from 'node:http';
import { createApp } from './server/app.js';
import { performRdapLookup } from './server/dnsRecon.js';

const SERVER_BASE = 'http://localhost:3000';

test('createRateLimiter: Rejects a partially configured Upstash URL instead of silently using local counters', async () => {
  const originalUrl = process.env.UPSTASH_REDIS_REST_URL;
  const originalToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  const originalFetch = globalThis.fetch;
  let fetchCalled = false;
  process.env.UPSTASH_REDIS_REST_URL = 'https://example.upstash.io';
  delete process.env.UPSTASH_REDIS_REST_TOKEN;
  globalThis.fetch = (async () => {
    fetchCalled = true;
    return new Response(JSON.stringify({ result: [1, 60000] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const limiter = createRateLimiter(3, 60_000);
    let nextCalled = false;
    let statusCode = 200;
    let responseBody: unknown;
    const req = { ip: '198.51.100.20', socket: { remoteAddress: '198.51.100.20' } } as unknown as Parameters<typeof limiter>[0];
    const res = {
      status(code: number) { statusCode = code; return this; },
      json(body: unknown) { responseBody = body; return this; },
      setHeader() { return this; },
    } as unknown as Parameters<typeof limiter>[1];

    await limiter(req, res, (() => { nextCalled = true; }) as Parameters<typeof limiter>[2]);

    assert.equal(statusCode, 503);
    assert.equal(nextCalled, false);
    assert.equal(fetchCalled, false);
    assert.deepEqual(responseBody, {
      error: 'Shared rate limiting is not configured. Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN.',
    });
  } finally {
    globalThis.fetch = originalFetch;
    if (originalUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = originalUrl;
    if (originalToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = originalToken;
  }
});

test('createRateLimiter: Uses Upstash REST counters when both credentials are configured', async () => {
  const originalUrl = process.env.UPSTASH_REDIS_REST_URL;
  const originalToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  const originalFetch = globalThis.fetch;
  let requestUrl = '';
  let requestAuthorization = '';
  let requestBody = '';
  process.env.UPSTASH_REDIS_REST_URL = 'https://example.upstash.io';
  process.env.UPSTASH_REDIS_REST_TOKEN = 'test-upstash-token';
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    requestUrl = String(input);
    requestAuthorization = new Headers(init?.headers).get('Authorization') || '';
    requestBody = String(init?.body || '');
    return new Response(JSON.stringify({ result: [1, 60000] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const limiter = createRateLimiter(3, 60_000);
    let nextCalled = false;
    let statusCode = 200;
    const req = { ip: '198.51.100.21', socket: { remoteAddress: '198.51.100.21' } } as unknown as Parameters<typeof limiter>[0];
    const res = {
      status(code: number) { statusCode = code; return this; },
      json() { return this; },
      setHeader() { return this; },
    } as unknown as Parameters<typeof limiter>[1];

    await limiter(req, res, (() => { nextCalled = true; }) as Parameters<typeof limiter>[2]);

    assert.equal(statusCode, 200);
    assert.equal(nextCalled, true);
    assert.equal(requestUrl, 'https://example.upstash.io/');
    assert.equal(requestAuthorization, 'Bearer test-upstash-token');
    const redisCommand = JSON.parse(requestBody) as string[];
    assert.equal(redisCommand[0], 'EVAL');
    assert.equal(redisCommand[2], '1');
    assert.equal(redisCommand[4], '60000');
  } finally {
    globalThis.fetch = originalFetch;
    if (originalUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = originalUrl;
    if (originalToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = originalToken;
  }
});

test('createRateLimiter: Does not evict active client counters when the local table is full', async () => {
  const limiter = createRateLimiter(3, 60_000, 2);

  const request = async (ip: string) => {
    let nextCalled = false;
    let statusCode = 200;
    let responseBody: unknown;
    const req = { ip, socket: { remoteAddress: ip } } as unknown as Parameters<typeof limiter>[0];
    const res = {
      status(code: number) { statusCode = code; return this; },
      json(body: unknown) { responseBody = body; return this; },
      setHeader() { return this; },
    } as unknown as Parameters<typeof limiter>[1];
    const next = (() => { nextCalled = true; }) as Parameters<typeof limiter>[2];
    await limiter(req, res, next);
    return { nextCalled, statusCode, responseBody };
  };

  assert.equal((await request('198.51.100.10')).nextCalled, true);
  assert.equal((await request('198.51.100.11')).nextCalled, true);

  const overflow = await request('198.51.100.12');
  assert.equal(overflow.statusCode, 503);
  assert.equal(overflow.nextCalled, false);
  assert.deepEqual(overflow.responseBody, { error: 'Rate limiter is at capacity. Please retry shortly.' });

  // Existing clients retain their counters; an unrelated new IP cannot reset them.
  const existingClient = await request('198.51.100.10');
  assert.equal(existingClient.statusCode, 200);
  assert.equal(existingClient.nextCalled, true);
});

// 1. Existing Health Endpoint Test
test('GET /api/health returns status ok and service identifier', async () => {
  const response = await fetch(`${SERVER_BASE}/api/health`);
  assert.equal(response.status, 200);

  const data = await response.json();
  assert.equal(data.status, 'ok');
  assert.equal(data.service, 'fraud-link-detector-api');
});

// 2. Missing API Key Test (via HTTP endpoint)
test('POST /api/threat-check: Returns unconfigured response when API key is missing', async () => {
  // Ensure the environment variable is not set during this test
  const originalKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;

  try {
    const response = await fetch(`${SERVER_BASE}/api/threat-check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com/test' }),
    });

    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.configured, false);
    assert.equal(data.status, 'unconfigured');
    assert.ok(data.message.includes('not configured'));
  } finally {
    if (originalKey) {
      process.env.GOOGLE_SAFE_BROWSING_API_KEY = originalKey;
    }
  }
});

// 3. Empty URL Test
test('POST /api/threat-check: Rejects empty or missing URL with HTTP 400', async () => {
  const emptyRes = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '' }),
  });
  assert.equal(emptyRes.status, 400);
  const emptyData = await emptyRes.json();
  assert.ok(emptyData.error.includes('empty') || emptyData.error.includes('required'));

  const missingRes = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(missingRes.status, 400);
});

// 4. Invalid URL Format Test
test('POST /api/threat-check: Rejects malformed URL with HTTP 400', async () => {
  const response = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'invalid URL with spaces and symbols ::::' }),
  });

  assert.equal(response.status, 400);
  const data = await response.json();
  assert.ok(data.error.includes('Invalid') || data.error.includes('URL'));
});

// 5. Unsupported Protocol Test
test('POST /api/threat-check: Rejects unsupported protocols (javascript:, ftp:, file:)', async () => {
  const jsRes = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'javascript:alert(1)' }),
  });
  assert.equal(jsRes.status, 400);
  const jsData = await jsRes.json();
  assert.ok(jsData.error.includes('protocol'));

  const ftpRes = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'ftp://ftp.example.com/file.zip' }),
  });
  assert.equal(ftpRes.status, 400);
});

// 6. Size Limit Test (> 2048 characters)
test('POST /api/threat-check: Rejects URL exceeding 2048 characters with HTTP 400', async () => {
  const oversizedUrl = 'https://example.com/path?' + 'a'.repeat(2040);
  assert.ok(oversizedUrl.length > 2048);

  const response = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: oversizedUrl }),
  });

  assert.equal(response.status, 400);
  const data = await response.json();
  assert.ok(data.error.includes('2048'));
});

// 7. Unit Validation: Authority credentials stripping
test('validateThreatCheckUrl removes embedded user credentials before sending upstream', () => {
  const result = validateThreatCheckUrl('https://admin:secretPass@192.0.2.1/login');
  assert.equal(result.valid, true);
  assert.ok(!result.sanitizedUrl?.includes('admin'));
  assert.ok(!result.sanitizedUrl?.includes('secretPass'));
  assert.equal(result.sanitizedUrl, 'https://192.0.2.1/login');
});

// 8. Mocked Upstream Tests: Safe handling of threat detection, clean results, and errors
test('querySafeBrowsing: Mocked upstream v5 threat match returns isThreat true', async () => {
  const mockFetch: typeof fetch = async (url, options) => {
    // Assert request is GET with correct v5 URL search parameter and key
    assert.ok(typeof url === 'string');
    assert.ok(url.startsWith('https://safebrowsing.googleapis.com/v5/urls:search?'));
    assert.deepEqual(new URL(url).searchParams.getAll('urls'), ['https://malicious-phish.net/login']);
    assert.equal(new URL(url).searchParams.has('urls[]'), false);
    assert.equal(new URL(url).searchParams.has('alt'), false);
    assert.equal(new Headers(options?.headers).get('accept'), 'application/x-protobuf');
    assert.equal(options?.method, 'GET');
    assert.ok(url.includes('key=test-fake-key'));

    return new Response(
      JSON.stringify({
        threats: [
          {
            url: 'https://malicious-phish.net/login',
            threatTypes: ['SOCIAL_ENGINEERING'],
          },
        ],
        cacheDuration: '300s',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const result = await querySafeBrowsing('https://malicious-phish.net/login', 'test-fake-key', mockFetch);
  assert.equal(result.status, 200);
  assert.equal(result.body.configured, true);
  assert.equal(result.body.checked, true);
  assert.equal(result.body.isThreat, true);
  assert.deepEqual(result.body.threatTypes, ['SOCIAL_ENGINEERING']);
  assert.equal(result.body.cacheDuration, '300s');
});

test('querySafeBrowsing: Mocked upstream v5 multiple threat types returns deduplicated list', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        threats: [
          {
            url: 'https://multi-threat.net/',
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING'],
          },
          {
            url: 'https://multi-threat.net/path',
            threatTypes: ['MALWARE', 'UNWANTED_SOFTWARE'],
          },
        ],
        cacheDuration: '60s',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const result = await querySafeBrowsing('https://multi-threat.net/', 'test-fake-key', mockFetch);
  assert.equal(result.status, 200);
  assert.equal(result.body.isThreat, true);
  assert.deepEqual(result.body.threatTypes?.sort(), ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'].sort());
});

test('querySafeBrowsing: Mocked upstream v5 clean result returns isThreat false', async () => {
  const mockFetch: typeof fetch = async (url) => {
    assert.ok(typeof url === 'string');
    assert.deepEqual(new URL(url).searchParams.getAll('urls'), ['https://clean-example.com/about']);
    assert.equal(new URL(url).searchParams.has('urls[]'), false);

    return new Response(JSON.stringify({ threats: [], cacheDuration: '3600s' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const result = await querySafeBrowsing('https://clean-example.com/about', 'test-fake-key', mockFetch);
  assert.equal(result.status, 200);
  assert.equal(result.body.configured, true);
  assert.equal(result.body.checked, true);
  assert.equal(result.body.isThreat, false);
  assert.deepEqual(result.body.threatTypes, []);
  assert.equal(result.body.cacheDuration, '3600s');
});

test('querySafeBrowsing: Requests and parses Safe Browsing protobuf responses', async () => {
  const mockFetch: typeof fetch = async (_url, options) => {
    assert.equal(options?.method, 'GET');
    const headers = new Headers(options?.headers);
    assert.equal(headers.get('accept'), 'application/x-protobuf');
    return new Response(new Uint8Array([0x12, 0x02, 0x08, 0x01]), {
      status: 200,
      headers: { 'Content-Type': 'application/x-protobuf' },
    });
  };

  const result = await querySafeBrowsing('https://example.com/', 'test-fake-key', mockFetch);
  assert.equal(result.status, 200);
  assert.equal(result.body.configured, true);
  assert.equal(result.body.checked, true);
  assert.equal(result.body.isThreat, false);
  assert.equal(result.body.cacheDuration, '1s');
});

test('querySafeBrowsing: Reports malformed JSON as unavailable rather than clean', async () => {
  const mockFetch: typeof fetch = async () => new Response('not-json', {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });

  const result = await querySafeBrowsing('https://example.com/', 'test-fake-key', mockFetch);
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.isThreat, undefined);
  assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
});

test('querySafeBrowsing: Reports non-object JSON primitive body as unavailable rather than clean', async () => {
  const mockFetch: typeof fetch = async () => new Response('"unexpected-string-primitive"', {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });

  const result = await querySafeBrowsing('https://example.com/', 'test-fake-key', mockFetch);
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.isThreat, undefined);
  assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
});


test('querySafeBrowsing: rejects oversized successful JSON responses without reporting clean', async () => {
  let cancelled = false;
  const oversized = new Uint8Array(128 * 1024 + 1).fill(0x20);
  const result = await querySafeBrowsing('https://example.com', 'test-fake-key', async () =>
    new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(oversized); },
      cancel() { cancelled = true; },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  );
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.isThreat, undefined);
  assert.equal(cancelled, true);
});

test('querySafeBrowsing: rejects oversized upstream error JSON without parsing it', async () => {
  const oversized = new Uint8Array(128 * 1024 + 1).fill(0x20);
  const result = await querySafeBrowsing('https://example.com', 'test-fake-key', async () =>
    new Response(oversized, { status: 403, headers: { 'Content-Type': 'application/json' } })
  );
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
});

test('querySafeBrowsing: Mocked upstream 500 error returns generic temporary unavailability error without leaking key or raw upstream message', async () => {
  const mockFetch: typeof fetch = async (url, options) => {
    assert.equal(options?.method, 'GET');
    assert.ok(typeof url === 'string');
    assert.ok(url.includes('/v5/urls:search'));
    assert.deepEqual(new URL(url).searchParams.getAll('urls'), ['https://example.com']);
    assert.equal(new URL(url).searchParams.has('urls[]'), false);
    return new Response(JSON.stringify({ error: { code: 400, message: 'Invalid argument: raw upstream error detail' } }), { status: 400, headers: { 'Content-Type': 'application/json' } });
  };

  const result = await querySafeBrowsing('https://example.com', 'test-fake-key', mockFetch);
  assert.equal(result.status, 502);
  assert.equal(result.body.configured, true);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
  assert.ok(!JSON.stringify(result.body).includes('test-fake-key'));
  assert.ok(!JSON.stringify(result.body).includes('raw upstream error detail'));
});

test('querySafeBrowsing: Mocked timeout error returns safe 504 without crashing', async () => {
  const mockFetch: typeof fetch = async () => {
    const error = new Error('The operation was aborted');
    error.name = 'TimeoutError';
    throw error;
  };

  const result = await querySafeBrowsing('https://example.com', 'test-fake-key', mockFetch);
  assert.equal(result.status, 504);
  assert.equal(result.body.configured, true);
  assert.equal(result.body.checked, false);
  assert.ok(result.body.error?.includes('timed out'));
});

test('querySafeBrowsing: thrown transport errors do not expose request URLs or API keys in logs', async () => {
  const secretUrl = 'https://safebrowsing.googleapis.com/v5/urls:search?key=secret-api-key-12345&urls=https%3A%2F%2Fprivate.example%2Freset%3Ftoken%3Dprivate-token-67890';
  const mockFetch: typeof fetch = async () => {
    throw new Error(`fetch failed for ${secretUrl}`);
  };
  const captured: string[] = [];
  const originalError = console.error;
  console.error = (...args: unknown[]) => captured.push(args.join(' '));

  try {
    const result = await querySafeBrowsing(
      'https://private.example/reset?token=private-token-67890',
      'secret-api-key-12345',
      mockFetch
    );
    assert.equal(result.status, 502);
    assert.equal(result.body.checked, false);
    const logs = captured.join(' ');
    assert.ok(!logs.includes('secret-api-key-12345'));
    assert.ok(!logs.includes('private-token-67890'));
    assert.ok(!logs.includes('private.example'));
    assert.ok(logs.includes('NETWORK_ERROR'));
  } finally {
    console.error = originalError;
  }
});

// 12. POST /api/recon Integration Tests
test('POST /api/recon: Rejects empty or missing URL with HTTP 400', async () => {
  const response = await fetch(`${SERVER_BASE}/api/recon`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '' }),
  });
  assert.equal(response.status, 400);
});

test('POST /api/recon: Rejects unsupported protocol (javascript:, ftp:)', async () => {
  const response = await fetch(`${SERVER_BASE}/api/recon`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'javascript:alert(1)' }),
  });
  assert.equal(response.status, 400);
});

test('POST /api/recon: Handles direct IP address safely', async () => {
  const response = await fetch(`${SERVER_BASE}/api/recon`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://192.0.2.1:8080/login' }),
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.isIpAddress, true);
  assert.equal(data.hostname, '192.0.2.1');
  assert.equal(data.dns.status, 'skipped');
  assert.equal(data.rdap.status, 'skipped');
});

test('POST /api/recon: Detects special-use / loopback destination and blocks outbound query', async () => {
  const response = await fetch(`${SERVER_BASE}/api/recon`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://localhost:3000/test' }),
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.isSpecialUse, true);
  assert.equal(data.rdap.status, 'skipped');
});

// 12. POST /api/redirect-chain Integration Tests
test('POST /api/redirect-chain: Rejects empty URL with HTTP 400', async () => {
  const response = await fetch(`${SERVER_BASE}/api/redirect-chain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '' }),
  });
  assert.equal(response.status, 400);
});

test('POST /api/redirect-chain: Rejects unsupported protocol (javascript:, ftp:)', async () => {
  const response = await fetch(`${SERVER_BASE}/api/redirect-chain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'javascript:alert(1)' }),
  });
  assert.equal(response.status, 400);
});

test('POST /api/redirect-chain: Rejects loopback address (127.0.0.1) with BLOCKED_SPECIAL_USE_IP', async () => {
  const response = await fetch(`${SERVER_BASE}/api/redirect-chain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://127.0.0.1:8080/admin' }),
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.status, 'BLOCKED_SPECIAL_USE_IP');
  assert.equal(data.totalRedirects, 0);
  assert.equal(data.hops[0].statusCode, 0);
});

test('POST /api/redirect-chain: Rejects private RFC 1918 destination (192.168.1.1)', async () => {
  const response = await fetch(`${SERVER_BASE}/api/redirect-chain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://192.168.1.1/setup' }),
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.status, 'BLOCKED_SPECIAL_USE_IP');
});

// 13. Security Headers and Cache-Control
test('API Security Headers: Endpoints include protective headers and Cache-Control: no-store', async () => {
  const response = await fetch(`${SERVER_BASE}/api/health`);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(response.headers.get('x-frame-options'), 'SAMEORIGIN');
  assert.equal(response.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.equal(response.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
  assert.equal(response.headers.get('x-powered-by'), null);
  assert.equal(response.headers.get('cache-control'), 'no-store');

  const reconRes = await fetch(`${SERVER_BASE}/api/recon`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://127.0.0.1/test' }),
  });
  assert.equal(reconRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(reconRes.headers.get('cache-control'), 'no-store');

  // Verify error responses (HTTP 400) also carry Cache-Control: no-store
  const errRes = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '' }),
  });
  assert.equal(errRes.status, 400);
  assert.equal(errRes.headers.get('cache-control'), 'no-store');
  assert.equal(errRes.headers.get('x-content-type-options'), 'nosniff');
});

// 14. RDAP States and Safe Browsing Error Handling
test('performRdapLookup: distinguishes available state when registration date is present', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        events: [{ eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' }],
        entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Test Registrar']]] }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'available');
  assert.equal(result.registrationDate, '2020-01-01T00:00:00Z');
  assert.equal(result.registrar, 'Test Registrar');
});

test('performRdapLookup: distinguishes redacted state when explicit redaction metadata is present', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        events: [],
        entities: [],
        remarks: [{ description: ['redacted under privacy policy'] }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'redacted');
});

test('performRdapLookup: distinguishes unavailable state when registration date is missing and no explicit redaction metadata is present', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        events: [],
        entities: [],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'unavailable');
});

test('performRdapLookup: distinguishes unsupported state on 404', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response('Not Found', { status: 404 });
  };
  const result = await performRdapLookup('example.test', mockFetch);
  assert.equal(result.status, 'unsupported');
});

test('performRdapLookup: distinguishes timeout state', async () => {
  const mockFetch: typeof fetch = async () => {
    const err = new Error('Timeout');
    err.name = 'TimeoutError';
    throw err;
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'timeout');
});

test('performRdapLookup: distinguishes HTTP_ERROR on 500', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response('Server Error', { status: 500, headers: { 'Content-Type': 'text/plain' } });
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('HTTP error 500'));
});

test('performRdapLookup: distinguishes MALFORMED_JSON on invalid json', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response('Not JSON', { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const result = await performRdapLookup('example.com', mockFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('Invalid RDAP JSON'));
});

test('querySafeBrowsing: classifies all error categories co-safeguarding secrets and returning generic frontend error', async () => {
  const testCases = [
    { status: 403, body: { error: { code: 403, status: 'SERVICE_DISABLED', message: 'Safe Browsing API is not enabled' } } },
    { status: 403, body: { error: { code: 403, status: 'API_KEY_INVALID', message: 'API key not valid. Please pass a valid API key.' } } },
    { status: 403, body: { error: { code: 403, status: 'PERMISSION_DENIED', message: 'API key restricted by HTTP referrers' } } },
    { status: 429, body: { error: { code: 429, status: 'RESOURCE_EXHAUSTED', message: 'Quota exceeded for quota metric' } } },
    { status: 400, body: { error: { code: 400, status: 'INVALID_ARGUMENT', message: 'Invalid argument value' } } },
    { status: 403, body: { error: { code: 403, status: 'PERMISSION_DENIED', message: 'Caller does not have permission' } } },
  ];

  for (const tc of testCases) {
    const mockFetch: typeof fetch = async () => {
      return new Response(JSON.stringify(tc.body), { status: tc.status, headers: { 'Content-Type': 'application/json' } });
    };
    const result = await querySafeBrowsing('https://secret-target.com/path', 'secret-api-key-12345', mockFetch);
    assert.equal(result.status, 502);
    assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
    assert.ok(!JSON.stringify(result.body).includes('secret-api-key-12345'));
    assert.ok(!JSON.stringify(result.body).includes('secret-target.com'));
  }
});

test('querySafeBrowsing: handles non-JSON upstream error responses (HTML/text) safely without leaking secrets', async () => {
  const nonJsonBodies = [
    { status: 502, text: '<html><head><title>502 Bad Gateway</title></head><body>Bad Gateway</body></html>' },
    { status: 500, text: 'Internal Server Error' },
    { status: 503, text: 'Service Unavailable' },
  ];

  for (const tc of nonJsonBodies) {
    const mockFetch: typeof fetch = async () => {
      return new Response(tc.text, {
        status: tc.status,
        headers: { 'Content-Type': 'text/html' },
      });
    };

    const result = await querySafeBrowsing(
      'https://confidential-user-domain.org/login?token=sensitive-123',
      'super-secret-google-api-key-999',
      mockFetch
    );

    assert.equal(result.status, 502);
    assert.equal(result.body.configured, true);
    assert.equal(result.body.checked, false);
    assert.equal(result.body.error, 'Threat intelligence service is temporarily unavailable.');
    assert.ok(!JSON.stringify(result.body).includes('super-secret-google-api-key-999'));
    assert.ok(!JSON.stringify(result.body).includes('confidential-user-domain.org'));
    assert.ok(!JSON.stringify(result.body).includes('sensitive-123'));
    assert.ok(!JSON.stringify(result.body).includes('Bad Gateway'));
  }
});








test('API unknown routes return JSON 404 instead of frontend HTML', async () => {
  const response = await fetch(`${SERVER_BASE}/api/not-a-real-endpoint`);
  assert.equal(response.status, 404);
  assert.match(response.headers.get('content-type') || '', /application\/json/);
  assert.deepEqual(await response.json(), { error: 'API endpoint not found.' });
});

test('API oversized JSON bodies return 413', async () => {
  const response = await fetch(`${SERVER_BASE}/api/threat-check`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://example.com/', extra: 'x'.repeat(110 * 1024) }),
  });
  assert.equal(response.status, 413);
  assert.deepEqual(await response.json(), { error: 'Request body exceeds the 100 KB limit.' });
});


test('querySafeBrowsing: rejects oversized successful protobuf responses without reporting clean', async () => {
  let cancelled = false;
  const oversized = new Uint8Array(128 * 1024 + 1).fill(0);
  const result = await querySafeBrowsing('https://example.com', 'test-fake-key', async () =>
    new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(oversized); },
      cancel() { cancelled = true; },
    }), { status: 200, headers: { 'Content-Type': 'application/x-protobuf' } })
  );
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.isThreat, undefined);
  assert.equal(cancelled, true);
});

test('TRUST_PROXY=false ignores spoofed X-Forwarded-For headers when resolving req.ip', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = 'false';
  const app = createApp({ disableRateLimiting: true });
  let observedIp: string | undefined;
  app.get('/__test-client-ip', (req, res) => {
    observedIp = req.ip;
    res.status(200).json({ ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const response = await fetch(`http://127.0.0.1:${port}/__test-client-ip`, {
      headers: { 'X-Forwarded-For': '203.0.113.9, 198.51.100.42' },
    });
    assert.equal(response.status, 200);
    assert.equal(observedIp, '127.0.0.1');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('TRUST_PROXY=1 extracts only the rightmost trusted proxy hop and ignores spoofed leftmost IPs', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = '1';
  const app = createApp({ disableRateLimiting: true });
  let observedIp: string | undefined;
  app.get('/__test-client-ip', (req, res) => {
    observedIp = req.ip;
    res.status(200).json({ ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const response = await fetch(`http://127.0.0.1:${port}/__test-client-ip`, {
      headers: { 'X-Forwarded-For': '203.0.113.9, 198.51.100.42' },
    });
    assert.equal(response.status, 200);
    assert.equal(observedIp, '198.51.100.42');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('TRUST_PROXY=false ignores spoofed X-Real-IP, Forwarded, multiple X-Forwarded-For, and malformed headers', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = 'false';
  const app = createApp({ disableRateLimiting: true });
  let observedIp: string | undefined;
  app.get('/__test-client-ip-headers', (req, res) => {
    observedIp = req.ip;
    res.status(200).json({ ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const cases: Array<Record<string, string>> = [
      { 'X-Real-IP': '203.0.113.55' },
      { Forwarded: 'for=203.0.113.55;proto=https' },
      { 'X-Forwarded-For': '203.0.113.1, 203.0.113.2, 198.51.100.3' },
      { 'X-Forwarded-For': 'not-an-ip, ;;; , ' },
    ];
    for (const headers of cases) {
      observedIp = undefined;
      const response = await fetch(`http://127.0.0.1:${port}/__test-client-ip-headers`, { headers });
      assert.equal(response.status, 200);
      assert.equal(observedIp, '127.0.0.1');
    }
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('TRUST_PROXY=1 ignores X-Real-IP/Forwarded and prevents X-Forwarded-For spoofing from bypassing rate limits', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  const originalUrl = process.env.UPSTASH_REDIS_REST_URL;
  const originalToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  process.env.TRUST_PROXY = '1';
  delete process.env.UPSTASH_REDIS_REST_URL;
  delete process.env.UPSTASH_REDIS_REST_TOKEN;

  const app = createApp({ disableRateLimiting: true });
  const limiter = createRateLimiter(2, 60_000);
  app.get('/__test-rate-limit', limiter, (req, res) => {
    res.status(200).json({ ok: true, ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const send = (headers: Record<string, string>) =>
      fetch(`http://127.0.0.1:${port}/__test-rate-limit`, { headers });

    // Same rightmost proxy-appended IP (198.51.100.77), rotating spoofed leftmost XFF + X-Real-IP + Forwarded
    const r1 = await send({
      'X-Forwarded-For': '203.0.113.1, 198.51.100.77',
      'X-Real-IP': '192.0.2.1',
      Forwarded: 'for=192.0.2.1',
    });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).ip, '198.51.100.77');

    const r2 = await send({
      'X-Forwarded-For': '203.0.113.2, 198.51.100.77',
      'X-Real-IP': '192.0.2.2',
      Forwarded: 'for=192.0.2.2',
    });
    assert.equal(r2.status, 200);

    const r3 = await send({
      'X-Forwarded-For': '203.0.113.3, 198.51.100.77',
      'X-Real-IP': '192.0.2.3',
      Forwarded: 'for=192.0.2.3',
    });
    assert.equal(r3.status, 429);
    assert.ok(r3.headers.get('retry-after'));

    // Malformed X-Forwarded-For falls back safely without throwing 500
    const rMalformed = await send({ 'X-Forwarded-For': 'garbage-value, ;;;' });
    assert.equal(rMalformed.status, 200);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
    if (originalUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = originalUrl;
    if (originalToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = originalToken;
  }
});

test('TRUST_PROXY=1 handles multiple X-Forwarded-For header lines using only the rightmost hop', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = '1';
  const app = createApp({ disableRateLimiting: true });
  let observedIp: string | undefined;
  app.get('/__test-multi-xff', (req, res) => {
    observedIp = req.ip;
    res.status(200).json({ ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const ip = await new Promise<string>((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/__test-multi-xff',
        method: 'GET',
        headers: { 'X-Forwarded-For': ['203.0.113.10', '203.0.113.11', '198.51.100.88'] },
      }, (res) => {
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => resolve(JSON.parse(body).ip));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(ip, '198.51.100.88');
    assert.equal(observedIp, '198.51.100.88');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('TRUST_PROXY parser trims whitespace, handles case-insensitivity, and fails closed on invalid numbers', () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  const originalError = console.error;
  console.error = () => {};
  try {
    process.env.TRUST_PROXY = '  1  ';
    assert.equal(createApp({ disableRateLimiting: true }).get('trust proxy'), 1);

    process.env.TRUST_PROXY = 'FALSE';
    assert.equal(createApp({ disableRateLimiting: true }).get('trust proxy'), false);

    process.env.TRUST_PROXY = '';
    assert.equal(createApp({ disableRateLimiting: true }).get('trust proxy'), false);

    for (const invalid of ['-1', '1.5', 'NaN', 'Infinity']) {
      process.env.TRUST_PROXY = invalid;
      assert.equal(createApp({ disableRateLimiting: true }).get('trust proxy'), false);
    }
  } finally {
    console.error = originalError;
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('createRateLimiter: Canonicalizes IPv4-mapped IPv6 and IPv4 to the same rate-limit bucket', async () => {
  const originalUrl = process.env.UPSTASH_REDIS_REST_URL;
  const originalToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  delete process.env.UPSTASH_REDIS_REST_URL;
  delete process.env.UPSTASH_REDIS_REST_TOKEN;

  try {
    const limiter = createRateLimiter(2, 60_000);
    const call = async (ip: string) => {
      let nextCalled = false;
      let statusCode = 200;
      const req = { ip, socket: { remoteAddress: ip } } as unknown as Parameters<typeof limiter>[0];
      const res = {
        status(code: number) { statusCode = code; return this; },
        json() { return this; },
        setHeader() { return this; },
      } as unknown as Parameters<typeof limiter>[1];
      await limiter(req, res, (() => { nextCalled = true; }) as Parameters<typeof limiter>[2]);
      return { nextCalled, statusCode };
    };

    assert.equal((await call('198.51.100.42')).nextCalled, true);
    assert.equal((await call('::ffff:198.51.100.42')).nextCalled, true);
    const third = await call('198.51.100.42');
    assert.equal(third.statusCode, 429);
    assert.equal(third.nextCalled, false);
  } finally {
    if (originalUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = originalUrl;
    if (originalToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = originalToken;
  }
});

test('querySafeBrowsing: Uses redirect manual and treats unexpected 302 as unavailable (never clean)', async () => {
  let observedRedirect: RequestRedirect | undefined;
  const mockFetch: typeof fetch = async (_url, options) => {
    observedRedirect = options?.redirect;
    return new Response(null, {
      status: 302,
      headers: { Location: 'https://attacker.example/steal-key' },
    });
  };
  const result = await querySafeBrowsing('https://example.com', 'secret-gsb-key', mockFetch);
  assert.equal(observedRedirect, 'manual');
  assert.equal(result.status, 502);
  assert.equal(result.body.checked, false);
  assert.equal(result.body.isThreat, undefined);
  assert.ok(!JSON.stringify(result.body).includes('secret-gsb-key'));
});

test('canonicalizeClientIp: Normalizes dotted, expanded, and hex IPv4-mapped IPv6 to IPv4', () => {
  assert.equal(canonicalizeClientIp('198.51.100.42'), '198.51.100.42');
  assert.equal(canonicalizeClientIp('::ffff:198.51.100.42'), '198.51.100.42');
  assert.equal(canonicalizeClientIp('0:0:0:0:0:ffff:198.51.100.42'), '198.51.100.42');
  assert.equal(canonicalizeClientIp('::ffff:c633:642a'), '198.51.100.42');
  assert.equal(canonicalizeClientIp('0::FFFF:C633:642A'), '198.51.100.42');
  assert.equal(canonicalizeClientIp('[::ffff:198.51.100.42]'), '198.51.100.42');
  assert.equal(canonicalizeClientIp(''), 'unknown');
});

test('TRUST_PROXY=1 handles missing forwarded headers by falling back to direct socket IP', async () => {
  const originalTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = '1';
  const app = createApp({ disableRateLimiting: true });
  let observedIp: string | undefined;
  app.get('/__test-no-fwd', (req, res) => {
    observedIp = req.ip;
    res.status(200).json({ ip: req.ip });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const response = await fetch(`http://127.0.0.1:${port}/__test-no-fwd`);
    assert.equal(response.status, 200);
    assert.equal(observedIp, '127.0.0.1');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = originalTrustProxy;
  }
});

test('createRateLimiter: Complete Upstash Redis matrix (token-only, 429, 503 unavailable, timeout, malformed, hashed IP, no token leak)', async () => {
  const originalUrl = process.env.UPSTASH_REDIS_REST_URL;
  const originalToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  const originalFetch = globalThis.fetch;

  const invoke = async (limiter: ReturnType<typeof createRateLimiter>, ip: string) => {
    let nextCalled = false;
    let statusCode = 200;
    let body: unknown;
    const headers = new Map<string, string>();
    const req = { ip, socket: { remoteAddress: ip } } as unknown as Parameters<typeof limiter>[0];
    const res = {
      status(code: number) { statusCode = code; return this; },
      json(payload: unknown) { body = payload; return this; },
      setHeader(name: string, value: string) { headers.set(name.toLowerCase(), String(value)); return this; },
    } as unknown as Parameters<typeof limiter>[1];
    await limiter(req, res, (() => { nextCalled = true; }) as Parameters<typeof limiter>[2]);
    return { nextCalled, statusCode, body, headers };
  };

  try {
    // 1. Token-only partial config fails closed with 503 and never leaks token
    delete process.env.UPSTASH_REDIS_REST_URL;
    process.env.UPSTASH_REDIS_REST_TOKEN = 'super-secret-upstash-token';
    const tokenOnly = await invoke(createRateLimiter(2, 60_000), '198.51.100.30');
    assert.equal(tokenOnly.statusCode, 503);
    assert.equal(tokenOnly.nextCalled, false);
    assert.ok(!JSON.stringify(tokenOnly.body).includes('super-secret-upstash-token'));

    // 2. Non-HTTPS Redis URL fails closed with 503
    process.env.UPSTASH_REDIS_REST_URL = 'http://insecure.upstash.io';
    process.env.UPSTASH_REDIS_REST_TOKEN = 'super-secret-upstash-token';
    const httpUrl = await invoke(createRateLimiter(2, 60_000), '198.51.100.30');
    assert.equal(httpUrl.statusCode, 503);
    assert.equal(httpUrl.nextCalled, false);

    // 3. Valid HTTPS Redis config: hashes IP (never sends raw IP in key), returns 429 with Retry-After when exceeded
    process.env.UPSTASH_REDIS_REST_URL = 'https://example.upstash.io';
    process.env.UPSTASH_REDIS_REST_TOKEN = 'super-secret-upstash-token';
    let capturedCommand: string[] = [];
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      capturedCommand = JSON.parse(String(init?.body || '[]')) as string[];
      return new Response(JSON.stringify({ result: [3, 45000] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;
    const exceeded = await invoke(createRateLimiter(2, 60_000), '198.51.100.42');
    assert.equal(exceeded.statusCode, 429);
    assert.equal(exceeded.nextCalled, false);
    assert.equal(exceeded.headers.get('retry-after'), '45');
    assert.ok(!capturedCommand[3].includes('198.51.100.42'), 'Redis key must hash client IP instead of storing raw IP');
    assert.match(capturedCommand[3], /^fraud-link-detector:rate:2:60000:[a-f0-9]{64}$/);
    assert.ok(capturedCommand[1].includes('PEXPIRE'), 'Redis Lua script must set window expiry');

    // 4. Redis HTTP 500 -> fail closed 503
    globalThis.fetch = (async () => new Response('down', { status: 500 })) as typeof fetch;
    const down = await invoke(createRateLimiter(2, 60_000), '198.51.100.42');
    assert.equal(down.statusCode, 503);
    assert.equal(down.nextCalled, false);
    assert.ok(!JSON.stringify(down.body).includes('super-secret-upstash-token'));

    // 5. Redis timeout -> fail closed 503
    globalThis.fetch = (async () => {
      const err = new Error('timed out');
      err.name = 'TimeoutError';
      throw err;
    }) as typeof fetch;
    const timedOut = await invoke(createRateLimiter(2, 60_000), '198.51.100.42');
    assert.equal(timedOut.statusCode, 503);
    assert.equal(timedOut.nextCalled, false);

    // 6. Malformed Redis results (non-array, zero count, NaN ttl) -> fail closed 503
    for (const badPayload of [
      { result: 'invalid' },
      { result: [0, 60000] },
      { result: [1.5, 60000] },
      { result: [1, 'not-a-number'] },
    ]) {
      globalThis.fetch = (async () => new Response(JSON.stringify(badPayload), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;
      const malformed = await invoke(createRateLimiter(2, 60_000), '198.51.100.42');
      assert.equal(malformed.statusCode, 503, `Expected 503 for payload ${JSON.stringify(badPayload)}`);
      assert.equal(malformed.nextCalled, false);
    }

    // 7. Two independent limiter instances share the same Redis counter when mocked against shared state
    let sharedCount = 0;
    globalThis.fetch = (async () => {
      sharedCount += 1;
      return new Response(JSON.stringify({ result: [sharedCount, 60000] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;
    const instanceA = createRateLimiter(2, 60_000);
    const instanceB = createRateLimiter(2, 60_000);
    assert.equal((await invoke(instanceA, '198.51.100.99')).statusCode, 200);
    assert.equal((await invoke(instanceB, '::ffff:198.51.100.99')).statusCode, 200);
    assert.equal((await invoke(instanceA, '198.51.100.99')).statusCode, 429);
  } finally {
    globalThis.fetch = originalFetch;
    if (originalUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = originalUrl;
    if (originalToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = originalToken;
  }
});

