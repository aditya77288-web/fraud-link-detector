const configuredBaseUrl = process.env.PRODUCTION_BASE_URL || 'https://fraud-link-detector-phi.vercel.app';
const baseUrl = configuredBaseUrl.endsWith('/') ? configuredBaseUrl.slice(0, -1) : configuredBaseUrl;

let passed = 0;
const failures = [];

async function check(name, path, init, expectedStatus, validate = () => {}) {
  try {
    const response = await fetch(new URL(path, baseUrl), {
      ...init,
      signal: AbortSignal.timeout(15_000),
    });
    const body = await response.text();
    let data;
    try {
      data = body ? JSON.parse(body) : null;
    } catch {
      data = null;
    }

    if (response.status !== expectedStatus) {
      throw new Error(`expected HTTP ${expectedStatus}, received ${response.status}; body: ${body.slice(0, 300)}`);
    }
    validate(response, data, body);
    passed += 1;
    console.log(`PASS ${name} (HTTP ${response.status})`);
  } catch (error) {
    failures.push({ name, error: error instanceof Error ? error.message : String(error) });
    console.error(`FAIL ${name}: ${failures.at(-1).error}`);
  }
}

const jsonPost = (payload) => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(payload),
});
const assertNoStore = (response) => {
  if (response.headers.get('cache-control') !== 'no-store') {
    throw new Error('expected Cache-Control: no-store');
  }
};
const assertSecurityHeaders = (response) => {
  const expected = {
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'SAMEORIGIN',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  };
  for (const [key, value] of Object.entries(expected)) {
    if (response.headers.get(key) !== value) throw new Error(`missing or incorrect ${key}`);
  }
  if (response.headers.has('x-powered-by')) throw new Error('X-Powered-By must not be exposed');
};

await check('API health', '/api/health', {}, 200, (res, data) => {
  assertNoStore(res);
  assertSecurityHeaders(res);
  if (data?.status !== 'ok' || data?.service !== 'fraud-link-detector-api') {
    throw new Error('unexpected health response');
  }
});

await check('API endpoint discovery', '/api/', {}, 200, (res, data) => {
  assertNoStore(res);
  const expected = ['/api/health', '/api/threat-check', '/api/threat-intel', '/api/recon', '/api/redirect-chain', '/api/screenshot'];
  if (!expected.every((endpoint) => data?.endpoints?.includes(endpoint))) {
    throw new Error('endpoint discovery list is incomplete');
  }
});

for (const endpoint of [
  '/api/threat-check',
  '/api/threat-intel',
  '/api/recon',
  '/api/redirect-chain',
  '/api/screenshot',
]) {
  await check(`Reject unsafe URL at ${endpoint}`, endpoint, jsonPost({ url: 'javascript:alert(1)' }), 400, (res, data) => {
    assertNoStore(res);
    if (typeof data?.error !== 'string' || !data.error) throw new Error('expected a validation error');
  });
}

await check('Reject malformed JSON', '/api/threat-check', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: '{"url":"https://example.com" invalid',
}, 400, (res, data) => {
  assertNoStore(res);
  if (data?.error !== 'Malformed JSON payload.') throw new Error('unexpected malformed JSON response');
});

const oversizedBody = JSON.stringify({ url: 'https://example.com', padding: 'x'.repeat(101 * 1024) });
await check('Reject oversized JSON body', '/api/threat-check', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: oversizedBody,
}, 413, (res, data) => {
  assertNoStore(res);
  if (data?.error !== 'Request body exceeds the 100 KB limit.') {
    throw new Error('unexpected oversized-body response');
  }
});

await check('Reject unknown API route', '/api/production-smoke-unknown', {}, 404, (res) => {
  assertNoStore(res);
  assertSecurityHeaders(res);
});

console.log(`Production smoke tests: ${passed} passed, ${failures.length} failed.`);
if (failures.length > 0) process.exitCode = 1;
