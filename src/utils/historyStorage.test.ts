import test from 'node:test';
import assert from 'node:assert/strict';
import { loadScanHistory, redactSensitiveUrl, saveScanHistory } from './historyStorage.js';

test('redactSensitiveUrl redacts sensitive query keys like token, password, and session', () => {
  const urlWithSecrets =
    'https://portal.bank.com/verify?token=secretToken12345&pkg=99281&password=MyPassword!&user=john';
  const redacted = redactSensitiveUrl(urlWithSecrets);

  assert.ok(!redacted.includes('secretToken12345'), 'Should not contain sensitive token value');
  assert.ok(!redacted.includes('MyPassword!'), 'Should not contain password value');
  assert.ok(redacted.includes('token=%5BREDACTED%5D') || redacted.includes('token=[REDACTED]'));
  assert.ok(redacted.includes('password=%5BREDACTED%5D') || redacted.includes('password=[REDACTED]'));
  assert.ok(redacted.includes('pkg=99281'), 'Should preserve non-sensitive parameter pkg');
  assert.ok(redacted.includes('user=john'), 'Should preserve non-sensitive parameter user');
});

test('redactSensitiveUrl redacts authority credentials password', () => {
  const urlWithAuthPass = 'http://admin:superSecretPass@192.0.2.1/login';
  const redacted = redactSensitiveUrl(urlWithAuthPass);

  assert.ok(!redacted.includes('superSecretPass'), 'Should not leak authority password');
  assert.ok(redacted.includes('[REDACTED]') || redacted.includes('%5BREDACTED%5D'));
  assert.ok(!redacted.includes('admin'), 'Authority usernames can also contain private credentials');
});

test('redactSensitiveUrl leaves clean URLs without sensitive parameters unchanged', () => {
  const cleanUrl = 'https://www.example.com/about-us?section=team&lang=en';
  const result = redactSensitiveUrl(cleanUrl);

  assert.equal(result, 'https://www.example.com/about-us?section=team&lang=en');
});

test('redactSensitiveUrl redacts long JWT or hex token strings', () => {
  const jwtUrl = 'https://site.com/auth?data=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeakThisSignature';
  const result = redactSensitiveUrl(jwtUrl);

  assert.ok(!result.includes('doNotLeakThisSignature'));
  assert.ok(result.includes('[REDACTED]') || result.includes('%5BREDACTED%5D'));
});


test('redactSensitiveUrl removes token-like path segments and values after sensitive routes', () => {
  const url = 'https://example.com/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature?next=/home';
  const redacted = redactSensitiveUrl(url);
  assert.ok(!redacted.includes('eyJhbGciOiJIUzI1NiJ9'));
  assert.ok(!redacted.includes('signature'));
  assert.ok(redacted.includes('[REDACTED]') || redacted.includes('%5BREDACTED%5D'));
});

test('redactSensitiveUrl redacts opaque ticket, nonce, verification, and magic-link query values', () => {
  const url = 'https://example.com/continue?ticket=ticket-12345&nonce=nonce-67890&verification=verify-abc123&magic=magic-xyz789&campaign=spring';
  const redacted = redactSensitiveUrl(url);

  for (const secret of ['ticket-12345', 'nonce-67890', 'verify-abc123', 'magic-xyz789']) {
    assert.ok(!redacted.includes(secret), `Sensitive value leaked: ${secret}`);
  }
  assert.ok(redacted.includes('campaign=spring'), 'Non-sensitive parameters should be preserved');
});

test('redactSensitiveUrl masks long URL-safe opaque tokens in generic query values and path segments', () => {
  const opaqueToken = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-';
  const url = `https://example.com/callback/${opaqueToken}?data=${opaqueToken}&state=oauth-state-value`;
  const redacted = redactSensitiveUrl(url);

  assert.ok(!redacted.includes(opaqueToken), 'Long opaque token must not remain in the URL');
  assert.ok(!redacted.includes('oauth-state-value'), 'OAuth state value must be redacted');
  assert.ok(redacted.includes('[REDACTED]') || redacted.includes('%5BREDACTED%5D'));
});

test('loadScanHistory redacts and persists secrets in entries created by older versions', () => {
  const storageKey = 'fraud_link_detector_history_v1';
  const legacySecret = 'legacy-ticket-secret-123';
  let stored = JSON.stringify([{
    id: 'legacy-entry',
    displayUrl: `https://example.com/continue?ticket=${legacySecret}`,
    hostname: 'example.com',
    score: 12,
    level: 'Low',
    scannedAt: 'Dec 17, 2026 · 10:00 AM',
    timestamp: 1,
    indicatorsCount: 0,
  }]);
  const storage = {
    getItem: (key: string) => key === storageKey ? stored : null,
    setItem: (key: string, value: string) => { if (key === storageKey) stored = value; },
    removeItem: (key: string) => { if (key === storageKey) stored = ''; },
  };
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const previousLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');

  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { localStorage: storage },
  });
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: storage,
  });

  try {
    const history = loadScanHistory();
    assert.equal(history.length, 1);
    assert.ok(!history[0].displayUrl.includes(legacySecret));
    assert.ok(!stored.includes(legacySecret), 'Legacy secret must be removed from persisted storage');
    assert.ok(stored.includes('[REDACTED]') || stored.includes('%5BREDACTED%5D'));
  } finally {
    if (previousWindow) Object.defineProperty(globalThis, 'window', previousWindow);
    else Reflect.deleteProperty(globalThis, 'window');
    if (previousLocalStorage) Object.defineProperty(globalThis, 'localStorage', previousLocalStorage);
    else Reflect.deleteProperty(globalThis, 'localStorage');
  }
});

test('saveScanHistory redacts sensitive URLs before writing to localStorage', () => {
  const storageKey = 'fraud_link_detector_history_v1';
  let stored = '';
  const storage = {
    getItem: (key: string) => key === storageKey ? stored : null,
    setItem: (key: string, value: string) => { if (key === storageKey) stored = value; },
    removeItem: (key: string) => { if (key === storageKey) stored = ''; },
  };
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const previousLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');

  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { localStorage: storage },
  });
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: storage,
  });

  try {
    saveScanHistory([{
      id: 'direct-save',
      displayUrl: 'https://example.com/continue?token=direct-save-secret-987654',
      hostname: 'example.com',
      score: 10,
      level: 'Low',
      scannedAt: 'Dec 17, 2026 · 10:00 AM',
      timestamp: 1,
      indicatorsCount: 0,
    }]);
    assert.ok(!stored.includes('direct-save-secret-987654'), 'Sensitive value must not be persisted');
    assert.ok(stored.includes('[REDACTED]') || stored.includes('%5BREDACTED%5D'));
  } finally {
    if (previousWindow) Object.defineProperty(globalThis, 'window', previousWindow);
    else Reflect.deleteProperty(globalThis, 'window');
    if (previousLocalStorage) Object.defineProperty(globalThis, 'localStorage', previousLocalStorage);
    else Reflect.deleteProperty(globalThis, 'localStorage');
  }
});

test('redactSensitiveUrl masks unknown parameter names carrying base64 or hex opaque tokens', () => {
  const b64Token = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo+/==';
  const hexToken = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const url = `https://example.com/view?q=${encodeURIComponent(b64Token)}&ref=${hexToken}&lang=en`;
  const redacted = redactSensitiveUrl(url);

  assert.ok(!redacted.includes('YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo'), 'Base64 opaque token must be redacted');
  assert.ok(!redacted.includes(hexToken), 'Hex opaque token must be redacted');
  assert.ok(redacted.includes('lang=en'), 'Ordinary short parameter must be preserved');
});

test('redactSensitiveUrl masks prefixed credential-like tokens under arbitrary parameter names', () => {
  const fakeGh = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
  const fakeSk = 'sk_test_' + 'AbCdEf1234567890';
  const fakeAws = 'AKIA' + '1234567890ABCDEF';
  const url = `https://example.com/share?p1=${fakeGh}&p2=${fakeSk}&p3=${fakeAws}&tab=overview`;
  const redacted = redactSensitiveUrl(url);

  for (const secret of [fakeGh, fakeSk, fakeAws]) {
    assert.ok(!redacted.includes(secret), `Prefixed token leaked: ${secret.slice(0, 8)}...`);
  }
  assert.ok(redacted.includes('tab=overview'), 'Benign tab param should remain intact');
});

test('redactSensitiveUrl redacts sensitive parameters and opaque tokens inside URL hash fragments', () => {
  const fragmentSecret = 'fragment-access-token-secret-12345';
  const opaqueFragment = 'ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210';
  const implicitFlowUrl = `https://example.com/callback#access_token=${fragmentSecret}&token_type=bearer&scope=read`;
  const opaqueHashUrl = `https://example.com/invite#${opaqueFragment}`;
  const cleanAnchorUrl = 'https://example.com/docs#getting-started';

  const redactedFlow = redactSensitiveUrl(implicitFlowUrl);
  assert.ok(!redactedFlow.includes(fragmentSecret), 'OAuth fragment access_token must be redacted');
  assert.ok(redactedFlow.includes('scope=read'), 'Non-sensitive fragment metadata should remain');

  const redactedOpaque = redactSensitiveUrl(opaqueHashUrl);
  assert.ok(!redactedOpaque.includes(opaqueFragment), 'Long opaque fragment token must be redacted');

  assert.equal(redactSensitiveUrl(cleanAnchorUrl), cleanAnchorUrl, 'Ordinary anchor links must remain unchanged');
});

test('redactSensitiveUrl malformed URL fallback still masks fragment access_token', () => {
  const malformed = 'not-a-valid-url#access_token=malformed-secret-999&view=home';
  const redacted = redactSensitiveUrl(malformed);

  assert.ok(!redacted.includes('malformed-secret-999'));
  assert.ok(redacted.includes('[REDACTED]'));
  assert.ok(redacted.includes('view=home'));
});

test('redactSensitiveUrl malformed URL fallback masks userinfo, path segments, opaque/hex/Base64/JWT/prefixed tokens, and opaque fragments', () => {
  const hexToken = '0123456789abcdef0123456789abcdef';
  const b64Token = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=';
  const fakeJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.malformedSigValue';
  const fakeGh = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
  const fakeSk = 'sk_live_' + 'AbCdEf1234567890';
  const pathSecret = 'superSecretResetToken987654';

  const authAndPath = redactSensitiveUrl(`not a url admin:topSecretPwd@example.com/reset/${pathSecret}`);
  assert.ok(!authAndPath.includes('admin'), 'Malformed authority username must be redacted');
  assert.ok(!authAndPath.includes('topSecretPwd'), 'Malformed authority password must be redacted');
  assert.ok(!authAndPath.includes(pathSecret), 'Malformed sensitive path segment must be redacted');

  const querySecrets = redactSensitiveUrl(
    `bad url?token=tok1&custom=${hexToken}&b64=${encodeURIComponent(b64Token)}&j=${fakeJwt}&p=${fakeGh}&s=${fakeSk}&lang=en`
  );
  for (const secret of ['tok1', hexToken, 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY', 'malformedSigValue', fakeGh, fakeSk]) {
    assert.ok(!querySecrets.includes(secret), `Malformed query secret leaked: ${secret.slice(0, 10)}`);
  }
  assert.ok(querySecrets.includes('lang=en'), 'Ordinary non-sensitive query param must remain');

  const opaqueFrag = redactSensitiveUrl(`not a url/view#${hexToken}`);
  assert.ok(!opaqueFrag.includes(hexToken), 'Malformed standalone opaque fragment must be redacted');
  assert.ok(opaqueFrag.includes('#[REDACTED]'));

  const schemeUserOnly = redactSensitiveUrl('https://[bad-host/verify/short-code?id=5');
  assert.ok(!schemeUserOnly.includes('short-code'), 'Value after sensitive marker path must be redacted');
  assert.ok(schemeUserOnly.includes('id=5'), 'Ordinary query param must remain');

  const ordinaryMalformed = 'not-a-url/docs/intro?page=2&lang=en#getting-started';
  assert.equal(redactSensitiveUrl(ordinaryMalformed), ordinaryMalformed, 'Ordinary non-sensitive strings and anchors must remain unchanged');
});
