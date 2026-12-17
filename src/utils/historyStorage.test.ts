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
