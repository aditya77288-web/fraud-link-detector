import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from './app.js';
import {
  correlateThreatIntelligence,
  buildInfrastructureCorrelation,
  THREAT_INTEL_DISCLAIMER,
} from './correlationEngine.js';
import { ThreatProvider } from './threatProviders/baseProvider.js';
import { UrlhausProvider } from './threatProviders/urlhausProvider.js';
import { PhishtankProvider } from './threatProviders/phishtankProvider.js';
import { SafeBrowsingProvider } from './threatProviders/safeBrowsingProvider.js';
import { NormalizedProviderResult } from '../types/threatIntel.js';
import { ReconResult } from '../types/recon.js';

// Helper to create mock providers
function createMockProvider(
  id: string,
  name: string,
  result: Partial<NormalizedProviderResult> | (() => Promise<NormalizedProviderResult>)
): ThreatProvider {
  return {
    id,
    name,
    isConfigured: () => true,
    checkUrl: async () => {
      if (typeof result === 'function') {
        return await result();
      }
      return {
        providerId: id,
        providerName: name,
        status: result.status || 'clean',
        threatTypes: result.threatTypes || [],
        confidence: result.confidence ?? 75,
        evidence: result.evidence || [],
        evaluatedAt: new Date().toISOString(),
        rawReference: result.rawReference,
        error: result.error,
        responseTimeMs: result.responseTimeMs ?? 10,
      };
    },
  };
}

// ============================================================================
// SUITE 1: Threat Intelligence Correlation Engine Scenarios
// ============================================================================

test('Scenario 1: Clean URL across all providers produces No Known Threat Records', async () => {
  const mockSafeBrowsing = createMockProvider('google_safe_browsing', 'Google Safe Browsing v5', {
    status: 'clean',
    confidence: 75,
    evidence: ['No threat records found in Google Safe Browsing'],
  });
  const mockUrlhaus = createMockProvider('urlhaus', 'URLhaus (abuse.ch)', {
    status: 'clean',
    confidence: 75,
    evidence: ['No malware records in URLhaus'],
  });

  const report = await correlateThreatIntelligence('https://example.com/about', {
    providers: [mockSafeBrowsing, mockUrlhaus],
  });

  assert.equal(report.assessment, 'No Known Threat Records');
  assert.equal(report.confirmedMaliciousCount, 0);
  assert.equal(report.suspiciousSourceCount, 0);
  assert.equal(report.cleanSourceCount, 2);
  assert.equal(report.unavailableCount, 0);
  assert.ok(report.confidenceScore >= 50 && report.confidenceScore <= 100);
  assert.equal(report.disclaimer, THREAT_INTEL_DISCLAIMER);
});

test('Correlation engine omits raw provider exception details from report fields', async () => {
  const secret = 'https://provider.example/check?api_key=provider-secret-456';
  const failingProvider = createMockProvider('failing', 'Failing Provider', async () => {
    throw new Error(secret);
  });

  const report = await correlateThreatIntelligence('https://example.com', {
    providers: [failingProvider],
  });

  assert.equal(report.providers[0].status, 'unavailable');
  assert.equal(report.providers[0].error, 'Provider request failed. Technical details were omitted.');
  assert.ok(!JSON.stringify(report.providers[0]).includes('provider-secret-456'));
  assert.ok(!JSON.stringify(report.providers[0]).includes('provider.example'));
});

test('Scenario 2: Single authoritative provider detects threat produces High-Risk Intelligence Match', async () => {
  const mockUrlhaus = createMockProvider('urlhaus', 'URLhaus (abuse.ch)', {
    status: 'threat_detected',
    threatTypes: ['malware_download'],
    confidence: 95,
    evidence: ['URLhaus verified malware distribution link'],
  });
  const mockPhishtank = createMockProvider('phishtank', 'PhishTank', {
    status: 'unconfigured',
  });

  const report = await correlateThreatIntelligence('https://malicious-site.example/payload.exe', {
    providers: [mockUrlhaus, mockPhishtank],
  });

  assert.equal(report.assessment, 'High-Risk Intelligence Match');
  assert.equal(report.confirmedMaliciousCount, 1);
  assert.equal(report.confidenceScore, 85);
  assert.ok(report.summary.includes('URLhaus (abuse.ch)'));
});

test('Scenario 3: Multiple independent providers detect threat produces Confirmed Threat with high confidence', async () => {
  const mockSafeBrowsing = createMockProvider('google_safe_browsing', 'Google Safe Browsing v5', {
    status: 'threat_detected',
    threatTypes: ['MALWARE'],
    confidence: 90,
    evidence: ['Flagged MALWARE'],
  });
  const mockUrlhaus = createMockProvider('urlhaus', 'URLhaus (abuse.ch)', {
    status: 'threat_detected',
    threatTypes: ['malware_download'],
    confidence: 95,
    evidence: ['Cataloged active malware distribution'],
  });

  const report = await correlateThreatIntelligence('https://dangerous-host.example/trojan', {
    providers: [mockSafeBrowsing, mockUrlhaus],
  });

  assert.equal(report.assessment, 'Confirmed Threat');
  assert.equal(report.confirmedMaliciousCount, 2);
  assert.ok(report.confidenceScore >= 92);
  assert.ok(report.summary.includes('Multiple independent'));
});

test('Scenario 4: Conflicting intelligence: Provider A detects threat while Provider B reports clean', async () => {
  const mockUrlhaus = createMockProvider('urlhaus', 'URLhaus (abuse.ch)', {
    status: 'threat_detected',
    threatTypes: ['malware_download'],
    confidence: 95,
    evidence: ['Cataloged malware'],
  });
  const mockSafeBrowsing = createMockProvider('google_safe_browsing', 'Google Safe Browsing v5', {
    status: 'clean',
    confidence: 75,
    evidence: ['No records in Safe Browsing'],
  });

  const report = await correlateThreatIntelligence('https://disputed-url.example/test', {
    providers: [mockUrlhaus, mockSafeBrowsing],
  });

  // Divergent intelligence must be flagged as Conflicting Intelligence
  // Clean records must NEVER override a verified threat!
  assert.equal(report.assessment, 'Conflicting Intelligence');
  assert.equal(report.confirmedMaliciousCount, 1);
  assert.equal(report.cleanSourceCount, 1);
  assert.equal(report.confidenceScore, 75);
  assert.ok(report.summary.includes('Divergent threat intelligence'));
  assert.ok(report.summary.includes('do not negate confirmed threat records'));
});

test('Scenario 5: Provider timeout handling: slow provider is marked unavailable without crashing', async () => {
  const mockSlow = {
    id: 'slow_provider',
    name: 'Slow Provider',
    isConfigured: () => true,
    checkUrl: async () => {
      // Simulate timeout
      const err = new Error('The operation was aborted due to timeout');
      err.name = 'TimeoutError';
      throw err;
    },
  };
  const mockFast = createMockProvider('fast_provider', 'Fast Provider', {
    status: 'clean',
    confidence: 75,
    evidence: ['Clean from fast provider'],
  });

  const report = await correlateThreatIntelligence('https://example.com/timeout-test', {
    providers: [mockSlow, mockFast],
    timeoutMs: 50,
  });

  assert.equal(report.unavailableCount, 1);
  assert.equal(report.cleanSourceCount, 1);
  assert.equal(report.assessment, 'Partially Available');
  const slowResult = report.providers.find((p) => p.providerId === 'slow_provider');
  assert.equal(slowResult?.status, 'unavailable');
  assert.ok(slowResult?.error?.includes('timed out') || slowResult?.error?.includes('timeout'));
});

test('Scenario 6: Provider network/HTTP failure is handled gracefully as unavailable', async () => {
  const mockFailing = {
    id: 'failing_provider',
    name: 'Failing Provider',
    isConfigured: () => true,
    checkUrl: async () => {
      throw new Error('ECONNREFUSED 127.0.0.1:443');
    },
  };
  const mockClean = createMockProvider('clean_provider', 'Clean Provider', {
    status: 'clean',
    confidence: 70,
  });

  const report = await correlateThreatIntelligence('https://example.com/network-failure', {
    providers: [mockFailing, mockClean],
  });

  assert.equal(report.unavailableCount, 1);
  assert.equal(report.cleanSourceCount, 1);
  assert.equal(report.assessment, 'Partially Available');
  const failingResult = report.providers.find((p) => p.providerId === 'failing_provider');
  assert.equal(failingResult?.status, 'unavailable');
  assert.equal(failingResult?.error, 'Provider request failed. Technical details were omitted.');
});

test('Scenario 7: Unconfigured provider is excluded from active score calculations', async () => {
  const mockUnconfigured = createMockProvider('phishtank', 'PhishTank', {
    status: 'unconfigured',
    confidence: 0,
    evidence: ['PhishTank API key not configured on server'],
  });
  const mockClean = createMockProvider('urlhaus', 'URLhaus', {
    status: 'clean',
    confidence: 75,
  });

  const report = await correlateThreatIntelligence('https://example.com/unconfigured-test', {
    providers: [mockUnconfigured, mockClean],
  });

  assert.equal(report.unconfiguredCount, 1);
  assert.equal(report.cleanSourceCount, 1);
  assert.equal(report.assessment, 'Partially Available');
  assert.ok(report.summary.includes('1 feed(s) are not configured'));
});

test('Scenario 8: All providers unavailable produces Intelligence Unavailable with zero confidence penalty', async () => {
  const mockUnavailable1 = createMockProvider('p1', 'Provider 1', {
    status: 'unavailable',
    error: 'HTTP 503',
  });
  const mockUnavailable2 = createMockProvider('p2', 'Provider 2', {
    status: 'unavailable',
    error: 'HTTP 502',
  });

  const report = await correlateThreatIntelligence('https://example.com/all-offline', {
    providers: [mockUnavailable1, mockUnavailable2],
  });

  assert.equal(report.assessment, 'Intelligence Unavailable');
  assert.equal(report.confidenceScore, 0);
  assert.equal(report.confirmedMaliciousCount, 0);
  assert.ok(report.summary.includes('unreachable'));
});

test('Scenario 9: All providers unconfigured produces Insufficient Intelligence with zero confidence', async () => {
  const mockUnconf1 = createMockProvider('p1', 'Provider 1', { status: 'unconfigured' });
  const mockUnconf2 = createMockProvider('p2', 'Provider 2', { status: 'unconfigured' });

  const report = await correlateThreatIntelligence('https://example.com/all-unconfigured', {
    providers: [mockUnconf1, mockUnconf2],
  });

  assert.equal(report.assessment, 'Insufficient Intelligence');
  assert.equal(report.confidenceScore, 0);
  assert.ok(report.summary.includes('No external threat intelligence providers are configured'));
});

test('Scenario 10: Suspicious indicator from provider produces Suspicious Intelligence', async () => {
  const mockSuspicious = createMockProvider('community_feed', 'Community Feed', {
    status: 'suspicious',
    threatTypes: ['unverified_phish'],
    confidence: 60,
    evidence: ['Reported suspicious by 3 users'],
  });
  const mockClean = createMockProvider('safe_browsing', 'Safe Browsing', {
    status: 'clean',
  });

  const report = await correlateThreatIntelligence('https://suspicious-candidate.example/login', {
    providers: [mockSuspicious, mockClean],
  });

  assert.equal(report.assessment, 'Suspicious Intelligence');
  assert.equal(report.suspiciousSourceCount, 1);
  assert.equal(report.confirmedMaliciousCount, 0);
  assert.ok(report.confidenceScore > 0 && report.confidenceScore <= 75);
});

// ============================================================================
// SUITE 2: Domain and Infrastructure Correlation Scenarios
// ============================================================================

test('Scenario 11: Domain age correlation with newly registered domain (<= 30 days)', () => {
  const mockRecon: ReconResult = {
    hostname: 'fresh-campaign.xyz',
    isIpAddress: false,
    isSpecialUse: false,
    dns: {
      status: 'resolved',
      aRecords: ['198.51.100.1'],
      aaaaRecords: [],
      mxRecords: [{ exchange: 'mail.fresh-campaign.xyz', priority: 10 }],
      aCount: 1,
      aaaaCount: 0,
      mxCount: 1,
      hasMailExchange: true,
    },
    rdap: {
      status: 'available',
      domainAgeDays: 14,
      registrationDate: '2026-11-15T00:00:00Z',
    },
    findings: [],
    evaluatedAt: new Date().toISOString(),
  };

  const infra = buildInfrastructureCorrelation('fresh-campaign.xyz', mockRecon);

  assert.equal(infra.domainAgeDays, 14);
  assert.equal(infra.isNewlyRegistered, true);
  assert.equal(infra.isUltraRecent, false);
  assert.ok(infra.observations.some((o) => o.includes('under 30 days')));
  assert.equal(infra.dnsStatus, 'resolved');
  assert.equal(infra.hasMailExchange, true);
});

test('Scenario 12: Domain age correlation with ultra-recent domain (<= 7 days)', () => {
  const mockRecon: ReconResult = {
    hostname: 'brand-new-phish.net',
    isIpAddress: false,
    isSpecialUse: false,
    dns: {
      status: 'resolved',
      aRecords: ['198.51.100.2'],
      aaaaRecords: [],
      mxRecords: [],
      aCount: 1,
      aaaaCount: 0,
      mxCount: 0,
      hasMailExchange: false,
    },
    rdap: {
      status: 'available',
      domainAgeDays: 2,
      registrationDate: '2026-11-27T00:00:00Z',
    },
    findings: [],
    evaluatedAt: new Date().toISOString(),
  };

  const infra = buildInfrastructureCorrelation('brand-new-phish.net', mockRecon);

  assert.equal(infra.domainAgeDays, 2);
  assert.equal(infra.isNewlyRegistered, true);
  assert.equal(infra.isUltraRecent, true);
  assert.ok(infra.observations.some((o) => o.includes('ultra-recent')));
  assert.ok(infra.observations.some((o) => o.includes('no Mail Exchange')));
});

test('Scenario 13: Missing or withheld RDAP is handled gracefully without error', () => {
  const mockRecon: ReconResult = {
    hostname: 'private-whois.org',
    isIpAddress: false,
    isSpecialUse: false,
    dns: {
      status: 'resolved',
      aRecords: ['198.51.100.3'],
      aaaaRecords: [],
      mxRecords: [],
      aCount: 1,
      aaaaCount: 0,
      mxCount: 0,
      hasMailExchange: false,
    },
    rdap: {
      status: 'redacted',
      message: 'Registration date withheld by registry privacy policy',
    },
    findings: [],
    evaluatedAt: new Date().toISOString(),
  };

  const infra = buildInfrastructureCorrelation('private-whois.org', mockRecon);

  assert.equal(infra.domainAgeDays, undefined);
  assert.equal(infra.isNewlyRegistered, false);
  assert.equal(infra.isUltraRecent, false);
  assert.equal(infra.dnsStatus, 'resolved');
});

test('Scenario 14: Direct numeric IP host infrastructure correlation', () => {
  const mockRecon: ReconResult = {
    hostname: '203.0.113.50',
    isIpAddress: true,
    isSpecialUse: false,
    dns: {
      status: 'resolved',
      aRecords: ['203.0.113.50'],
      aaaaRecords: [],
      mxRecords: [],
      aCount: 1,
      aaaaCount: 0,
      mxCount: 0,
      hasMailExchange: false,
    },
    rdap: { status: 'skipped' },
    findings: [],
    evaluatedAt: new Date().toISOString(),
  };

  const infra = buildInfrastructureCorrelation('203.0.113.50', mockRecon);

  assert.ok(infra.observations.some((o) => o.includes('direct numeric IP address')));
});

test('Scenario 15: DNS NXDOMAIN non-existent domain correlation', () => {
  const mockRecon: ReconResult = {
    hostname: 'definitely-does-not-exist-999.xyz',
    isIpAddress: false,
    isSpecialUse: false,
    dns: {
      status: 'nxdomain',
      aRecords: [],
      aaaaRecords: [],
      mxRecords: [],
      aCount: 0,
      aaaaCount: 0,
      mxCount: 0,
      hasMailExchange: false,
    },
    rdap: { status: 'unavailable' },
    findings: [],
    evaluatedAt: new Date().toISOString(),
  };

  const infra = buildInfrastructureCorrelation('definitely-does-not-exist-999.xyz', mockRecon);

  assert.equal(infra.dnsStatus, 'nxdomain');
  assert.ok(infra.observations.some((o) => o.includes('NXDOMAIN')));
});

// ============================================================================
// SUITE 3: Invariant & Boundary Tests
// ============================================================================

test('Scenario 16: Confidence score strictly bounded [0, 100] across any provider states', async () => {
  const statuses = ['clean', 'threat_detected', 'suspicious', 'unconfigured', 'unavailable'] as const;

  for (const s1 of statuses) {
    for (const s2 of statuses) {
      const p1 = createMockProvider('p1', 'Provider 1', { status: s1 });
      const p2 = createMockProvider('p2', 'Provider 2', { status: s2 });

      const report = await correlateThreatIntelligence('https://example.com/bounds', {
        providers: [p1, p2],
      });

      assert.ok(
        report.confidenceScore >= 0 && report.confidenceScore <= 100,
        `confidenceScore ${report.confidenceScore} is out of bounds [0, 100] for ${s1} + ${s2}`
      );
    }
  }
});

test('Scenario 17: Invariant: Clean providers NEVER override confirmed malicious results', async () => {
  const mockThreat = createMockProvider('threat_feed', 'Threat Feed', {
    status: 'threat_detected',
    threatTypes: ['phishing'],
    confidence: 90,
  });

  // Test with 1, 2, 3 clean providers
  for (let cleanCount = 1; cleanCount <= 3; cleanCount++) {
    const cleanProviders = Array.from({ length: cleanCount }, (_, i) =>
      createMockProvider(`clean_${i}`, `Clean ${i}`, { status: 'clean' })
    );

    const report = await correlateThreatIntelligence('https://example.com/test', {
      providers: [mockThreat, ...cleanProviders],
    });

    // Invariant: assessment must NOT be 'No Known Threat Records' or clean
    assert.notEqual(report.assessment, 'No Known Threat Records');
    assert.equal(report.confirmedMaliciousCount, 1);
    assert.equal(report.assessment, 'Conflicting Intelligence');
  }
});

// ============================================================================
// SUITE 4: Concrete Provider Adapters Hermetic Tests
// ============================================================================

test('Scenario 18a: UrlhausProvider sends Auth-Key and parses threat response correctly', async () => {
  const mockFetch: typeof fetch = async (_input, init) => {
    assert.equal(new Headers(init?.headers).get('Auth-Key'), 'test-urlhaus-key');
    return new Response(
      JSON.stringify({
        query_status: 'ok',
        threat: 'malware_download',
        url_status: 'online',
        urlhaus_reference: 'https://urlhaus.abuse.ch/url/999/',
        tags: ['exe', 'trojan'],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://malware.example/bad.exe', {
    apiKey: 'test-urlhaus-key',
    fetchFn: mockFetch,
  });

  assert.equal(result.status, 'threat_detected');
  assert.deepEqual(result.threatTypes, ['malware_download']);
  assert.equal(result.confidence, 95);
  assert.equal(result.rawReference, 'https://urlhaus.abuse.ch/url/999/');
  assert.ok(result.evidence.some((e) => e.includes('malware_download')));
  assert.ok(result.evidence.some((e) => e.includes('exe, trojan')));
});


test('URLhaus cancels unread response bodies on non-success HTTP status', async () => {
  let cancelled = false;
  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-urlhaus-key',
    fetchFn: async () => new Response(
      new ReadableStream<Uint8Array>({
        start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); },
        cancel() { cancelled = true; },
      }),
      { status: 503, headers: { 'Content-Type': 'text/plain' } }
    ),
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(cancelled, true);
});

test('PhishTank cancels unread response bodies on non-success HTTP status', async () => {
  let cancelled = false;
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-phishtank-key',
    fetchFn: async () => new Response(
      new ReadableStream<Uint8Array>({
        start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); },
        cancel() { cancelled = true; },
      }),
      { status: 503, headers: { 'Content-Type': 'text/plain' } }
    ),
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(cancelled, true);
});


test('URLhaus rejects streamed JSON responses larger than the configured provider limit', async () => {
  const provider = new UrlhausProvider();
  let cancelled = false;
  const oversized = new Uint8Array(128 * 1024 + 1).fill(0x20);
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-urlhaus-key',
    fetchFn: async () => new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(oversized); },
      cancel() { cancelled = true; },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
  });
  assert.equal(result.status, 'unavailable');
  assert.match(result.error ?? '', /timed out|failed/i);
  assert.equal(cancelled, true);
});

test('PhishTank rejects streamed JSON responses larger than the configured provider limit', async () => {
  const provider = new PhishtankProvider();
  let cancelled = false;
  const oversized = new Uint8Array(128 * 1024 + 1).fill(0x20);
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-phishtank-key',
    fetchFn: async () => new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(oversized); },
      cancel() { cancelled = true; },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
  });
  assert.equal(result.status, 'unavailable');
  assert.equal(cancelled, true);
});

test('UrlhausProvider omits raw transport exception details', async () => {
  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-urlhaus-key',
    fetchFn: async () => {
      throw new Error('request failed https://urlhaus.example/?token=urlhaus-secret-789');
    },
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(result.error, 'URLhaus request failed. Technical details were omitted.');
  assert.ok(!JSON.stringify(result).includes('urlhaus-secret-789'));
  assert.ok(!JSON.stringify(result).includes('urlhaus.example'));
});

test('UrlhausProvider does not describe an offline feed indicator as currently active', async () => {
  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://offline-malware.example/payload', {
    apiKey: 'test-urlhaus-key',
    fetchFn: async () => new Response(
      JSON.stringify({
        query_status: 'ok',
        threat: 'malware_download',
        url_status: 'offline',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    ),
  });

  assert.equal(result.status, 'threat_detected');
  assert.ok(result.evidence.some((item) => item.includes('URL status in feed: offline')));
  assert.ok(result.evidence.some((item) => item.includes('does not establish') && item.includes('currently serving malware')));
  assert.ok(result.evidence.every((item) => !item.includes('active malware distribution source')));
});

test('Scenario 18b: UrlhausProvider parses clean no_results correctly', async () => {
  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({ query_status: 'no_results' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://safe.example/index.html', {
    apiKey: 'test-urlhaus-key',
    fetchFn: mockFetch,
  });

  assert.equal(result.status, 'clean');
  assert.equal(result.threatTypes.length, 0);
  assert.equal(result.confidence, 75);
});

test('Scenario 18c: PhishTank supports keyless lookup and omits app_key', async () => {
  const provider = new PhishtankProvider();
  let requestUrl = '';
  let requestInit: RequestInit | undefined;
  const result = await provider.checkUrl('https://example.com/path', {
    apiKey: '',
    fetchFn: async (input, init) => {
      requestUrl = String(input);
      requestInit = init;
      return new Response(
        JSON.stringify({ results: { url: 'https://example.com/path', in_database: false } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    },
  });

  assert.equal(provider.isConfigured(), true);
  assert.equal(requestUrl, 'https://checkurl.phishtank.com/checkurl/');
  assert.equal(requestInit?.method, 'POST');
  assert.equal(new Headers(requestInit?.headers).get('Content-Type'), 'application/x-www-form-urlencoded');
  assert.match(new Headers(requestInit?.headers).get('User-Agent') ?? '', /fraud-link-detector/i);
  const body = new URLSearchParams(String(requestInit?.body));
  assert.equal(body.get('url'), 'https://example.com/path');
  assert.equal(body.get('format'), 'json');
  assert.equal(body.has('app_key'), false);
  assert.equal(result.status, 'clean');
  assert.equal(result.confidence, 70);
});

test('PhishTank HTTP 509 is unavailable and never treated as clean', async () => {
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://example.com/rate-limited', {
    apiKey: '',
    fetchFn: async () => new Response('rate limited', { status: 509 }),
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(result.confidence, 0);
  assert.match(result.error ?? '', /rate limited/i);
  assert.ok(result.evidence.some((item) => item.includes('rate limit')));
});

test('Correlation engine executes PhishTank in keyless mode', async () => {
  const provider = new PhishtankProvider();
  let called = false;
  const report = await correlateThreatIntelligence('https://example.com/keyless-orchestration', {
    providers: [provider],
    apiKeyOverrides: { phishtank: '' },
    fetchFn: async (_input, init) => {
      called = true;
      const body = new URLSearchParams(String(init?.body));
      assert.equal(body.has('app_key'), false);
      return new Response(
        JSON.stringify({ results: { in_database: false } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    },
  });

  assert.equal(called, true);
  assert.equal(report.cleanSourceCount, 1);
  assert.equal(report.providers[0].status, 'clean');
});

test('Scenario 18d: PhishtankProvider parses verified phishing URL correctly', async () => {
  const mockFetch: typeof fetch = async (_input, init) => {
    const body = new URLSearchParams(String(init?.body));
    assert.equal(body.get('app_key'), 'mock-key');
    assert.equal(body.get('format'), 'json');
    assert.equal(body.get('url'), 'https://phishing.example/login');
    return new Response(
      JSON.stringify({
        results: {
          in_database: true,
          valid: true,
          verified: true,
          phish_detail_page: 'https://phishtank.org/phish_detail.php?phish_id=123',
          verified_at: '2026-11-29T12:00:00Z',
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://phishing.example/login', {
    apiKey: 'mock-key',
    fetchFn: mockFetch,
  });

  assert.equal(result.status, 'threat_detected');
  assert.deepEqual(result.threatTypes, ['phishing']);
  assert.equal(result.confidence, 90);
  assert.equal(result.rawReference, 'https://phishtank.org/phish_detail.php?phish_id=123');
});

test('Scenario 18e: SafeBrowsingProvider returns unconfigured when key is missing', async () => {
  const provider = new SafeBrowsingProvider();
  const result = await provider.checkUrl('https://example.com', { apiKey: '' });

  assert.equal(result.status, 'unconfigured');
  assert.equal(result.confidence, 0);
});

test('Scenario 18f: SafeBrowsingProvider enforces the caller timeout for the complete request', async () => {
  const provider = new SafeBrowsingProvider();
  let observedSignal: AbortSignal | undefined;

  const result = await provider.checkUrl('https://example.com/slow-check', {
    apiKey: 'test-safe-browsing-key',
    timeoutMs: 10,
    fetchFn: async (_input, init) => {
      const signal = init?.signal;
      assert.ok(signal, 'Safe Browsing fetch must receive an abort signal');
      observedSignal = signal;

      return await new Promise<Response>((_resolve, reject) => {
        if (signal.aborted) {
          reject(signal.reason);
          return;
        }
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    },
  });

  assert.equal(observedSignal?.aborted, true);
  assert.equal(result.status, 'unavailable');
  assert.match(result.error ?? '', /timed out/i);
  assert.equal(result.confidence, 0);
});

test('UrlhausProvider keeps its timeout active while parsing the response body', async () => {
  const provider = new UrlhausProvider();
  let observedSignal: AbortSignal | undefined;
  const result = await provider.checkUrl('https://example.com/slow-urlhaus-body', {
    apiKey: 'test-urlhaus-key',
    timeoutMs: 10,
    fetchFn: async (_input, init) => {
      const signal = init?.signal;
      assert.ok(signal, 'Provider fetch must receive an abort signal');
      observedSignal = signal;
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          signal.addEventListener('abort', () => controller.error(signal.reason), { once: true });
        },
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    },
  });
  assert.equal(observedSignal?.aborted, true);
  assert.equal(result.status, 'unavailable');
  assert.match(result.error ?? '', /timed out/i);
});

test('PhishtankProvider keeps its timeout active while parsing the response body', async () => {
  const provider = new PhishtankProvider();
  let observedSignal: AbortSignal | undefined;
  const result = await provider.checkUrl('https://example.com/slow-phishtank-body', {
    apiKey: 'test-phishtank-key',
    timeoutMs: 10,
    fetchFn: async (_input, init) => {
      const signal = init?.signal;
      assert.ok(signal, 'Provider fetch must receive an abort signal');
      observedSignal = signal;
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          signal.addEventListener('abort', () => controller.error(signal.reason), { once: true });
        },
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    },
  });
  assert.equal(observedSignal?.aborted, true);
  assert.equal(result.status, 'unavailable');
  assert.match(result.error ?? '', /timed out/i);
});

// ============================================================================
// SUITE 5: API Endpoint Integration Tests (POST /api/threat-intel)
// ============================================================================

let server: http.Server;
let port: number;

before(async () => {
  const mockP1 = createMockProvider('urlhaus', 'URLhaus (abuse.ch)', {
    status: 'clean',
    confidence: 75,
  });
  const mockP2 = createMockProvider('google_safe_browsing', 'Google Safe Browsing v5', {
    status: 'clean',
    confidence: 75,
  });

  const app = createApp({
    threatIntelProviders: [mockP1, mockP2],
    reconResolver: {
      resolve4: async () => ['8.8.8.8'],
      resolve6: async () => [],
      resolveMx: async () => [],
    },
    reconFetch: async () => new Response('', { status: 404 }),
    disableRateLimiting: true,
  });

  await new Promise<void>((resolve) => {
    server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (addr && typeof addr === 'object') {
        port = addr.port;
      }
      resolve();
    });
  });
});

after(async () => {
  await new Promise<void>((resolve) => {
    if (server) server.close(() => resolve());
    else resolve();
  });
});

test('Scenario 19a: POST /api/threat-intel returns 400 on empty or missing URL', async () => {
  const res = await fetch(`http://127.0.0.1:${port}/api/threat-intel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '' }),
  });

  assert.equal(res.status, 400);
  const data = await res.json() as { error?: string };
  assert.ok(data.error?.includes('URL'));
});

test('Scenario 19b: POST /api/threat-intel returns 400 on unsupported protocol (e.g. ftp://)', async () => {
  const res = await fetch(`http://127.0.0.1:${port}/api/threat-intel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'ftp://ftp.example.com/files' }),
  });

  assert.equal(res.status, 400);
  const data = await res.json() as { error?: string };
  assert.ok(data.error?.includes('Unsupported protocol'));
});

test('Scenario 19c: POST /api/threat-intel returns 200 and complete correlation report with no-store cache header', async () => {
  const res = await fetch(`http://127.0.0.1:${port}/api/threat-intel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://clean-example.com/home' }),
  });

  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');

  const report = await res.json() as any;
  assert.equal(report.assessment, 'No Known Threat Records');
  assert.equal(report.confirmedMaliciousCount, 0);
  assert.equal(report.cleanSourceCount, 2);
  assert.ok(Array.isArray(report.providers));
  assert.equal(report.providers.length, 2);
  assert.ok(report.infrastructureCorrelation);
  assert.equal(report.infrastructureCorrelation.dnsStatus, 'resolved');
  assert.ok(report.reconData, 'The correlation endpoint must return the reconnaissance result');
  assert.equal(report.reconData.hostname, 'clean-example.com');
  assert.deepEqual(report.reconData.dns.aRecords, ['8.8.8.8']);
  assert.ok(report.disclaimer);
});

test('Scenario 19d: GET /api discovery includes /api/threat-intel', async () => {
  const res = await fetch(`http://127.0.0.1:${port}/api/`, {
    method: 'GET',
  });

  assert.equal(res.status, 200);
  const body = await res.json() as { endpoints?: string[] };
  assert.ok(Array.isArray(body.endpoints));
  assert.ok(body.endpoints.includes('/api/threat-intel'));
});


test('Scenario 18e: URLhaus missing Auth-Key is explicitly unconfigured and makes no request', async () => {
  const provider = new UrlhausProvider();
  let called = false;
  const result = await provider.checkUrl('https://example.com', {
    apiKey: '',
    fetchFn: async () => {
      called = true;
      return new Response('{}', { status: 200 });
    },
  });

  assert.equal(result.status, 'unconfigured');
  assert.equal(provider.isConfigured(), Boolean(process.env.URLHAUS_API_KEY?.trim()));
  assert.equal(called, false);
});

test('Scenario 18f: URLhaus unknown query_status is unavailable, never clean', async () => {
  const provider = new UrlhausProvider();
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-urlhaus-key',
    fetchFn: async () => new Response(
      JSON.stringify({ query_status: 'invalid_url' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(result.confidence, 0);
});

test('Scenario 18g: PhishTank string valid/verified flags parse n as unverified, not malicious', async () => {
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://submitted.example/login', {
    apiKey: 'test-phishtank-key',
    fetchFn: async () => new Response(
      JSON.stringify({
        results: {
          in_database: true,
          valid: 'n',
          verified: 'n',
          phish_detail_page: 'https://phishtank.org/phish_detail.php?phish_id=456',
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  });

  assert.equal(result.status, 'suspicious');
  assert.notEqual(result.status, 'threat_detected');
});

test('Scenario 18h: PhishTank malformed response is unavailable, never clean', async () => {
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://example.com', {
    apiKey: 'test-phishtank-key',
    fetchFn: async () => new Response(
      JSON.stringify({ unexpected: true }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  });

  assert.equal(result.status, 'unavailable');
  assert.equal(result.confidence, 0);
});


test('Scenario 18i: PhishTank API y/n string flags recognize verified phishing correctly', async () => {
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://verified.example/login', {
    apiKey: 'test-phishtank-key',
    fetchFn: async () => new Response(
      JSON.stringify({
        results: {
          in_database: true,
          valid: 'y',
          verified: 'y',
          phish_detail_page: 'https://phishtank.org/phish_detail.php?phish_id=789',
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  });

  assert.equal(result.status, 'threat_detected');
  assert.deepEqual(result.threatTypes, ['phishing']);
});

test('BUG-007: PhishTank verified=true and valid=false is treated as clean (rejected submission), not suspicious', async () => {
  const provider = new PhishtankProvider();
  for (const [verified, valid] of [[true, false], ['y', 'n']] as const) {
    const result = await provider.checkUrl('https://example.com/', {
      apiKey: '',
      fetchFn: async () => new Response(
        JSON.stringify({
          results: {
            in_database: true,
            valid,
            verified,
            phish_detail_page: 'https://phishtank.org/phish_detail.php?phish_id=999',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    });
    assert.equal(result.status, 'clean');
    assert.deepEqual(result.threatTypes, []);
    assert.equal(result.rawReference, 'https://phishtank.org/phish_detail.php?phish_id=999');
    assert.ok(result.evidence.some((e) => e.includes('not a phishing site')));
  }
});

test('BUG-007: PhishTank verified=false and valid=true remains suspicious (unverified), never confirmed threat or clean', async () => {
  const provider = new PhishtankProvider();
  const result = await provider.checkUrl('https://pending.example/login', {
    apiKey: '',
    fetchFn: async () => new Response(
      JSON.stringify({
        results: {
          in_database: true,
          valid: true,
          verified: false,
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  });
  assert.equal(result.status, 'suspicious');
  assert.deepEqual(result.threatTypes, ['unverified_phishing_submission']);
});
