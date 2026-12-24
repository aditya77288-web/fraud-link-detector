import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isSpecialUseIpv4,
  isSpecialUseIpv6,
  isSpecialUseHostname,
  performDnsRecon,
  performRdapLookup,
  performFullRecon,
  generateReconFindings,
  DnsResolverInterface,
  constructRdapQueryUrl,
  validateRdapOutboundUrl,
  clearRdapBootstrapCacheForTesting,
  resolveRdapBaseUrl,
  getIanaRdapBootstrap,
  ResponseSizeLimitError,
  readResponseBodyWithByteLimit,
  createPinnedLookup,
  ipMatches,
  pinnedHttpsFetch,
} from './dnsRecon.js';

// 1. Valid Domain with A, AAAA, and MX Records
test('DNS Recon: Resolves A, AAAA, and MX records successfully', async () => {
  const mockResolver: DnsResolverInterface = {
    resolve4: async () => ['93.184.215.14'],
    resolve6: async () => ['2606:2800:220:1:248:1893:25c8:1946'],
    resolveMx: async () => [{ exchange: 'mail.example.com', priority: 10 }],
  };

  const result = await performDnsRecon('example.com', mockResolver);
  assert.equal(result.status, 'resolved');
  assert.equal(result.aCount, 1);
  assert.equal(result.aaaaCount, 1);
  assert.equal(result.mxCount, 1);
  assert.equal(result.hasMailExchange, true);
  assert.equal(result.aRecords[0], '93.184.215.14');
});

// 2. Direct IP Address
test('Recon: Direct IP address skips domain DNS and RDAP queries', async () => {
  const result = await performFullRecon('93.184.215.14');
  assert.equal(result.isIpAddress, true);
  assert.equal(result.dns.status, 'skipped');
  assert.equal(result.rdap.status, 'skipped');
  assert.ok(result.findings.some((f) => f.id === 'recon-direct-ip'));
});

// 3. NXDOMAIN / NODATA Handling
test('DNS Recon: Handles NXDOMAIN / NODATA without failing', async () => {
  const nxResolver: DnsResolverInterface = {
    resolve4: async () => {
      const err = new Error('getaddrinfo ENOTFOUND non-existent.domain');
      (err as unknown as { code: string }).code = 'ENOTFOUND';
      throw err;
    },
    resolve6: async () => {
      const err = new Error('getaddrinfo ENOTFOUND non-existent.domain');
      (err as unknown as { code: string }).code = 'ENOTFOUND';
      throw err;
    },
    resolveMx: async () => [],
  };

  const result = await performDnsRecon('non-existent.domain', nxResolver);
  assert.equal(result.status, 'nxdomain');
  assert.equal(result.aCount, 0);
  assert.equal(result.aaaaCount, 0);
});

// 4. DNS Timeout
test('DNS Recon: Handles DNS resolver timeout gracefully', async () => {
  const timeoutResolver: DnsResolverInterface = {
    resolve4: async () => new Promise((resolve) => setTimeout(() => resolve([]), 5000)),
    resolve6: async () => new Promise((resolve) => setTimeout(() => resolve([]), 5000)),
    resolveMx: async () => [],
  };

  const result = await performDnsRecon('slow-dns.test', timeoutResolver);
  assert.equal(result.status, 'timeout');
  assert.ok(result.message?.includes('timed out'));
});

// 5. Newly Registered Domain (<= 30 days)
test('RDAP: Flags newly registered domain under 30 days old', async () => {
  const now = new Date();
  const fiveDaysAgo = new Date(now.getTime() - 5 * 24 * 60 * 60 * 1000).toISOString();

  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        events: [
          { eventAction: 'registration', eventDate: fiveDaysAgo },
          { eventAction: 'expiration', eventDate: '2027-10-25T00:00:00Z' },
        ],
        entities: [{ roles: ['registrar'], handle: 'Test Registrar Inc.' }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const result = await performRdapLookup('brand-new-site.com', mockFetch);
  assert.equal(result.status, 'available');
  assert.ok(result.domainAgeDays! <= 6);

  const mockResolver: DnsResolverInterface = {
    resolve4: async () => ['1.2.3.4'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const full = await performFullRecon('brand-new-site.com', mockResolver, mockFetch);
  const nrdFinding = full.findings.find((f) => f.id === 'recon-nrd');
  assert.ok(nrdFinding, 'Should include NRD warning finding');
  assert.equal(nrdFinding?.severity, 'warning');
});

// 6. Established Domain (> 10 years)
test('RDAP: Recognizes well-established domain registration', async () => {
  const twentyYearsAgo = '2005-01-15T00:00:00Z';

  const mockFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        events: [
          { eventAction: 'registration', eventDate: twentyYearsAgo },
          { eventAction: 'expiration', eventDate: '2030-01-15T00:00:00Z' },
        ],
        entities: [{ roles: ['registrar'], handle: 'Legacy Registrar' }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const result = await performRdapLookup('veteran-domain.org', mockFetch);
  assert.equal(result.status, 'available');
  assert.ok(result.domainAgeDays! > 3650);

  const mockResolver: DnsResolverInterface = {
    resolve4: async () => ['8.8.8.8'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const full = await performFullRecon('veteran-domain.org', mockResolver, mockFetch);
  const estFinding = full.findings.find((f) => f.id === 'recon-established-domain');
  assert.ok(estFinding);
  assert.equal(estFinding?.severity, 'neutral');
});

// 7. Unsupported or Redacted RDAP Response
test('RDAP: Handles 404/501 as unsupported and missing dates as redacted', async () => {
  const notFoundFetch: typeof fetch = async () => new Response('Not Found', { status: 404 });
  const unsupported = await performRdapLookup('special-tld.cc', notFoundFetch);
  assert.equal(unsupported.status, 'unsupported');

  const redactedFetch: typeof fetch = async () => {
    return new Response(
      JSON.stringify({
        entities: [{ roles: ['registrar'], handle: 'Privacy Registrar' }],
        events: [],
        remarks: [{ description: ['redacted for privacy'] }],
      }),
      { status: 200 }
    );
  };
  const redacted = await performRdapLookup('private-domain.com', redactedFetch);
  assert.equal(redacted.status, 'redacted');
});

// 8. Malformed RDAP Response
test('RDAP: Handles malformed JSON payload safely', async () => {
  const malformedFetch: typeof fetch = async () => new Response('{ invalid json :::', { status: 200 });
  const result = await performRdapLookup('bad-json.com', malformedFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message);
});

// 9. RDAP Timeout
test('RDAP: Handles network timeout gracefully', async () => {
  const timeoutFetch: typeof fetch = async () => {
    const err = new Error('The operation was aborted');
    err.name = 'TimeoutError';
    throw err;
  };
  const result = await performRdapLookup('slow-rdap.com', timeoutFetch);
  assert.equal(result.status, 'timeout');
  assert.ok(result.message?.includes('timed out'));
});

// 10. Private & Special-Use Addresses Protection (SSRF)
test('SSRF Protection: Rejects localhost, 127.0.0.1, and RFC 1918 private ranges', () => {
  // IPv4 checks
  assert.equal(isSpecialUseIpv4('127.0.0.1'), true);
  assert.equal(isSpecialUseIpv4('10.0.5.1'), true);
  assert.equal(isSpecialUseIpv4('192.168.1.100'), true);
  assert.equal(isSpecialUseIpv4('172.16.0.1'), true);
  assert.equal(isSpecialUseIpv4('172.31.255.255'), true);
  assert.equal(isSpecialUseIpv4('169.254.1.1'), true);
  assert.equal(isSpecialUseIpv4('8.8.8.8'), false);
  assert.equal(isSpecialUseIpv4('93.184.215.14'), false);

  // Hostname checks
  assert.equal(isSpecialUseHostname('localhost'), true);
  assert.equal(isSpecialUseHostname('sub.localhost'), true);
  assert.equal(isSpecialUseHostname('service.internal'), true);
  assert.equal(isSpecialUseHostname('test.local'), true);
  assert.equal(isSpecialUseHostname('example.com'), false);
});

// 11. IPv4-Mapped IPv6
test('SSRF Protection: Identifies IPv4-mapped IPv6 loopback and private addresses', () => {
  assert.equal(isSpecialUseIpv6('::ffff:127.0.0.1'), true);
  assert.equal(isSpecialUseIpv6('::ffff:192.168.1.1'), true);
  assert.equal(isSpecialUseIpv6('::ffff:7f00:1'), true); // Hex loopback
  assert.equal(isSpecialUseIpv6('::ffff:8.8.8.8'), false); // Public IPv4 mapped
  assert.equal(isSpecialUseIpv6('::ffff:0808:0808'), false); // Public hex IPv4 mapped
  assert.equal(isSpecialUseIpv6('::1'), true);
  assert.equal(isSpecialUseIpv6('fe80::1'), true);
  assert.equal(isSpecialUseIpv6('fc00::1'), true);
  assert.equal(isSpecialUseIpv6('2606:2800:220:1:248:1893:25c8:1946'), false);
});

// 12. SSRF Protection: Domains resolving exclusively to private IPs are blocked
test('SSRF Protection: Domains resolving exclusively to 127.0.0.1 are marked special-use', async () => {
  const privateResolver: DnsResolverInterface = {
    resolve4: async () => ['127.0.0.1'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const result = await performFullRecon('local-spoof.com', privateResolver);
  assert.equal(result.isSpecialUse, true);
  assert.equal(result.rdap.status, 'skipped');
  assert.ok(result.findings.some((f) => f.id === 'recon-resolved-private'));
});

// 13. Upstream HTTP 500 error in RDAP
test('RDAP: Handles upstream 500 error without throwing', async () => {
  const serverErrorFetch: typeof fetch = async () => new Response('Internal Server Error', { status: 500 });
  const result = await performRdapLookup('server-error.com', serverErrorFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('500'));
});

// 14. SSRF Protection: Carrier-Grade NAT (RFC 6598) and Benchmark (RFC 2544) Ranges
test('SSRF Protection: Rejects Carrier-Grade NAT (100.64.0.0/10) and Benchmark (198.18.0.0/15) ranges', () => {
  assert.equal(isSpecialUseIpv4('100.64.0.1'), true);
  assert.equal(isSpecialUseIpv4('100.127.255.254'), true);
  assert.equal(isSpecialUseIpv4('100.63.255.255'), false); // Just outside CGNAT
  assert.equal(isSpecialUseIpv4('100.128.0.1'), false); // Just outside CGNAT
  assert.equal(isSpecialUseIpv4('198.18.0.1'), true);
  assert.equal(isSpecialUseIpv4('198.19.255.254'), true);
});

test('Recon: Direct reserved IP is marked special-use and skips external lookups', async () => {
  const result = await performFullRecon('192.0.2.1');
  assert.equal(result.isIpAddress, true);
  assert.equal(result.isSpecialUse, true);
  assert.equal(result.dns.status, 'skipped');
  assert.equal(result.rdap.status, 'skipped');
  assert.ok(result.findings.some((finding) => finding.id === 'recon-special-use'));
});

// 15. IANA non-globally-reachable special-purpose ranges
test('SSRF Protection: Rejects additional IANA non-globally-reachable IPv4 and IPv6 ranges', () => {
  // IPv4 special-purpose and documentation blocks; preserve the two
  // globally reachable exceptions inside 192.0.0.0/24.
  for (const address of [
    '192.0.0.1',
    '192.0.0.8',
    '192.0.0.170',
    '192.0.2.1',
    '192.88.99.1',
    '198.51.100.1',
    '203.0.113.1',
  ]) {
    assert.equal(isSpecialUseIpv4(address), true, address);
  }
  assert.equal(isSpecialUseIpv4('192.0.0.9'), false);
  assert.equal(isSpecialUseIpv4('192.0.0.10'), false);
  assert.equal(isSpecialUseIpv4('192.31.196.1'), false);

  // IPv6 special-purpose blocks that are not globally reachable.
  for (const address of [
    // NAT64 and 6to4 can encode private IPv4 destinations.
    '64:ff9b::7f00:1',
    '64:ff9b::a00:1',
    '64:ff9b:1::1',
    '2002:7f00:1::',
    '2002:0a00:1::',
    '100::1',
    '100:0:0:1::1',
    '2001:2::1',
    '2001:db8::1',
    '3fff::1',
    '5f00::1',
  ]) {
    assert.equal(isSpecialUseIpv6(address), true, address);
  }

  // Keep the globally reachable IANA allocations inside 2001::/23 allowed.
  for (const address of [
    '2001:1::1',
    '2001:1::2',
    '2001:1::3',
    '2001:3::1',
    '2001:4:112::1',
    '2001:20::1',
    '2001:30::1',
  ]) {
    assert.equal(isSpecialUseIpv6(address), false, address);
  }
});

// 15. SSRF Protection: IPv4-compatible IPv6 notation
test('SSRF Protection: Rejects all deprecated IPv4-compatible IPv6 destinations', () => {
  assert.equal(isSpecialUseIpv6('::127.0.0.1'), true);
  assert.equal(isSpecialUseIpv6('::192.168.1.1'), true);
  assert.equal(isSpecialUseIpv6('::10.0.0.1'), true);
  assert.equal(isSpecialUseIpv6('::93.184.215.14'), true);
  assert.equal(isSpecialUseIpv6('::5db8:d70e'), true); // Hex-encoded IPv4-compatible address
  assert.equal(isSpecialUseIpv6('::ffff:5db8:d70e'), false); // Public IPv4-mapped address remains supported
});

// 16. SSRF Protection: Mixed public and private IP resolution (DNS rebinding)
test('SSRF Protection: Detects mixed public and private IP resolution (DNS rebinding)', async () => {
  const mixedResolver: DnsResolverInterface = {
    resolve4: async () => ['93.184.215.14', '127.0.0.1'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const result = await performFullRecon('rebind-test.com', mixedResolver);
  assert.equal(result.isSpecialUse, true);
  assert.equal(result.rdap.status, 'skipped');
  assert.ok(result.findings.some((f) => f.id === 'recon-resolved-private'));
  assert.ok(result.findings.some((f) => f.title.includes('DNS Rebinding Risk')));
});

// 17. Comprehensive RDAP Status Contract Tests (available, redacted, unavailable, unsupported, timeout, error)
test('RDAP Status Contract: Distinguishes available, redacted, unavailable, unsupported, timeout, and error', async () => {
  // 1. available
  const availableFetch: typeof fetch = async () => new Response(JSON.stringify({
    events: [{ eventAction: 'registration', eventDate: '2015-06-15T00:00:00Z' }]
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  const r1 = await performRdapLookup('test.com', availableFetch);
  assert.equal(r1.status, 'available');
  assert.ok(r1.registrationDate);

  // 2. redacted (explicit redaction property or notice/remark)
  const redactedFetch: typeof fetch = async () => new Response(JSON.stringify({
    events: [],
    remarks: [{ description: ['Registration data withheld under privacy policy'] }]
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  const r2 = await performRdapLookup('test.com', redactedFetch);
  assert.equal(r2.status, 'redacted');

  // 3. unavailable (no registration date and no explicit redaction metadata)
  const unavailableFetch: typeof fetch = async () => new Response(JSON.stringify({
    events: [],
    remarks: []
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  const r3 = await performRdapLookup('test.com', unavailableFetch);
  assert.equal(r3.status, 'unavailable');

  // Findings generation tests for redacted and unavailable
  const findingsRedacted = generateReconFindings('test.com', false, { status: 'resolved', aRecords: ['1.2.3.4'], aaaaRecords: [], mxRecords: [], aCount: 1, aaaaCount: 0, mxCount: 0, hasMailExchange: false }, { status: 'redacted' });
  assert.ok(findingsRedacted.some(f => f.id === 'recon-rdap-redacted'));

  const findingsUnavailable = generateReconFindings('test.com', false, { status: 'resolved', aRecords: ['1.2.3.4'], aaaaRecords: [], mxRecords: [], aCount: 1, aaaaCount: 0, mxCount: 0, hasMailExchange: false }, { status: 'unavailable' });
  assert.ok(findingsUnavailable.some(f => f.id === 'recon-rdap-unavailable'));

  // 4. unsupported (404/501)
  const unsupportedFetch: typeof fetch = async () => new Response('Not Found', { status: 404 });
  const r4 = await performRdapLookup('test.cc', unsupportedFetch);
  assert.equal(r4.status, 'unsupported');

  // 5. timeout
  const timeoutFetch: typeof fetch = async () => {
    const err = new Error('Timeout');
    err.name = 'TimeoutError';
    throw err;
  };
  const r5 = await performRdapLookup('test.com', timeoutFetch);
  assert.equal(r5.status, 'timeout');

  // 6. error (HTTP 500)
  const errorFetch: typeof fetch = async () => new Response('Error', { status: 500 });
  const r6 = await performRdapLookup('test.com', errorFetch);
  assert.equal(r6.status, 'error');
  assert.ok(!r6.message?.includes('privacy'));
});

// 18. Correct /domain/{domain} RDAP Path Construction
test('RDAP Endpoint Construction: constructRdapQueryUrl correctly builds /domain/{domain} path', () => {
  assert.equal(
    constructRdapQueryUrl('https://rdap.verisign.com/com/v1/', 'example.com'),
    'https://rdap.verisign.com/com/v1/domain/example.com'
  );
  assert.equal(
    constructRdapQueryUrl('https://rdap.org', 'test.org'),
    'https://rdap.org/domain/test.org'
  );
  assert.equal(
    constructRdapQueryUrl('https://rdap.org/', 'test.org'),
    'https://rdap.org/domain/test.org'
  );
  assert.equal(
    constructRdapQueryUrl('https://rdap.org/domain/', 'sub.domain.co'),
    'https://rdap.org/domain/sub.domain.co'
  );
});

test('RDAP Endpoint Construction: performRdapLookup queries exact /domain/{domain} path', async () => {
  let requestedUrl = '';
  const mockFetch: typeof fetch = async (url) => {
    requestedUrl = typeof url === 'string' ? url : url.toString();
    return new Response(JSON.stringify({
      events: [{ eventAction: 'registration', eventDate: '2021-05-10T00:00:00Z' }]
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };

  await performRdapLookup('example.com', mockFetch);
  assert.ok(requestedUrl.includes('/domain/example.com'), `Requested URL "${requestedUrl}" must contain /domain/example.com`);
  assert.ok(!requestedUrl.includes('/domain/domain/'), 'Must not duplicate /domain/');
});

// 19. IANA Bootstrap RFC 9224 Longest-Match TLD Selection
test('IANA Bootstrap: RFC 9224 longest-match TLD selection matches most specific suffix', async () => {
  clearRdapBootstrapCacheForTesting();
  const mockBootstrap = {
    version: '1.0',
    publication: '2026-01-01',
    services: [
      [['uk'], ['https://rdap.nominet.uk/']],
      [['co.uk'], ['https://rdap.specific.uk/']],
      [['fed.us'], ['https://rdap.fed.gov/']],
      [['us'], ['https://rdap.us/']],
    ],
  };

  const mockFetch: typeof fetch = async () => {
    return new Response(JSON.stringify(mockBootstrap), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };

  // 'example.co.uk' has 2 matching labels for 'co.uk' vs 1 for 'uk' -> selects co.uk server
  const urlCoUk = await resolveRdapBaseUrl('example.co.uk', mockFetch);
  assert.equal(urlCoUk, 'https://rdap.specific.uk/');

  // 'example.uk' only matches 'uk' (1 label)
  clearRdapBootstrapCacheForTesting();
  const urlUk = await resolveRdapBaseUrl('example.uk', mockFetch);
  assert.equal(urlUk, 'https://rdap.nominet.uk/');

  // 'sub.dept.fed.us' matches 'fed.us' (2 labels) over 'us' (1 label)
  clearRdapBootstrapCacheForTesting();
  const urlFedUs = await resolveRdapBaseUrl('sub.dept.fed.us', mockFetch);
  assert.equal(urlFedUs, 'https://rdap.fed.gov/');

  clearRdapBootstrapCacheForTesting();
});

// 20. Invalid and Oversized Bootstrap Responses
test('IANA Bootstrap: Handles oversized bootstrap response (> 1MB) safely and falls back', async () => {
  clearRdapBootstrapCacheForTesting();
  const oversizedData = 'x'.repeat(1048577);
  const oversizedFetch: typeof fetch = async () => {
    return new Response(oversizedData, {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Content-Length': '1048577' },
    });
  };

  // Should not throw, should fall back to TLD default
  const fallbackUrl = await resolveRdapBaseUrl('test.com', oversizedFetch);
  assert.equal(fallbackUrl, 'https://rdap.verisign.com/com/v1/');
  clearRdapBootstrapCacheForTesting();
});

test('IANA Bootstrap: Handles malformed and non-JSON bootstrap responses safely', async () => {
  clearRdapBootstrapCacheForTesting();
  const badJsonFetch: typeof fetch = async () => {
    return new Response('<html>502 Bad Gateway</html>', { status: 502, headers: { 'Content-Type': 'text/html' } });
  };

  const fallbackUrl = await resolveRdapBaseUrl('test.org', badJsonFetch);
  assert.equal(fallbackUrl, 'https://rdap.publicinterestregistry.org/rdap/');
  clearRdapBootstrapCacheForTesting();

  // Malformed structure (missing services)
  const malformedStructureFetch: typeof fetch = async () => {
    return new Response(JSON.stringify({ notServices: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const fallbackUrl2 = await resolveRdapBaseUrl('test.net', malformedStructureFetch);
  assert.equal(fallbackUrl2, 'https://rdap.verisign.com/com/v1/');
  clearRdapBootstrapCacheForTesting();
});

// 21. Redirects to Private or Untrusted Destinations
test('RDAP Security: Rejects redirects to HTTP (unencrypted downgrade)', async () => {
  const redirectHttpFetch: typeof fetch = async (url) => {
    const urlStr = url.toString();
    if (urlStr.startsWith('https://')) {
      return new Response(null, {
        status: 302,
        headers: { Location: 'http://insecure-rdap.example.org/domain/example.com' },
      });
    }
    return new Response('Insecure response', { status: 200 });
  };

  const result = await performRdapLookup('example.com', redirectHttpFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('Only HTTPS') || result.message?.includes('security policy'));
});

test('RDAP Security: Rejects redirects to loopback (127.0.0.1) and private IPs', async () => {
  const loopbackTargets = [
    'https://127.0.0.1/domain/example.com',
    'https://localhost:8443/domain/example.com',
    'https://169.254.169.254/latest/meta-data',
    'https://192.168.1.1/domain/example.com',
    'https://10.0.0.1/domain/example.com',
  ];

  for (const target of loopbackTargets) {
    const redirectFetch: typeof fetch = async () => {
      return new Response(null, {
        status: 302,
        headers: { Location: target },
      });
    };

    const result = await performRdapLookup('example.com', redirectFetch);
    assert.equal(result.status, 'error');
    assert.ok(result.message?.includes('reserved') || result.message?.includes('private') || result.message?.includes('security policy'));
  }
});

test('RDAP Security: Rejects redirects to domains resolving to private IPs (DNS rebinding)', async () => {
  const rebindingResolver: DnsResolverInterface = {
    resolve4: async (hostname) => {
      if (hostname === 'rebind-rdap.attacker-registry.org') return ['127.0.0.1'];
      return ['93.184.215.14'];
    },
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const redirectFetch: typeof fetch = async () => {
    return new Response(null, {
      status: 302,
      headers: { Location: 'https://rebind-rdap.attacker-registry.org/domain/example.com' },
    });
  };

  const result = await performRdapLookup('example.com', redirectFetch, rebindingResolver);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('restricted') || result.message?.includes('security policy'));
});

test('RDAP Security: Follows valid HTTPS redirect to trustworthy endpoint', async () => {
  let hop = 0;
  const validRedirectFetch: typeof fetch = async (url) => {
    hop++;
    if (hop === 1) {
      return new Response(null, {
        status: 302,
        headers: { Location: 'https://rdap.authoritative-registry.com/domain/example.com' },
      });
    }
    return new Response(JSON.stringify({
      events: [{ eventAction: 'registration', eventDate: '2018-03-20T00:00:00Z' }]
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };

  const safeResolver: DnsResolverInterface = {
    resolve4: async () => ['93.184.215.14'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const result = await performRdapLookup('example.com', validRedirectFetch, safeResolver);
  assert.equal(result.status, 'available');
  assert.equal(result.registrationDate, '2018-03-20T00:00:00Z');
  assert.equal(hop, 2);
});

test('RDAP Security: Aborts infinite redirect loop safely', async () => {
  const infiniteLoopFetch: typeof fetch = async () => {
    return new Response(null, {
      status: 302,
      headers: { Location: 'https://rdap.loop.example.com/domain/example.com' },
    });
  };

  const safeResolver: DnsResolverInterface = {
    resolve4: async () => ['93.184.215.14'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const result = await performRdapLookup('example.com', infiniteLoopFetch, safeResolver);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('redirect hops'));
});

// 22. Oversized RDAP Response Body Safety
test('RDAP: Handles oversized RDAP response body safely (> 512KB)', async () => {
  const oversizedData = 'a'.repeat(524289);
  const oversizedFetch: typeof fetch = async () => {
    return new Response(oversizedData, {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Content-Length': '524289' },
    });
  };

  const result = await performRdapLookup('example.com', oversizedFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('size limit'));
});

// 23. Streaming Response-Size Limits: Oversized streamed bootstrap without Content-Length
test('IANA Bootstrap: Handles oversized streamed bootstrap response without Content-Length (> 1MB)', async () => {
  clearRdapBootstrapCacheForTesting();
  let cancelled = false;
  const chunk64k = new Uint8Array(64 * 1024);
  const stream = new ReadableStream({
    start(controller) {
      // 20 chunks of 64KB = 1,280KB > 1,048,576 bytes
      for (let i = 0; i < 20; i++) {
        controller.enqueue(chunk64k);
      }
    },
    cancel() {
      cancelled = true;
    },
  });

  const oversizedStreamFetch: typeof fetch = async () => {
    return new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'application/json' }, // No Content-Length
    });
  };

  const bootstrap = await getIanaRdapBootstrap(oversizedStreamFetch);
  assert.equal(bootstrap, null);
  assert.equal(cancelled, true, 'Stream reader should be cancelled when 1MB limit is exceeded');
  clearRdapBootstrapCacheForTesting();
});

// 24. Streaming Response-Size Limits: Oversized streamed RDAP without Content-Length
test('RDAP: Handles oversized streamed RDAP response without Content-Length (> 512KB)', async () => {
  let cancelled = false;
  const chunk64k = new Uint8Array(64 * 1024);

  const oversizedStreamFetch: typeof fetch = async (url) => {
    const urlStr = url.toString();
    if (urlStr.includes('iana.org')) {
      return new Response(
        JSON.stringify({ version: '1.0', publication: '2026-01-01', services: [] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    const stream = new ReadableStream({
      start(controller) {
        // 12 chunks of 64KB = 768KB > 524,288 bytes
        for (let i = 0; i < 12; i++) {
          controller.enqueue(chunk64k);
        }
      },
      cancel() {
        cancelled = true;
      },
    });

    return new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'application/json' }, // No Content-Length
    });
  };

  const result = await performRdapLookup('example.com', oversizedStreamFetch);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('size limit'));
  assert.equal(cancelled, true, 'Stream reader should be cancelled when 512KB limit is exceeded');
});

// 25. Streaming Response-Size Limits: Chunked responses exceeding limits halts reading immediately
test('Streaming Limits: Chunked response exceeding limits halts reading immediately', async () => {
  let chunksDelivered = 0;
  const chunk50k = new Uint8Array(50 * 1024);
  const stream = new ReadableStream({
    pull(controller) {
      chunksDelivered++;
      controller.enqueue(chunk50k);
    },
  });

  const response = new Response(stream, {
    status: 200,
    headers: { 'Transfer-Encoding': 'chunked' },
  });

  await assert.rejects(
    () => readResponseBodyWithByteLimit(response, 200 * 1024, 'chunked-test'),
    (err: unknown) => err instanceof ResponseSizeLimitError
  );
  // With 50KB chunks and a 200KB limit, reading must halt as soon as 5 chunks (250KB) are read
  assert.ok(chunksDelivered <= 6, `Should stop pulling chunks promptly, got ${chunksDelivered}`);
});

// 26. Streaming Response-Size Limits: Stream cancellation verification
test('Streaming Limits: readResponseBodyWithByteLimit cancels reader with cancellation reason', async () => {
  let cancelReason: unknown = null;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(200));
      controller.enqueue(new Uint8Array(200));
    },
    cancel(reason) {
      cancelReason = reason;
    },
  });

  const response = new Response(stream);
  await assert.rejects(
    () => readResponseBodyWithByteLimit(response, 250, 'cancellation-test'),
    (err: unknown) => err instanceof ResponseSizeLimitError
  );
  assert.ok(cancelReason !== null, 'Stream reader must invoke cancel with a reason');
});

// 27. Streaming Response-Size Limits: Measures actual UTF-8 bytes, not JavaScript string characters
test('Streaming Limits: Measures actual UTF-8 bytes, not JavaScript string characters', async () => {
  // '🔥' is 1 JS code point (length 2 in UTF-16 code units), but 4 bytes in UTF-8
  // 60 fire emojis = 120 UTF-16 code units in string length, but 240 bytes in UTF-8
  const fireString = '🔥'.repeat(60);
  const encodedBytes = new TextEncoder().encode(fireString);
  assert.equal(fireString.length, 120); // 120 characters / UTF-16 code units
  assert.equal(encodedBytes.byteLength, 240); // 240 UTF-8 bytes

  // If byte limit is 150 bytes: string characters (120) < 150, but bytes (240) > 150!
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(encodedBytes);
      controller.close();
    },
  });

  const response = new Response(stream);
  await assert.rejects(
    () => readResponseBodyWithByteLimit(response, 150, 'byte-measure-test'),
    (err: unknown) => {
      assert.ok(err instanceof ResponseSizeLimitError);
      assert.ok(err.message.includes('150 bytes'));
      assert.ok(err.message.includes('240 bytes'));
      return true;
    }
  );
});

// 28. DNS Pinning: createPinnedLookup resolves exclusively to pinned IP bypassing OS DNS
test('DNS Pinning: createPinnedLookup resolves exclusively to pinned IP bypassing OS DNS', () => {
  const pinnedIp = '93.184.215.14';
  const lookup = createPinnedLookup(pinnedIp);

  let returnedAddress = '';
  let returnedFamily = 0;
  lookup('malicious-rebind.attacker.com', {}, (err, address, family) => {
    assert.equal(err, null);
    returnedAddress = address as string;
    returnedFamily = family as number;
  });

  assert.equal(returnedAddress, pinnedIp);
  assert.equal(returnedFamily, 4);

  // Test with { all: true }
  let returnedAll: Array<{ address: string; family: number }> = [];
  lookup('malicious-rebind.attacker.com', { all: true }, (err, addresses) => {
    assert.equal(err, null);
    returnedAll = addresses as Array<{ address: string; family: number }>;
  });

  assert.equal(returnedAll.length, 1);
  assert.equal(returnedAll[0].address, pinnedIp);
  assert.equal(returnedAll[0].family, 4);
});

// 29. DNS Pinning: ipMatches verifies IP matching including IPv4-mapped IPv6
test('DNS Pinning: ipMatches verifies IP matching including IPv4-mapped IPv6', () => {
  assert.equal(ipMatches('93.184.215.14', '93.184.215.14'), true);
  assert.equal(ipMatches('::ffff:93.184.215.14', '93.184.215.14'), true);
  assert.equal(ipMatches('93.184.215.14', '::ffff:93.184.215.14'), true);
  assert.equal(ipMatches('127.0.0.1', '93.184.215.14'), false);
  assert.equal(ipMatches(undefined, '93.184.215.14'), false);
});

// 30. DNS Pinning: pinnedHttpsFetch rejects unencrypted HTTP URLs immediately
test('DNS Pinning: pinnedHttpsFetch rejects unencrypted HTTP URLs immediately', async () => {
  await assert.rejects(
    () => pinnedHttpsFetch(new URL('http://insecure.example.com'), '93.184.215.14'),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.ok(err.message.includes('Only HTTPS is permitted'));
      return true;
    }
  );
});

// 31. DNS Pinning: Rejects redirects resolving to Carrier-Grade NAT (RFC 6598) or private IPs
test('DNS Pinning: Rejects redirects resolving to Carrier-Grade NAT (RFC 6598) or private IPs', async () => {
  const restrictedResolver: DnsResolverInterface = {
    resolve4: async (hostname) => {
      if (hostname === 'cgnat-redirect.attacker.org') return ['100.64.0.1'];
      if (hostname === 'rfc1918-redirect.attacker.org') return ['10.0.0.1'];
      return ['93.184.215.14'];
    },
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  const redirectCgnatFetch: typeof fetch = async () => {
    return new Response(null, {
      status: 302,
      headers: { Location: 'https://cgnat-redirect.attacker.org/domain/example.com' },
    });
  };

  const r1 = await performRdapLookup('example.com', redirectCgnatFetch, restrictedResolver);
  assert.equal(r1.status, 'error');
  assert.ok(r1.message?.includes('restricted address') || r1.message?.includes('security policy'));

  const redirectRfc1918Fetch: typeof fetch = async () => {
    return new Response(null, {
      status: 302,
      headers: { Location: 'https://rfc1918-redirect.attacker.org/domain/example.com' },
    });
  };

  const r2 = await performRdapLookup('example.com', redirectRfc1918Fetch, restrictedResolver);
  assert.equal(r2.status, 'error');
  assert.ok(r2.message?.includes('restricted address') || r2.message?.includes('security policy'));
});

// 32. DNS Pinning: Fails closed on RDAP host DNS resolution timeout
test('DNS Pinning: Fails closed on RDAP host DNS resolution timeout', async () => {
  const timeoutResolver: DnsResolverInterface = {
    resolve4: async () => new Promise((resolve) => setTimeout(() => resolve([]), 5000)),
    resolve6: async () => new Promise((resolve) => setTimeout(() => resolve([]), 5000)),
    resolveMx: async () => [],
  };

  const result = await performRdapLookup('example.com', fetch, timeoutResolver);
  assert.equal(result.status, 'timeout');
  assert.ok(result.message?.includes('timed out'));
});

// 33. DNS Pinning: Fails closed on RDAP host DNS resolution error (ENOTFOUND / no records)
test('DNS Pinning: Fails closed on RDAP host DNS resolution error (ENOTFOUND / no records)', async () => {
  const failResolver: DnsResolverInterface = {
    resolve4: async () => {
      const err = new Error('getaddrinfo ENOTFOUND rdap.verisign.com');
      (err as unknown as { code: string }).code = 'ENOTFOUND';
      throw err;
    },
    resolve6: async () => {
      const err = new Error('getaddrinfo ENOTFOUND rdap.verisign.com');
      (err as unknown as { code: string }).code = 'ENOTFOUND';
      throw err;
    },
    resolveMx: async () => [],
  };

  const result = await performRdapLookup('example.com', fetch, failResolver);
  assert.equal(result.status, 'error');
  assert.ok(result.message?.includes('network or DNS failure') || result.message?.includes('DNS resolution failed'));
});

// 34. RDAP Logging: INVALID_REDIRECT_URL must not log raw untrusted Location header secrets
test('RDAP Logging: INVALID_REDIRECT_URL omits raw Location header, credentials, and tokens from logs', async () => {
  const secretUser = 'rdap-log-user';
  const secretPass = 'rdap-log-secret-pass';
  const secretToken = 'rdap-secret-token-abcdef1234567890';
  const maliciousLocation = `https://[invalid-ipv6/${secretUser}:${secretPass}@?token=${secretToken}`;

  const loggedMessages: string[] = [];
  const originalConsoleError = console.error;
  console.error = (...args: unknown[]) => {
    loggedMessages.push(args.map((a) => String(a)).join(' '));
  };

  const invalidRedirectFetch: typeof fetch = async () =>
    new Response(null, {
      status: 302,
      headers: { Location: maliciousLocation },
    });

  const publicResolver: DnsResolverInterface = {
    resolve4: async () => ['93.184.215.14'],
    resolve6: async () => [],
    resolveMx: async () => [],
  };

  try {
    const result = await performRdapLookup('example.com', invalidRedirectFetch, publicResolver);
    assert.equal(result.status, 'error');
    assert.ok(result.message?.includes('invalid redirect location'));

    const combinedLogs = loggedMessages.join('\n');
    assert.ok(
      combinedLogs.includes('[INVALID_REDIRECT_URL]'),
      'Expected INVALID_REDIRECT_URL diagnostic classification to be preserved'
    );
    assert.ok(
      combinedLogs.includes('(redirect location omitted)'),
      'Expected explicit omission marker in log message'
    );
    for (const secret of [maliciousLocation, secretUser, secretPass, secretToken]) {
      assert.ok(!combinedLogs.includes(secret), `Sensitive redirect value leaked into logs: ${secret}`);
    }
  } finally {
    console.error = originalConsoleError;
  }
});

// 35. SSRF Hardening: Non-canonical hex IPv4-mapped IPv6, site-local, zone IDs, and malformed IPv6
test('SSRF IPv6 Guard: Blocks non-canonical hex IPv4-mapped, site-local, translated, zone-ID, and malformed IPv6', () => {
  const blockedAddresses = [
    '0::ffff:7f00:1',
    '0000:0000:0000:0000:0000:ffff:7f00:0001',
    '0000:0000:0000:0000:0000:ffff:a9fe:a9fe',
    '::0:ffff:c0a8:0101',
    '0::ffff:0a00:0001',
    '::ffff:0:127.0.0.1',
    'fec0::1',
    '::1%eth0',
    'fe80::1%eth0',
    '::ggg',
  ];
  for (const addr of blockedAddresses) {
    assert.equal(isSpecialUseIpv6(addr), true, `Expected IPv6 ${addr} to be blocked`);
  }

  // Public addresses must remain allowed
  assert.equal(isSpecialUseIpv6('::ffff:93.184.216.34'), false);
  assert.equal(isSpecialUseIpv6('2001:4860:4860::8888'), false);
});

// 36. SSRF Hardening: Trailing-dot special-use hostnames and home.arpa
test('SSRF Hostname Guard: Blocks trailing-dot special-use hostnames and home.arpa', () => {
  const blockedHosts = [
    'localhost.',
    'sub.localhost.',
    'metadata.google.internal.',
    'printer.local.',
    'service.test.',
    'foo.invalid.',
    'bar.example.',
    'home.arpa',
    'router.home.arpa.',
    '127.0.0.1.',
    '[::1]',
  ];
  for (const host of blockedHosts) {
    assert.equal(isSpecialUseHostname(host), true, `Expected hostname ${host} to be blocked`);
  }
  assert.equal(isSpecialUseHostname('example.com'), false);
  assert.equal(isSpecialUseHostname('example.com.'), false);
});
