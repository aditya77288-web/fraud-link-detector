import test from 'node:test';
import assert from 'node:assert/strict';
import { parseUrl } from './urlParser.js';
import { assessUrlRisk } from './riskEngine.js';
import {
  analyzeBrandImpersonation,
  decodePunycodeLabel,
  getRegistrableDomainDetails,
  damerauLevenshteinDistance,
  CONFUSABLES_MAP,
} from './lookalikeEngine.js';
import { CURATED_BRANDS } from './brandDataset.js';

// ============================================================================
// 1. Legitimate official brand domain
// ============================================================================
test('Case 1: Legitimate official brand domains are never flagged as impersonation', () => {
  const officialUrls = [
    'https://paypal.com',
    'https://microsoft.com',
    'https://google.com',
    'https://apple.com',
    'https://amazon.com',
    'https://netflix.com',
  ];

  for (const rawUrl of officialUrls) {
    const parsed = parseUrl(rawUrl);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'No Similarity Detected', `Expected clean status for ${rawUrl}`);
    assert.equal(analysis.isLegitimateOfficial, true, `Expected isLegitimateOfficial=true for ${rawUrl}`);
    assert.ok(analysis.suspectedBrand, `Expected recognized brand for ${rawUrl}`);
    assert.equal(analysis.reasons.length, 0, `Expected 0 reasons for ${rawUrl}`);

    const risk = assessUrlRisk(parsed, analysis);
    const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
    assert.equal(rule11, undefined, 'Official brand domain must not trigger Rule 11');
  }
});

// ============================================================================
// 2. Legitimate official subdomain
// ============================================================================
test('Case 2: Legitimate official subdomains are recognized and exempted from flags', () => {
  const subdomainUrls = [
    'https://login.microsoft.com',
    'https://accounts.google.com',
    'https://developer.apple.com',
    'https://www.paypal.com',
    'https://pay.amazon.com',
  ];

  for (const rawUrl of subdomainUrls) {
    const parsed = parseUrl(rawUrl);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'No Similarity Detected', `Expected clean status for ${rawUrl}`);
    assert.equal(analysis.isLegitimateOfficial, true, `Expected isLegitimateOfficial=true for ${rawUrl}`);
    assert.equal(analysis.reasons.length, 0, `Expected 0 reasons for ${rawUrl}`);

    const risk = assessUrlRisk(parsed, analysis);
    const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
    assert.equal(rule11, undefined, 'Official subdomain must not trigger Rule 11');
  }
});

// ============================================================================
// 3. Common misspelling (typosquatting)
// ============================================================================
test('Case 3: Common misspellings and typosquatting target brands are detected', () => {
  const typoCases = [
    { url: 'https://goolge.com', expectedBrand: 'Google' },
    { url: 'https://amazone.com', expectedBrand: 'Amazon' },
    { url: 'https://paypall.com', expectedBrand: 'PayPal' },
    { url: 'https://netfllix.com', expectedBrand: 'Netflix' },
  ];

  for (const { url, expectedBrand } of typoCases) {
    const parsed = parseUrl(url);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'Potential Lookalike', `Expected Potential Lookalike for ${url}`);
    assert.equal(analysis.suspectedBrand, expectedBrand, `Expected suspected brand ${expectedBrand}`);
    assert.equal(analysis.isLegitimateOfficial, false);
    assert.ok(analysis.reasons.length > 0, 'Must provide detailed reasons');
    assert.ok(
      analysis.reasons.some((r) => r.toLowerCase().includes('typo') || r.toLowerCase().includes('edit distance') || r.toLowerCase().includes('misspelling')),
      `Expected typo/edit distance explanation in reasons for ${url}`
    );

    const risk = assessUrlRisk(parsed, analysis);
    const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
    assert.ok(rule11, 'Potential lookalike must trigger Rule 11');
    assert.equal(rule11?.points, 15, 'Potential lookalike must award 15 points on Rule 11');
  }
});

// ============================================================================
// 4. Character substitution
// ============================================================================
test('Case 4: Visual character substitutions (0/o, 1/l, rn/m) are detected', () => {
  const substitutionCases = [
    { url: 'https://paypa1.com', brand: 'PayPal' },
    { url: 'https://micros0ft.com', brand: 'Microsoft' },
    { url: 'https://rnicrosoft.com', brand: 'Microsoft' },
  ];

  for (const { url, brand } of substitutionCases) {
    const parsed = parseUrl(url);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'Possible Brand Impersonation', `Expected brand impersonation for ${url}`);
    assert.equal(analysis.suspectedBrand, brand);
    assert.ok(
      analysis.reasons.some((r) => r.toLowerCase().includes('substitution') || r.toLowerCase().includes('visual')),
      `Expected substitution explanation for ${url}`
    );
  }
});

// ============================================================================
// 5. Added hyphen
// ============================================================================
test('Case 5: Added hyphens with deceptive brand tokens are detected', () => {
  const hyphenCases = [
    { url: 'https://paypal-security.com', brand: 'PayPal' },
    { url: 'https://apple-login.com', brand: 'Apple' },
    { url: 'https://microsoft-support.net', brand: 'Microsoft' },
    { url: 'https://micros0ft-support.com/account/verify', brand: 'Microsoft' },
    { url: 'http://paypa1-security.example/login', brand: 'PayPal' },
    { url: 'http://rnicrosoft-verify.com/signin', brand: 'Microsoft' },
    { url: 'https://paypa1login.com', brand: 'PayPal' },
  ];

  for (const { url, brand } of hyphenCases) {
    const parsed = parseUrl(url);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'Possible Brand Impersonation', `Expected brand impersonation for ${url}`);
    assert.equal(analysis.suspectedBrand, brand);
    assert.ok(
      analysis.reasons.some((r) => r.toLowerCase().includes('hyphen') || r.toLowerCase().includes('token') || r.toLowerCase().includes('substitution')),
      `Expected hyphen/substitution explanation for ${url}`
    );

    const risk = assessUrlRisk(parsed, analysis);
    const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
    assert.ok(rule11, `Rule 11 must trigger for ${url}`);
  }

  // Ensure combined leetspeak+hyphen detection does not flag unrelated legitimate hyphenated domains
  const unrelatedHyphenDomains = [
    'https://acme-gardening-tools.org',
    'https://microstrategy-blog.com',
    'https://appletree-shop.com',
    'https://0range-support.com',
  ];
  for (const url of unrelatedHyphenDomains) {
    const parsed = parseUrl(url);
    const analysis = analyzeBrandImpersonation(parsed);
    assert.equal(analysis.status, 'No Similarity Detected', `Unexpected false positive on ${url}`);
  }
});

// ============================================================================
// 6. Misleading subdomain structure
// ============================================================================
test('Case 6: Misleading subdomain structures mimicking official domains on attacker hosts are flagged', () => {
  const deceptiveSubdomains = [
    { url: 'https://paypal.com.attacker.com', brand: 'PayPal' },
    { url: 'https://login.microsoft.com.phish.org', brand: 'Microsoft' },
    { url: 'https://accounts.google.com.malicious-host.xyz', brand: 'Google' },
  ];

  for (const { url, brand } of deceptiveSubdomains) {
    const parsed = parseUrl(url);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'Possible Brand Impersonation', `Expected impersonation for ${url}`);
    assert.equal(analysis.suspectedBrand, brand);
    assert.ok(
      analysis.reasons.some((r) => r.toLowerCase().includes('subdomain') || r.toLowerCase().includes('misleading')),
      `Expected subdomain explanation for ${url}`
    );
  }
});

// ============================================================================
// 7. Punycode domain
// ============================================================================
test('Case 7: Punycode (xn--) internationalized domain names are decoded and inspected', () => {
  // xn--pypal-4ve.com has Cyrillic small letter 'у' (U+0443) replacing Latin 'y'
  const parsed = parseUrl('https://xn--pypal-4ve.com');
  const analysis = analyzeBrandImpersonation(parsed);

  assert.ok(
    analysis.status === 'Unicode Homograph Detected' || analysis.status === 'Possible Brand Impersonation',
    `Expected Unicode Homograph or Brand Impersonation, got ${analysis.status}`
  );
  assert.equal(analysis.suspectedBrand, 'PayPal');
  assert.ok(analysis.homoglyphDetails, 'Homoglyph details must be populated for Punycode');
  assert.equal(analysis.homoglyphDetails?.hasPunycode, true);
  assert.ok(
    analysis.reasons.some((r) => r.toLowerCase().includes('punycode') || r.toLowerCase().includes('homoglyph') || r.toLowerCase().includes('homograph')),
    'Expected homograph/punycode in reasons'
  );
});

// ============================================================================
// 8. Mixed-script Unicode domain
// ============================================================================
test('Case 8: Mixed-script Unicode domains are detected without false-flagging pure non-Latin IDNs', () => {
  // testа.com has Latin 't','e','s','t' and Cyrillic 'а' (U+0430)
  const mixedParsed = parseUrl('https://testа.com');
  const mixedAnalysis = analyzeBrandImpersonation(mixedParsed);

  assert.equal(mixedAnalysis.status, 'Unicode Homograph Detected');
  assert.ok(mixedAnalysis.homoglyphDetails?.hasMixedScript);
  assert.ok(
    mixedAnalysis.homoglyphDetails?.deceptiveChars.some((c) => c.codePoint === 'U+0430'),
    'Expected Cyrillic U+0430 in deceptive characters'
  );

  // Pure non-Latin IDN (e.g. xn--e1afmkfd.xn--p1ai -> пример.рф in pure Cyrillic)
  // Must NOT trigger mixed-script or lookalike warnings
  const pureNonLatin = parseUrl('https://xn--e1afmkfd.xn--p1ai');
  const pureAnalysis = analyzeBrandImpersonation(pureNonLatin);
  assert.equal(pureAnalysis.homoglyphDetails?.hasMixedScript, false, 'Pure Cyrillic must not be flagged as mixed-script');
  assert.equal(pureAnalysis.status, 'No Similarity Detected', 'Pure non-Latin IDN must not be flagged as impersonation');
});

// ============================================================================
// 9. Unrelated unfamiliar domain
// ============================================================================
test('Case 9: Unrelated unfamiliar domain produces No Similarity Detected', () => {
  const parsed = parseUrl('https://acme-gardening-tools.org');
  const analysis = analyzeBrandImpersonation(parsed);

  assert.equal(analysis.status, 'No Similarity Detected');
  assert.equal(analysis.suspectedBrand, undefined);
  assert.equal(analysis.isLegitimateOfficial, false);
  assert.equal(analysis.reasons.length, 0);

  const risk = assessUrlRisk(parsed, analysis);
  const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
  assert.equal(rule11, undefined);
});

// ============================================================================
// 10. False-positive-prone domains
// ============================================================================
test('Case 10: Legitimate independent domains and brand terms in path/query are not false positives', () => {
  const falsePositiveCandidates = [
    'https://microstrategy.com', // edit distance to microsoft is 7
    'https://appletree.com',     // edit distance to apple is 4
    'https://example.com?gateway=paypal', // brand keyword only in query
    'https://example.com/checkout/paypal', // brand keyword only in path
    'https://weather.com',
  ];

  for (const rawUrl of falsePositiveCandidates) {
    const parsed = parseUrl(rawUrl);
    const analysis = analyzeBrandImpersonation(parsed);

    assert.equal(analysis.status, 'No Similarity Detected', `False positive triggered on ${rawUrl}`);
    assert.equal(analysis.reasons.length, 0, `Expected 0 reasons for ${rawUrl}`);

    const risk = assessUrlRisk(parsed, analysis);
    const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
    assert.equal(rule11, undefined, `Rule 11 must not trigger for ${rawUrl}`);
  }
});

// ============================================================================
// 11. Invalid URL handling
// ============================================================================
test('Case 11: Invalid URLs gracefully return Analysis Unavailable without throwing', () => {
  const invalidParsed = parseUrl('not a url :::');
  const analysis = analyzeBrandImpersonation(invalidParsed);

  assert.equal(analysis.status, 'Analysis Unavailable');
  assert.equal(analysis.observedDomain, '');
  assert.equal(analysis.reasons.length, 0);
  assert.equal(analysis.confidence, 'informational');

  const nullAnalysis = analyzeBrandImpersonation(null);
  assert.equal(nullAnalysis.status, 'Analysis Unavailable');
});

// ============================================================================
// 12. Existing heuristic regression cases (score clamping & Rule 11 integration)
// ============================================================================
test('Case 12: Rule 11 integrates cleanly with score clamping and existing heuristics', () => {
  // 1. Extreme multi-indicator phishing link (direct credentials + nonstandard port + path keywords + brand impersonation)
  const extremeUrl = 'http://admin:pass@paypa1.com:8080/login/verify/banking/account?session=token';
  const parsed = parseUrl(extremeUrl);
  const analysis = analyzeBrandImpersonation(parsed);
  assert.equal(analysis.status, 'Possible Brand Impersonation');

  const risk = assessUrlRisk(parsed, analysis);
  assert.equal(risk.score, 100, 'Extreme suspicious link must be clamped to max 100');
  assert.equal(risk.level, 'High');

  // Verify Rule 11 is triggered and contributes 25 points
  const rule11 = risk.indicators.find((r) => r.ruleNumber === 11);
  assert.ok(rule11, 'Rule 11 must exist');
  assert.equal(rule11.points, 25);
  assert.ok(risk.indicators.some((ind) => ind.ruleNumber === 11));

  // 2. Punycode homograph integration avoids double-counting Rule 9 & Rule 11
  const punycodeUrl = 'https://xn--pypal-4ve.com';
  const punycodeParsed = parseUrl(punycodeUrl);
  const punycodeAnalysis = analyzeBrandImpersonation(punycodeParsed);
  const punycodeRisk = assessUrlRisk(punycodeParsed, punycodeAnalysis);

  const rule9 = punycodeRisk.indicators.find((r) => r.ruleNumber === 9);
  const punycodeRule11 = punycodeRisk.indicators.find((r) => r.ruleNumber === 11);

  assert.ok(rule9, 'Rule 9 must be present');
  assert.equal(rule9.points, 25, 'Rule 9 awards 25 points for Punycode');
  // Because Rule 9 already awarded 25 pts, Rule 11 awards 10 pts to avoid double-counting
  assert.equal(punycodeRule11?.points, 10, 'Rule 11 must award 10 pts when Rule 9 already fired');
});

// ============================================================================
// Helper logic unit tests
// ============================================================================
test('Helper Unit: Damerau-Levenshtein distance calculation is exact', () => {
  assert.equal(damerauLevenshteinDistance('apple', 'apple'), 0);
  assert.equal(damerauLevenshteinDistance('apple', 'aple'), 1); // deletion
  assert.equal(damerauLevenshteinDistance('apple', 'applee'), 1); // insertion
  assert.equal(damerauLevenshteinDistance('apple', 'aplep'), 2); // transposition + substitution
  assert.equal(damerauLevenshteinDistance('goolge', 'google'), 1); // adjacent swap (transposition)
});

test('Helper Unit: Registrable domain extraction handles multi-part TLDs properly', () => {
  assert.deepEqual(getRegistrableDomainDetails('sub.example.co.uk'), {
    subdomainPart: 'sub',
    registrableDomain: 'example.co.uk',
    baseLabel: 'example',
    tld: 'co.uk',
  });
  assert.deepEqual(getRegistrableDomainDetails('login.paypal.com'), {
    subdomainPart: 'login',
    registrableDomain: 'paypal.com',
    baseLabel: 'paypal',
    tld: 'com',
  });
  assert.deepEqual(getRegistrableDomainDetails('paypal.com'), {
    subdomainPart: '',
    registrableDomain: 'paypal.com',
    baseLabel: 'paypal',
    tld: 'com',
  });
});

test('Helper Unit: Curated brands list contains required major targets', () => {
  const brandIds = CURATED_BRANDS.map((b) => b.id);
  assert.ok(brandIds.includes('paypal'), 'Must include paypal');
  assert.ok(brandIds.includes('microsoft'), 'Must include microsoft');
  assert.ok(brandIds.includes('google'), 'Must include google');
  assert.ok(brandIds.includes('apple'), 'Must include apple');
  assert.ok(brandIds.includes('amazon'), 'Must include amazon');
  assert.ok(brandIds.includes('netflix'), 'Must include netflix');
  assert.ok(brandIds.includes('meta'), 'Must include meta/facebook');
});
