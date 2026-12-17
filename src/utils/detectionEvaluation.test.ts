import test from 'node:test';
import assert from 'node:assert/strict';
import { assessUrlRisk } from './riskEngine.js';
import { parseUrl } from './urlParser.js';

/**
 * Small synthetic regression corpus. Labels are hand-authored examples, not
 * externally verified URLs or a representative sample of current phishing.
 * Results are useful for deterministic regression only and must not be called
 * production accuracy, precision, recall, or probability estimates.
 */
const corpus: Array<{ label: 'legitimate' | 'suspicious'; url: string }> = [
  { label: 'legitimate', url: 'https://example.org/' },
  { label: 'legitimate', url: 'https://www.microsoft.com/en-us/' },
  { label: 'legitimate', url: 'https://accounts.google.com/' },
  { label: 'legitimate', url: 'https://www.amazon.com/gp/help/customer/display.html' },
  { label: 'legitimate', url: 'https://github.com/login' },
  { label: 'legitimate', url: 'https://www.bankofamerica.com/' },
  { label: 'legitimate', url: 'https://news.bbc.co.uk/' },
  { label: 'legitimate', url: 'https://wikipedia.org/wiki/Phishing' },
  { label: 'suspicious', url: 'https://paypal-security-login.com/verify' },
  { label: 'suspicious', url: 'http://192.0.2.10/login' },
  { label: 'suspicious', url: 'https://bit.ly/claim-prize' },
  { label: 'suspicious', url: 'https://xn--pple-43d.com/signin' },
  { label: 'suspicious', url: 'https://paypa1.com/account/verify' },
  { label: 'suspicious', url: 'https://secure.account.verify.example.net/login' },
  { label: 'suspicious', url: 'https://example.com/?redirect=https://evil.test' },
  { label: 'suspicious', url: 'http://example.org:8080/wallet' },
];

test('synthetic URL corpus records rule-based threshold behavior without accuracy claims', () => {
  const threshold = 30;
  const metrics = { truePositive: 0, falsePositive: 0, trueNegative: 0, falseNegative: 0 };

  for (const sample of corpus) {
    const parsed = parseUrl(sample.url);
    assert.ok(parsed?.isValid, `Fixture must parse: ${sample.url}`);
    const flagged = assessUrlRisk(parsed).score >= threshold;
    const expectedSuspicious = sample.label === 'suspicious';

    if (flagged && expectedSuspicious) metrics.truePositive += 1;
    else if (flagged) metrics.falsePositive += 1;
    else if (expectedSuspicious) metrics.falseNegative += 1;
    else metrics.trueNegative += 1;
  }

  assert.deepEqual(metrics, {
    truePositive: 7,
    falsePositive: 0,
    trueNegative: 8,
    falseNegative: 1,
  });
});
