import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateDetectionDataset,
  SYNTHETIC_EVALUATION_DATASET,
} from './detectionEvaluation.js';
import { parseUrl } from './urlParser.js';
import { assessUrlRisk } from './riskEngine.js';
import { analyzeBrandImpersonation } from './lookalikeEngine.js';

test('Detection evaluation dataset is balanced with unique IDs and parses cleanly', () => {
  const report = evaluateDetectionDataset();
  assert.equal(report.totalSamples, 60);
  assert.equal(report.benignCount, 30);
  assert.equal(report.maliciousCount, 30);

  const ids = new Set(SYNTHETIC_EVALUATION_DATASET.map((s) => s.id));
  assert.equal(ids.size, SYNTHETIC_EVALUATION_DATASET.length, 'Dataset IDs must be unique');

  for (const result of report.results) {
    assert.ok(result.score >= 0 && result.score <= 100, `Score out of bounds for ${result.sample.id}`);
    assert.ok(['Low', 'Medium', 'High'].includes(result.level));
  }
});

test('Detection evaluation confusion matrices reconcile and yield bounded precision/recall/F1', () => {
  const report = evaluateDetectionDataset();

  for (const metrics of [report.atMediumThreshold, report.atHighThreshold]) {
    assert.equal(metrics.tp + metrics.fp + metrics.tn + metrics.fn, report.totalSamples);
    assert.equal(metrics.fp, metrics.falsePositives.length);
    assert.equal(metrics.fn, metrics.falseNegatives.length);
    for (const metric of [metrics.precision, metrics.recall, metrics.f1, metrics.accuracy]) {
      assert.ok(Number.isFinite(metric) && metric >= 0 && metric <= 1);
    }
  }

  // Higher threshold should never produce more predicted positives than the lower threshold
  const mediumPos = report.atMediumThreshold.tp + report.atMediumThreshold.fp;
  const highPos = report.atHighThreshold.tp + report.atHighThreshold.fp;
  assert.ok(highPos <= mediumPos);
  // On the synthetic dataset, Medium+ threshold should catch the majority of deceptive patterns
  assert.ok(report.atMediumThreshold.recall >= 0.8);
});

test('Risk scoring consistency: determinism, threshold boundaries, monotonicity, and official exemptions', () => {
  const testUrls = [
    'https://www.example.com/about-us',
    'https://accounts.google.com/signin',
    'http://192.0.2.1:8080/login',
    'https://xn--pple-43d.com/login',
    'https://paypal.com.attacker.example/verify',
  ];

  for (const url of testUrls) {
    const parsed = parseUrl(url);
    const run1 = assessUrlRisk(parsed, analyzeBrandImpersonation(parsed!));
    const run2 = assessUrlRisk(parsed, analyzeBrandImpersonation(parsed!));
    assert.deepEqual(run1, run2, `Non-deterministic score for ${url}`);

    if (run1.score >= 60) assert.equal(run1.level, 'High');
    else if (run1.score >= 30) assert.equal(run1.level, 'Medium');
    else assert.equal(run1.level, 'Low');
  }

  // Monotonicity: adding HTTP downgrade and non-standard port never lowers risk score
  const baseline = assessUrlRisk(parseUrl('https://example.com/info'));
  const httpVariant = assessUrlRisk(parseUrl('http://example.com/info'));
  const httpPortVariant = assessUrlRisk(parseUrl('http://example.com:8080/info'));
  assert.ok(httpVariant.score >= baseline.score);
  assert.ok(httpPortVariant.score >= httpVariant.score);

  // Punycode + Unicode homograph rule cap (Rule 9 = 25, Rule 11 reduced to 10 => 35 combined, not 50)
  const punyParsed = parseUrl('https://xn--pple-43d.com/');
  const punyResult = assessUrlRisk(punyParsed, analyzeBrandImpersonation(punyParsed!));
  const rule9 = punyResult.indicators.find((i) => i.ruleNumber === 9);
  const rule11 = punyResult.indicators.find((i) => i.ruleNumber === 11);
  assert.ok(rule9, 'Expected Rule 9 on Punycode host');
  if (rule11 && rule11.name === 'Unicode Homograph Brand Spoofing') {
    assert.equal(rule9.points + rule11.points, 35, 'Punycode + Homograph must not double-count to 50');
  }

  // Official brand domains remain exempt from Rule 11 brand impersonation
  for (const official of ['https://accounts.google.com/signin', 'https://login.microsoft.com/', 'https://www.paypal.com/us/home']) {
    const parsed = parseUrl(official);
    const result = assessUrlRisk(parsed, analyzeBrandImpersonation(parsed!));
    assert.ok(!result.indicators.some((i) => i.ruleNumber === 11), `Official domain falsely flagged: ${official}`);
  }
});
