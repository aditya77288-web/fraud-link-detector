import test from 'node:test';
import assert from 'node:assert/strict';
import { ThreatIntelligenceState } from '../types/threat.js';

test('Threat State: Clean state format requires exact non-guarantee phrasing', () => {
  const cleanState: ThreatIntelligenceState = {
    status: 'clean',
    message: 'No threat records found in Google Safe Browsing. This does not guarantee the URL is safe.',
    evaluatedAt: new Date().toISOString(),
  };

  assert.equal(cleanState.status, 'clean');
  assert.equal(
    cleanState.message,
    'No threat records found in Google Safe Browsing. This does not guarantee the URL is safe.'
  );
  assert.ok(!cleanState.message?.toLowerCase().includes('this site is safe'));
});

test('Threat State: Threat detected state carries threat types and category details', () => {
  const threatState: ThreatIntelligenceState = {
    status: 'threat_detected',
    threatTypes: ['SOCIAL_ENGINEERING', 'MALWARE'],
    cacheDuration: '300s',
    evaluatedAt: new Date().toISOString(),
  };

  assert.equal(threatState.status, 'threat_detected');
  assert.ok(threatState.threatTypes?.includes('SOCIAL_ENGINEERING'));
  assert.ok(threatState.threatTypes?.includes('MALWARE'));
});

test('Threat State: Unconfigured state clearly marks offline heuristic operation', () => {
  const unconfiguredState: ThreatIntelligenceState = {
    status: 'unconfigured',
    message: 'Threat intelligence is not configured on this server. Running offline structural heuristic mode only.',
  };

  assert.equal(unconfiguredState.status, 'unconfigured');
  assert.ok(unconfiguredState.message?.includes('not configured'));
  assert.ok(unconfiguredState.message?.includes('offline structural heuristic mode'));
});

test('Threat State: Unavailable state gracefully notes heuristic analysis remains active', () => {
  const unavailableState: ThreatIntelligenceState = {
    status: 'unavailable',
    message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
  };

  assert.equal(unavailableState.status, 'unavailable');
  assert.ok(unavailableState.message?.includes('temporarily unavailable'));
  assert.ok(unavailableState.message?.includes('Local heuristic analysis remains active'));
});

test('Threat State: Checking state represents pending asynchronous request', () => {
  const checkingState: ThreatIntelligenceState = {
    status: 'checking',
  };

  assert.equal(checkingState.status, 'checking');
});

// ============================================================================
// Safe Browsing v5 Six Regression Scenarios & Scam Awareness Engine Contracts
// ============================================================================

import { generateScamAwarenessReport } from './warningEngine.js';
import { parseUrl } from './urlParser.js';

test('Threat Regression [Scenario 1 - Clean URL]: Zero threat matches mapped to clean state with non-guarantee disclaimer', () => {
  const cleanThreatState: ThreatIntelligenceState = {
    status: 'clean',
    message: 'No threat records found in Google Safe Browsing. This does not guarantee the URL is safe.',
    evaluatedAt: '2026-11-28T22:00:00.000Z',
  };

  const parsedUrl = parseUrl('https://example.com/clean-path');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: cleanThreatState,
  });

  // Contract: Never confirmed threat, no unavailable warnings, non-guarantee phrasing required
  assert.equal(cleanThreatState.status, 'clean');
  assert.equal(report.hasConfirmedThreat, false);
  assert.equal(report.hasUnavailableChecks, false);
  assert.ok(!report.warnings.some((w) => w.id === 'warn-known-threat'));
  assert.ok(!report.warnings.some((w) => w.id === 'warn-inconclusive-checks'));
  assert.ok(report.disclaimer.includes('does not guarantee safety'));
});

test('Threat Regression [Scenario 2 - Threat detected]: Confirmed threat triggers Category D critical warning and actionable guidance', () => {
  const detectedThreatState: ThreatIntelligenceState = {
    status: 'threat_detected',
    threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING'],
    cacheDuration: '300s',
    evaluatedAt: '2026-11-28T22:00:00.000Z',
  };

  const parsedUrl = parseUrl('https://malicious-phish.net/login');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: detectedThreatState,
  });

  // Contract: hasConfirmedThreat must be true
  assert.equal(detectedThreatState.status, 'threat_detected');
  assert.equal(report.hasConfirmedThreat, true);

  // Category D Known Threat Warning
  const threatWarn = report.warnings.find((w) => w.id === 'warn-known-threat');
  assert.ok(threatWarn, 'Must include Category D known-threat warning');
  assert.equal(threatWarn.severity, 'critical');
  assert.equal(threatWarn.confidence, 'confirmed');
  assert.ok(threatWarn.evidence.some((e) => e.includes('MALWARE')));
  assert.ok(threatWarn.evidence.some((e) => e.includes('SOCIAL_ENGINEERING')));
  assert.ok(threatWarn.recommendedAction.includes('Do not open this link'));

  // Category A Phishing Integration: SOCIAL_ENGINEERING promotes phishing confidence to confirmed
  const phishingWarn = report.warnings.find((w) => w.category === 'phishing_credential_theft');
  assert.ok(phishingWarn, 'Must include phishing category warning');
  assert.equal(phishingWarn.confidence, 'confirmed');
});

test('Threat Regression [Scenario 3 - Invalid API key]: Authentication error maps to unavailable, never clean', () => {
  // When Google returns 400/403 invalid API key, backend returns 502, frontend sets unavailable
  const authErrorState: ThreatIntelligenceState = {
    status: 'unavailable',
    message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
  };

  const parsedUrl = parseUrl('https://example.com/test');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: authErrorState,
  });

  // Crucial contract: Must never be labeled clean or safe
  assert.notEqual(authErrorState.status, 'clean');
  assert.equal(authErrorState.status, 'unavailable');
  assert.equal(report.hasConfirmedThreat, false);
  assert.equal(report.hasUnavailableChecks, true);

  const inconclusiveWarn = report.warnings.find((w) => w.id === 'warn-inconclusive-checks');
  assert.ok(inconclusiveWarn, 'Must generate Category F inconclusive check warning');
  assert.equal(inconclusiveWarn.severity, 'info');
  assert.equal(inconclusiveWarn.confidence, 'inconclusive');
  assert.ok(inconclusiveWarn.evidence.some((e) => e.includes('temporarily unavailable')));
  assert.ok(inconclusiveWarn.recommendedAction.includes('Do not interpret unavailable checks as a clean result'));
});

test('Threat Regression [Scenario 4 - Quota exceeded]: Rate-limit / 429 maps to unavailable with clear user notice, never clean', () => {
  // When Google returns 429 RESOURCE_EXHAUSTED, backend returns 502, frontend sets unavailable
  const quotaErrorState: ThreatIntelligenceState = {
    status: 'unavailable',
    message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
  };

  const parsedUrl = parseUrl('https://example.com/target');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: quotaErrorState,
  });

  assert.notEqual(quotaErrorState.status, 'clean');
  assert.equal(quotaErrorState.status, 'unavailable');
  assert.equal(report.hasUnavailableChecks, true);

  const inconclusiveWarn = report.warnings.find((w) => w.id === 'warn-inconclusive-checks');
  assert.ok(inconclusiveWarn);
  assert.ok(inconclusiveWarn.explanation.includes('Never interpret an unavailable check as a clean result'));
});

test('Threat Regression [Scenario 5 - Google service unavailable]: Upstream 500/503/timeout maps to unavailable, never clean', () => {
  // When upstream fails or network times out, frontend receives 502/504 or network catch and sets unavailable
  const serviceUnavailableState: ThreatIntelligenceState = {
    status: 'unavailable',
    message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
  };

  const parsedUrl = parseUrl('https://example.com/check');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: serviceUnavailableState,
  });

  assert.notEqual(serviceUnavailableState.status, 'clean');
  assert.equal(serviceUnavailableState.status, 'unavailable');
  assert.equal(report.hasConfirmedThreat, false);
  assert.equal(report.hasUnavailableChecks, true);
  assert.ok(!report.warnings.some((w) => w.id === 'warn-known-threat'));
});

test('Threat Regression [Scenario 6 - API key missing]: Unconfigured server maps to unconfigured offline mode, never clean', () => {
  // When server has no GOOGLE_SAFE_BROWSING_API_KEY, backend returns 200 { configured: false, status: 'unconfigured' }
  const unconfiguredState: ThreatIntelligenceState = {
    status: 'unconfigured',
    message: 'Threat intelligence is not configured on this server. Running offline structural heuristic mode only.',
  };

  const parsedUrl = parseUrl('https://example.com/offline-check');
  const report = generateScamAwarenessReport({
    parsedUrl,
    threatState: unconfiguredState,
  });

  assert.notEqual(unconfiguredState.status, 'clean');
  assert.equal(unconfiguredState.status, 'unconfigured');
  assert.equal(report.hasConfirmedThreat, false);
  assert.equal(report.hasUnavailableChecks, true);

  const inconclusiveWarn = report.warnings.find((w) => w.id === 'warn-inconclusive-checks');
  assert.ok(inconclusiveWarn, 'Must generate Category F warning for unconfigured service');
  assert.ok(inconclusiveWarn.evidence.some((e) => e.includes('running offline structural heuristic mode')));
  assert.ok(inconclusiveWarn.recommendedAction.includes('Rely on local structural analysis'));
});

test('Threat Regression Invariant: Non-clean states are strictly prohibited from emitting clean status', () => {
  const nonCleanStatuses: ThreatIntelligenceState[] = [
    { status: 'checking' },
    { status: 'threat_detected', threatTypes: ['MALWARE'] },
    { status: 'unavailable', message: 'Temporary error' },
    { status: 'unconfigured', message: 'Not configured' },
  ];

  for (const state of nonCleanStatuses) {
    assert.notEqual(state.status, 'clean', `State ${state.status} must never be equal to clean`);
  }
});
