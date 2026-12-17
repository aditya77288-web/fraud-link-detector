import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { ScanResultsSection } from './ScanResultsSection.js';
import { parseUrl } from '../utils/urlParser.js';

test('ScanResultsSection renders the unavailable brand-analysis icon state', () => {
  const scannedResult = parseUrl('https://example.org/account');
  const markup = renderToStaticMarkup(
    <ScanResultsSection
      scannedResult={scannedResult}
      impersonationState={{
        status: 'Analysis Unavailable',
        observedDomain: 'example.org',
        registrableDomain: 'example.org',
        reasons: [],
        recommendedAction: 'Verify the destination independently.',
        confidence: 'informational',
        isLegitimateOfficial: false,
      }}
    />
  );

  assert.match(markup, /Analysis Unavailable/);
  assert.match(markup, /<svg/);
});
