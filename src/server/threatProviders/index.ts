import { ThreatProvider } from './baseProvider.js';
import { SafeBrowsingProvider } from './safeBrowsingProvider.js';
import { UrlhausProvider } from './urlhausProvider.js';
import { PhishtankProvider } from './phishtankProvider.js';

export * from './baseProvider.js';
export * from './safeBrowsingProvider.js';
export * from './urlhausProvider.js';
export * from './phishtankProvider.js';

export function getDefaultThreatProviders(): ThreatProvider[] {
  return [
    new SafeBrowsingProvider(),
    new UrlhausProvider(),
    new PhishtankProvider(),
  ];
}
