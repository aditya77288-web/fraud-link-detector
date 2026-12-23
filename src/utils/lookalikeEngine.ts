import { ParsedUrlDetails } from './urlParser';
import {
  BrandImpersonationAnalysis,
  DeceptiveCharacterDetail,
  HomoglyphDetails,
  ImpersonationStatus,
} from '../types/brand';
import { CURATED_BRANDS } from './brandDataset';

/**
 * Common multi-part effective TLDs (eTLDs) to accurately isolate the registrable domain.
 */
const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'me.uk',
  'net.uk',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'go.jp',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.nz',
  'net.nz',
  'org.nz',
  'com.br',
  'net.br',
  'org.br',
  'co.za',
  'org.za',
  'com.sg',
  'edu.sg',
  'co.in',
  'net.in',
  'org.in',
  'gen.in',
  'firm.in',
  'ind.in',
  'com.mx',
  'gob.mx',
  'com.ar',
  'com.tr',
  'co.kr',
  'com.tw',
  'com.hk',
  'com.my',
  'co.id',
]);

/**
 * Common phishing affix words commonly coupled with brand names to form lookalike lure domains.
 */
const PHISHING_AFFIXES = [
  'login',
  'signin',
  'verify',
  'verification',
  'security',
  'account',
  'update',
  'support',
  'billing',
  'service',
  'auth',
  'recover',
  'recovery',
  'portal',
  'help',
  'secure',
  'online',
  'center',
  'client',
  'member',
  'alert',
  'payment',
  'checkout',
];

/**
 * Map of visually confusable Unicode characters (Cyrillic, Greek, Latin extensions)
 * to their standard Latin counterparts.
 */
export const CONFUSABLES_MAP: Record<string, { latin: string; script: string }> = {
  // Cyrillic small letters
  '\u0430': { latin: 'a', script: 'Cyrillic' },
  '\u0441': { latin: 'c', script: 'Cyrillic' },
  '\u0435': { latin: 'e', script: 'Cyrillic' },
  '\u0456': { latin: 'i', script: 'Cyrillic' },
  '\u0458': { latin: 'j', script: 'Cyrillic' },
  '\u043E': { latin: 'o', script: 'Cyrillic' },
  '\u0440': { latin: 'p', script: 'Cyrillic' },
  '\u0455': { latin: 's', script: 'Cyrillic' },
  '\u0443': { latin: 'y', script: 'Cyrillic' },
  '\u0445': { latin: 'x', script: 'Cyrillic' },
  '\u0501': { latin: 'd', script: 'Cyrillic' },
  '\u051B': { latin: 'q', script: 'Cyrillic' },
  '\u051D': { latin: 'w', script: 'Cyrillic' },
  // Cyrillic capital letters
  '\u0410': { latin: 'a', script: 'Cyrillic' },
  '\u0412': { latin: 'b', script: 'Cyrillic' },
  '\u0421': { latin: 'c', script: 'Cyrillic' },
  '\u0415': { latin: 'e', script: 'Cyrillic' },
  '\u041D': { latin: 'h', script: 'Cyrillic' },
  '\u0406': { latin: 'i', script: 'Cyrillic' },
  '\u0408': { latin: 'j', script: 'Cyrillic' },
  '\u041C': { latin: 'm', script: 'Cyrillic' },
  '\u041E': { latin: 'o', script: 'Cyrillic' },
  '\u0420': { latin: 'p', script: 'Cyrillic' },
  '\u0422': { latin: 't', script: 'Cyrillic' },
  '\u0425': { latin: 'x', script: 'Cyrillic' },
  '\u04AE': { latin: 'y', script: 'Cyrillic' },
  // Greek letters
  '\u03BF': { latin: 'o', script: 'Greek' },
  '\u03BD': { latin: 'v', script: 'Greek' },
  '\u03C1': { latin: 'p', script: 'Greek' },
  '\u03C4': { latin: 't', script: 'Greek' },
  '\u0391': { latin: 'a', script: 'Greek' },
  '\u0392': { latin: 'b', script: 'Greek' },
  '\u0395': { latin: 'e', script: 'Greek' },
  '\u0397': { latin: 'h', script: 'Greek' },
  '\u0399': { latin: 'i', script: 'Greek' },
  '\u039A': { latin: 'k', script: 'Greek' },
  '\u039C': { latin: 'm', script: 'Greek' },
  '\u039D': { latin: 'n', script: 'Greek' },
  '\u039F': { latin: 'o', script: 'Greek' },
  '\u03A1': { latin: 'p', script: 'Greek' },
  '\u03A4': { latin: 't', script: 'Greek' },
  '\u03A7': { latin: 'x', script: 'Greek' },
  '\u03A5': { latin: 'y', script: 'Greek' },
  '\u0396': { latin: 'z', script: 'Greek' },
  // Latin extensions
  '\u0142': { latin: 'l', script: 'Latin-extended' },
  '\u0131': { latin: 'i', script: 'Latin-extended' },
};

/**
 * Pure TypeScript RFC 3492 Punycode decoder.
 * Converts an ASCII Punycode label ('xn--...') into its Unicode representation.
 */
export function decodePunycodeLabel(input: string): string {
  if (!input.toLowerCase().startsWith('xn--')) return input;
  const encoded = input.slice(4).toLowerCase();

  const BASE = 36;
  const TMIN = 1;
  const TMAX = 26;
  const SKEW = 38;
  const DAMP = 700;
  const INITIAL_BIAS = 72;
  const INITIAL_N = 128;

  const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
    let d = firstTime ? Math.floor(delta / DAMP) : Math.floor(delta / 2);
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > Math.floor(((BASE - TMIN) * TMAX) / 2)) {
      d = Math.floor(d / (BASE - TMIN));
      k += BASE;
    }
    return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
  };

  const output: number[] = [];
  const delim = encoded.lastIndexOf('-');
  let b = 0;
  if (delim > 0) {
    for (let j = 0; j < delim; ++j) {
      output.push(encoded.charCodeAt(j));
    }
    b = delim + 1;
  }

  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;

  while (b < encoded.length) {
    const oldi = i;
    let w = 1;
    let k = BASE;
    while (true) {
      if (b >= encoded.length) return input;
      const c = encoded.charCodeAt(b++);
      const digit = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : BASE;
      if (digit >= BASE) return input;
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
      k += BASE;
    }
    bias = adapt(i - oldi, output.length + 1, oldi === 0);
    n += Math.floor(i / (output.length + 1));
    i %= output.length + 1;
    output.splice(i, 0, n);
    i++;
  }

  return String.fromCodePoint(...output);
}

/**
 * Decodes all Punycode labels in a full hostname string.
 */
export function decodePunycodeHostname(hostname: string): string {
  if (!hostname) return '';
  return hostname
    .split('.')
    .map((label) => decodePunycodeLabel(label))
    .join('.');
}

/**
 * Extracts the registrable domain (domain + public suffix) and subdomain parts
 * from a normalized hostname.
 */
export function getRegistrableDomainDetails(hostname: string): {
  registrableDomain: string;
  baseLabel: string;
  tld: string;
  subdomainPart: string;
} {
  const cleanHost = hostname.toLowerCase().trim();
  const parts = cleanHost.split('.');

  if (parts.length <= 1) {
    return {
      registrableDomain: cleanHost,
      baseLabel: cleanHost,
      tld: '',
      subdomainPart: '',
    };
  }

  if (parts.length >= 3) {
    const twoPartTld = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_TLDS.has(twoPartTld)) {
      const baseLabel = parts[parts.length - 3];
      const registrableDomain = `${baseLabel}.${twoPartTld}`;
      const subdomainPart = parts.slice(0, parts.length - 3).join('.');
      return {
        registrableDomain,
        baseLabel,
        tld: twoPartTld,
        subdomainPart,
      };
    }
  }

  const baseLabel = parts[parts.length - 2];
  const tld = parts[parts.length - 1];
  const registrableDomain = `${baseLabel}.${tld}`;
  const subdomainPart = parts.slice(0, parts.length - 2).join('.');

  return {
    registrableDomain,
    baseLabel,
    tld,
    subdomainPart,
  };
}

/**
 * Calculates the Damerau-Levenshtein edit distance between two strings,
 * including adjacent character transpositions.
 */
export function damerauLevenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const d: number[][] = [];
  for (let i = 0; i <= a.length; i++) {
    d[i] = [i];
  }
  for (let j = 0; j <= b.length; j++) {
    d[0][j] = j;
  }

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1, // deletion
        d[i][j - 1] + 1, // insertion
        d[i - 1][j - 1] + cost // substitution
      );

      // Transposition
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }

  return d[a.length][b.length];
}

export const damerauLevenshteinDistance = damerauLevenshtein;

/**
 * Replaces common visual character substitutions (leetspeak).
 * Tests both '1' -> 'l' and '1' -> 'i' mappings.
 */
function getVisualSubstitutionVariants(input: string): string[] {
  const lower = input.toLowerCase();
  const v1 = lower
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/cl/g, 'd')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/5/g, 's')
    .replace(/@/g, 'a')
    .replace(/3/g, 'e');

  const v2 = lower
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/cl/g, 'd')
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/5/g, 's')
    .replace(/@/g, 'a')
    .replace(/3/g, 'e');

  return Array.from(new Set([v1, v2]));
}

/**
 * Analyzes a label for Unicode homoglyphs, mixed scripts, and deceptive characters.
 */
export function analyzeHomoglyphs(label: string): HomoglyphDetails {
  const hasPunycode = label.toLowerCase().startsWith('xn--');
  const decoded = hasPunycode ? decodePunycodeLabel(label) : label;

  const deceptiveChars: DeceptiveCharacterDetail[] = [];
  let normalized = '';

  let hasLatin = false;
  let hasNonLatin = false;

  for (const ch of decoded) {
    if (CONFUSABLES_MAP[ch]) {
      const info = CONFUSABLES_MAP[ch];
      deceptiveChars.push({
        char: ch,
        codePoint: `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`,
        replacesLatin: info.latin,
        script: info.script,
      });
      normalized += info.latin;
      hasNonLatin = true;
    } else {
      normalized += ch.toLowerCase();
      if (/[a-zA-Z]/.test(ch)) {
        hasLatin = true;
      } else if (/[\u0400-\u04FF\u0370-\u03FF]/.test(ch)) {
        hasNonLatin = true;
      }
    }
  }

  const hasMixedScript = hasLatin && hasNonLatin;

  return {
    hasPunycode,
    hasMixedScript,
    deceptiveChars,
    normalizedRepresentation: normalized,
    decodedUnicode: decoded,
  };
}

/**
 * Evaluates a parsed URL against the curated brand catalog, detecting:
 * - Legitimate official domains and authorized subdomains (exempted from lookalike alerts)
 * - Visual character substitutions (0/o, 1/l, rn/m)
 * - Minor misspellings & typo-squatting via edit distance
 * - Suspicious hyphenation with brand tokens
 * - Misleading subdomain structures
 * - Deceptive Unicode homoglyphs and mixed scripts
 */
export function analyzeBrandImpersonation(
  parsed: ParsedUrlDetails | null
): BrandImpersonationAnalysis {
  // Safe fallback for null, invalid URLs, or direct IP address targets
  if (!parsed || !parsed.isValid || !parsed.hostname || parsed.hostname === 'Unparseable') {
    return {
      status: 'Analysis Unavailable',
      observedDomain: '',
      registrableDomain: '',
      reasons: [],
      recommendedAction: 'Verify URL format before analysis.',
      confidence: 'informational',
      isLegitimateOfficial: false,
    };
  }

  if (parsed.isIpAddress) {
    return {
      status: 'Analysis Unavailable',
      observedDomain: parsed.hostname,
      registrableDomain: parsed.hostname,
      reasons: ['Direct numeric IP address destination. Brand impersonation analysis requires a registered domain name.'],
      recommendedAction: 'Direct IP destinations are inspected via network reconnaissance and structural heuristic rules.',
      confidence: 'informational',
      isLegitimateOfficial: false,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const { registrableDomain, baseLabel, tld, subdomainPart } = getRegistrableDomainDetails(hostname);

  // 1. STEP 1: Check for legitimate official domains and authorized subdomains
  for (const brand of CURATED_BRANDS) {
    const allAuthorized = [brand.primaryDomain, ...brand.aliases];
    for (const authDomain of allAuthorized) {
      if (hostname === authDomain || hostname.endsWith(`.${authDomain}`)) {
        return {
          status: 'No Similarity Detected',
          suspectedBrand: brand.name,
          officialDomain: brand.primaryDomain,
          observedDomain: hostname,
          registrableDomain,
          subdomainPart,
          reasons: [],
          recommendedAction: 'This link corresponds to an authorized official brand domain or legitimate subdomain.',
          confidence: 'informational',
          isLegitimateOfficial: true,
        };
      }
    }
  }

  // 2. STEP 2: Unicode Homoglyph & Confusable Analysis
  const homoglyph = analyzeHomoglyphs(baseLabel);
  if (homoglyph.deceptiveChars.length > 0 || homoglyph.hasPunycode) {
    // Check if confusable-normalized base label matches any brand
    for (const brand of CURATED_BRANDS) {
      const brandMatched = brand.brandKeys.find(
        (key) => key === homoglyph.normalizedRepresentation
      );

      if (brandMatched) {
        const charDescriptions = homoglyph.deceptiveChars
          .map((c) => `'${c.char}' (${c.codePoint} ${c.script}) for Latin '${c.replacesLatin}'`)
          .join(', ');

        return {
          status: 'Unicode Homograph Detected',
          suspectedBrand: brand.name,
          officialDomain: brand.primaryDomain,
          observedDomain: hostname,
          registrableDomain,
          subdomainPart,
          reasons: [
            `Targeted Unicode homoglyph spoofing: '${registrableDomain}' visually mimics '${brand.name}' (${brand.primaryDomain}).`,
            `Decodes to '${homoglyph.decodedUnicode}' substituting deceptive characters: ${charDescriptions}.`,
          ],
          recommendedAction:
            `Do not open or enter credentials. This address uses lookalike Unicode characters to masquerade as ${brand.name}. Navigate directly to ${brand.primaryDomain}.`,
          confidence: 'confirmed',
          isLegitimateOfficial: false,
          homoglyphDetails: homoglyph,
        };
      }
    }

    // If label contains mixed scripts (Latin mixed with Cyrillic/Greek) even without exact brand match
    if (homoglyph.hasMixedScript) {
      const charDescriptions = homoglyph.deceptiveChars
        .map((c) => `'${c.char}' (${c.codePoint})`)
        .join(', ');

      return {
        status: 'Unicode Homograph Detected',
        observedDomain: hostname,
        registrableDomain,
        subdomainPart,
        reasons: [
          `Mixed-script domain label detected: contains both Latin and non-Latin characters (${charDescriptions}).`,
          'Mixed-script character substitutions are a recognized homograph technique used in deceptive web links.',
        ],
        recommendedAction:
          'Exercise extreme caution. Mixed-script domain names are rarely used by legitimate organizations and are frequently deployed in credential-harvesting exploits.',
        confidence: 'suspicious',
        isLegitimateOfficial: false,
        homoglyphDetails: homoglyph,
      };
    }
  }

  // 3. STEP 3: Misleading Subdomain Structure
  // Threat actors place recognizable brand names in the subdomain prefix
  // (e.g. paypal.com.attacker-controlled.net or login.microsoft.com.phish.org)
  if (subdomainPart) {
    const subLabels = subdomainPart.split('.');
    for (const brand of CURATED_BRANDS) {
      const hasFullDomainInSub = subdomainPart.includes(brand.primaryDomain);
      const hasBrandKeyInSub = brand.brandKeys.some((k) => subLabels.includes(k));

      if (hasFullDomainInSub || hasBrandKeyInSub) {
        return {
          status: 'Possible Brand Impersonation',
          suspectedBrand: brand.name,
          officialDomain: brand.primaryDomain,
          observedDomain: hostname,
          registrableDomain,
          subdomainPart,
          reasons: [
            `Misleading subdomain structure: '${subdomainPart}' incorporates brand identifier '${brand.name}' (${brand.primaryDomain}).`,
            `The actual destination domain is '${registrableDomain}', which is not an authorized property of ${brand.name}.`,
          ],
          recommendedAction:
            `Do not submit credentials or personal data. The address is hosted on '${registrableDomain}', not '${brand.primaryDomain}'.`,
          confidence: 'confirmed',
          isLegitimateOfficial: false,
        };
      }
    }
  }

  // 4. STEP 4: Visual Character Substitutions (0/o, 1/l, rn/m, vv/w, cl/d, 5/s)
  const variants = getVisualSubstitutionVariants(baseLabel);
  for (const brand of CURATED_BRANDS) {
    for (const key of brand.brandKeys) {
      const matchedVariant = variants.find((v) => v === key && baseLabel !== key);
      if (matchedVariant) {
        return {
          status: 'Possible Brand Impersonation',
          suspectedBrand: brand.name,
          officialDomain: brand.primaryDomain,
          observedDomain: hostname,
          registrableDomain,
          subdomainPart,
          reasons: [
            `Visual character substitution: domain '${baseLabel}' uses deceptive letter/digit replacements to mimic '${key}' (${brand.name}).`,
            `Official legitimate destination is '${brand.primaryDomain}'.`,
          ],
          recommendedAction:
            `Do not open or enter credentials. Lookalike domains with character substitutions (such as 0 for o, 1 for l, or rn for m) are crafted to deceive. Navigate to ${brand.primaryDomain} directly.`,
          confidence: 'confirmed',
          isLegitimateOfficial: false,
        };
      }
    }
  }

  // 5. STEP 5: Suspicious Hyphenation & Brand Keyword Coupling
  // E.g. paypal-security.com, apple-login.net, chase-online.org,
  //      micros0ft-support.com, paypa1-security.example, rnicrosoft-verify.com
  const hyphenTokens = baseLabel.split('-').filter(Boolean);
  const baseLabelVariants = getVisualSubstitutionVariants(baseLabel);
  for (const brand of CURATED_BRANDS) {
    for (const key of brand.brandKeys) {
      // Hyphenated domain containing the brand token (exact or visual substitution)
      if (hyphenTokens.length > 1) {
        const hasExactHyphenToken = hyphenTokens.includes(key);
        const substitutedToken = !hasExactHyphenToken
          ? hyphenTokens.find(
              (token) =>
                token !== key && getVisualSubstitutionVariants(token).includes(key)
            )
          : undefined;

        if (hasExactHyphenToken || substitutedToken) {
          return {
            status: 'Possible Brand Impersonation',
            suspectedBrand: brand.name,
            officialDomain: brand.primaryDomain,
            observedDomain: hostname,
            registrableDomain,
            subdomainPart,
            reasons: [
              substitutedToken
                ? `Suspicious hyphenated brand lure with character substitution: domain '${registrableDomain}' combines substituted token '${substitutedToken}' (mimicking '${key}' for ${brand.name}) with secondary keywords.`
                : `Suspicious hyphenated brand lure: domain '${registrableDomain}' pairs brand token '${key}' (${brand.name}) with secondary keywords.`,
              `Official legitimate destination is '${brand.primaryDomain}'.`,
            ],
            recommendedAction:
              `Verify sender through an official channel before proceeding. Attackers routinely register hyphenated brand combinations to mimic legitimate security or account portals.`,
            confidence: 'suspicious',
            isLegitimateOfficial: false,
          };
        }
      }

      // Brand token concatenated or hyphen-paired with phishing affix keywords (e.g. paypallogin, paypa1login, appleverify)
      for (const affix of PHISHING_AFFIXES) {
        const candidates = [
          `${key}${affix}`,
          `${affix}${key}`,
          `${key}-${affix}`,
          `${affix}-${key}`,
        ];
        const matchedVariant = baseLabelVariants.find((variant) =>
          candidates.includes(variant)
        );
        if (matchedVariant) {
          const usedSubstitution = !candidates.includes(baseLabel);
          return {
            status: 'Possible Brand Impersonation',
            suspectedBrand: brand.name,
            officialDomain: brand.primaryDomain,
            observedDomain: hostname,
            registrableDomain,
            subdomainPart,
            reasons: [
              usedSubstitution
                ? `Deceptive brand keyword combination with character substitution: domain '${baseLabel}' visually mimics '${brand.name}' paired with '${affix}'.`
                : `Deceptive brand keyword combination: domain '${baseLabel}' pairs '${brand.name}' with '${affix}'.`,
              `Official legitimate destination is '${brand.primaryDomain}'.`,
            ],
            recommendedAction:
              `Do not trust this address. Legitimate organizations host authentication and account services on their primary domain (${brand.primaryDomain}).`,
            confidence: 'suspicious',
            isLegitimateOfficial: false,
          };
        }
      }
    }
  }

  // 6. STEP 6: Unofficial TLD Brand Hijacking
  // E.g. paypal.xyz, apple.top, netflix.cc
  for (const brand of CURATED_BRANDS) {
    for (const key of brand.brandKeys) {
      if (baseLabel === key) {
        return {
          status: 'Possible Brand Impersonation',
          suspectedBrand: brand.name,
          officialDomain: brand.primaryDomain,
          observedDomain: hostname,
          registrableDomain,
          subdomainPart,
          reasons: [
            `Unofficial TLD brand hijacking: '${registrableDomain}' uses the exact brand name '${brand.name}' on an unofficial top-level domain (.${tld}).`,
            `Official legitimate destination is '${brand.primaryDomain}'.`,
          ],
          recommendedAction:
            `Verify brand ownership. Established entities generally communicate from their official domain (${brand.primaryDomain}).`,
          confidence: 'confirmed',
          isLegitimateOfficial: false,
        };
      }
    }
  }

  // 7. STEP 7: Damerau-Levenshtein Edit Distance (Typosquatting & Misspellings)
  // E.g. goolge.com, amazone.com, microsft.com, paypall.com
  for (const brand of CURATED_BRANDS) {
    for (const key of brand.brandKeys) {
      // Guard against false positives: only evaluate brands with >= 4 characters
      if (key.length >= 4) {
        const dist = damerauLevenshtein(baseLabel, key);

        // Allow distance 1 for standard brands, distance 2 for long brands (>= 10 chars, e.g. bankofamerica)
        const maxDist = key.length >= 10 ? 2 : 1;

        if (dist > 0 && dist <= maxDist) {
          // Double check: if baseLabel is significantly longer, it's not a typo (e.g. appletree vs apple)
          if (Math.abs(baseLabel.length - key.length) <= maxDist) {
            return {
              status: 'Potential Lookalike',
              suspectedBrand: brand.name,
              officialDomain: brand.primaryDomain,
              observedDomain: hostname,
              registrableDomain,
              subdomainPart,
              reasons: [
                `Potential typo-squatting / lookalike domain: '${baseLabel}' is a minor misspelling of '${key}' (${brand.name}) with an edit distance of ${dist}.`,
                `Official legitimate destination is '${brand.primaryDomain}'.`,
              ],
              recommendedAction:
                `Inspect the spelling carefully. Typo-squatted domains are registered to intercept mistyped URLs or mislead visitors into fraudulent sites.`,
              confidence: 'suspicious',
              isLegitimateOfficial: false,
            };
          }
        }
      }
    }
  }

  // 8. STEP 8: No Similarity Detected
  return {
    status: 'No Similarity Detected',
    observedDomain: hostname,
    registrableDomain,
    subdomainPart,
    reasons: [],
    recommendedAction:
      'Standard caution advised. Always verify unfamiliar web links and confirm sender identity through a trusted channel.',
    confidence: 'informational',
    isLegitimateOfficial: false,
    homoglyphDetails: homoglyph.hasPunycode ? homoglyph : undefined,
  };
}
