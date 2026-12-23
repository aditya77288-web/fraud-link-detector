import { ParsedUrlDetails } from './urlParser';
import { RiskAssessment, RiskLevel } from './riskEngine';

export interface ScanHistoryItem {
  id: string;
  displayUrl: string;
  hostname: string;
  score: number;
  level: RiskLevel;
  scannedAt: string; // Formatted date and time
  timestamp: number; // Numeric epoch for sorting
  indicatorsCount: number;
}

const STORAGE_KEY = 'fraud_link_detector_history_v1';
const MAX_HISTORY_ITEMS = 10;
const SENSITIVE_PATH_MARKERS = new Set([
  'auth', 'code', 'confirm', 'invite', 'magic', 'magic-link', 'password-reset',
  'recover', 'recovery', 'reset', 'session', 'token', 'verify', 'verification',
]);

// Sensitive query parameter keys that must be redacted before saving to localStorage
const SENSITIVE_PARAM_KEYS = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth',
  'authtoken',
  'authentication',
  'key',
  'apikey',
  'api_key',
  'secret',
  'password',
  'pass',
  'pwd',
  'session',
  'sessionid',
  'session_id',
  'sess',
  'jwt',
  'sig',
  'signature',
  'credential',
  'credentials',
  'code',
  'pin',
  'otp',
  'card',
  'cvv',
  'ssn',
  'wallet_key',
  'private_key',
  'ticket',
  'nonce',
  'verification',
  'magic',
  'state',
  'samlrequest',
  'samlresponse',
  'assertion',
]);

/**
 * Redacts query parameter values that could contain passwords, access tokens,
 * or other sensitive secrets, and strips embedded authority passwords.
 */
export function redactSensitiveUrl(urlStr: string): string {
  if (!urlStr || !urlStr.trim()) return '';

  try {
    const parsed = new URL(urlStr);

    // 1. Remove all authority userinfo because usernames can also contain secrets.
    if (parsed.username || parsed.password) {
      parsed.username = '[REDACTED]';
      parsed.password = '[REDACTED]';
    }

    // 2. Redact token-like path segments and values following common secret-bearing routes.
    const pathSegments = parsed.pathname.split('/');
    for (let index = 1; index < pathSegments.length; index += 1) {
      let decodedSegment = pathSegments[index];
      try { decodedSegment = decodeURIComponent(decodedSegment); } catch {}
      let previousSegment = pathSegments[index - 1].toLowerCase();
      try { previousSegment = decodeURIComponent(previousSegment).toLowerCase(); } catch {}
      const looksLikeToken = decodedSegment.length >= 24 && /^[a-zA-Z0-9_-]+$/.test(decodedSegment);
      const isJwt = /^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(decodedSegment);
      if (SENSITIVE_PATH_MARKERS.has(previousSegment) || looksLikeToken || isJwt) {
        pathSegments[index] = '[REDACTED]';
      }
    }
    parsed.pathname = pathSegments.join('/');

    // 3. Redact sensitive query parameters
    const isSensitiveParamName = (key: string): boolean => {
      const lowerKey = key.toLowerCase();
      return (
        SENSITIVE_PARAM_KEYS.has(lowerKey) ||
        Array.from(SENSITIVE_PARAM_KEYS).some((sensitive) => lowerKey.includes(sensitive))
      );
    };

    const isLikelyOpaqueSecret = (val: string): boolean => {
      const trimmed = val.trim();
      if (!trimmed) return false;
      const isPrefixedToken =
        /^(?:sk_(?:live|test)_[a-zA-Z0-9]{12,}|pk_(?:live|test)_[a-zA-Z0-9]{12,}|gh[pousr]_[a-zA-Z0-9]{20,}|xox[baprs]-[a-zA-Z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]*)?)$/.test(trimmed);
      const isJwt = /^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(trimmed);
      const isLongToken =
        trimmed.length >= 32 &&
        (/^[a-zA-Z0-9_+/=-]+$/.test(trimmed) || isJwt);
      const isHexToken = trimmed.length >= 32 && /^[0-9a-fA-F]+$/.test(trimmed);
      return isPrefixedToken || (isJwt && trimmed.length >= 24) || isLongToken || isHexToken;
    };

    let hasModifiedParams = false;
    const newParams = new URLSearchParams();

    parsed.searchParams.forEach((val, key) => {
      if (isSensitiveParamName(key) || isLikelyOpaqueSecret(val)) {
        newParams.append(key, '[REDACTED]');
        hasModifiedParams = true;
      } else {
        newParams.append(key, val);
      }
    });

    if (hasModifiedParams) {
      parsed.search = newParams.toString();
    }

    // 4. Redact secrets inside URL hash fragments (e.g. OAuth implicit-flow #access_token=...)
    if (parsed.hash && parsed.hash.length > 1) {
      const rawFragment = parsed.hash.slice(1);
      if (rawFragment.includes('=')) {
        const fragmentParams = new URLSearchParams(rawFragment);
        let modifiedFragment = false;
        const sanitizedFragment = new URLSearchParams();
        fragmentParams.forEach((val, key) => {
          if (isSensitiveParamName(key) || isLikelyOpaqueSecret(val)) {
            sanitizedFragment.append(key, '[REDACTED]');
            modifiedFragment = true;
          } else {
            sanitizedFragment.append(key, val);
          }
        });
        if (modifiedFragment) {
          parsed.hash = sanitizedFragment.toString();
        }
      } else if (isLikelyOpaqueSecret(rawFragment)) {
        parsed.hash = '[REDACTED]';
      }
    }

    return parsed.href;
  } catch {
    // Fallback sanitizer for malformed URLs that fail `new URL(...)`.
    const isSensitiveParamName = (key: string): boolean => {
      const lowerKey = key.toLowerCase();
      return (
        SENSITIVE_PARAM_KEYS.has(lowerKey) ||
        Array.from(SENSITIVE_PARAM_KEYS).some((sensitive) => lowerKey.includes(sensitive))
      );
    };

    const isLikelyOpaqueSecret = (val: string): boolean => {
      const trimmed = val.trim();
      if (!trimmed) return false;
      const isPrefixedToken =
        /^(?:sk_(?:live|test)_[a-zA-Z0-9]{12,}|pk_(?:live|test)_[a-zA-Z0-9]{12,}|gh[pousr]_[a-zA-Z0-9]{20,}|xox[baprs]-[a-zA-Z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]*)?)$/.test(trimmed);
      const isJwt = /^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(trimmed);
      const isLongToken =
        trimmed.length >= 32 &&
        (/^[a-zA-Z0-9_+/=-]+$/.test(trimmed) || isJwt);
      const isHexToken = trimmed.length >= 32 && /^[0-9a-fA-F]+$/.test(trimmed);
      return isPrefixedToken || (isJwt && trimmed.length >= 24) || isLongToken || isHexToken;
    };

    // 1. Mask user:pass@ credentials (and scheme://user@ authority info)
    let sanitized = urlStr
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^\s/?#@]+@/g, '$1[REDACTED]:[REDACTED]@')
      .replace(/(^|[\s])([^\s/?#@:]+):([^\s/?#@]+)@/g, '$1[REDACTED]:[REDACTED]@');

    // Separate path/prefix from query string and fragment
    const qIdx = sanitized.indexOf('?');
    const hIdx = sanitized.indexOf('#');
    const splitIdx =
      qIdx === -1 ? hIdx : hIdx === -1 ? qIdx : Math.min(qIdx, hIdx);

    let pathPart = splitIdx === -1 ? sanitized : sanitized.slice(0, splitIdx);
    const suffixPart = splitIdx === -1 ? '' : sanitized.slice(splitIdx);

    // 2. Redact sensitive path segments and token-like/JWT/prefixed path values
    if (pathPart.includes('/')) {
      const segments = pathPart.split('/');
      for (let index = 1; index < segments.length; index += 1) {
        const seg = segments[index];
        if (!seg) continue;
        let decodedSeg = seg;
        try { decodedSeg = decodeURIComponent(seg); } catch {}
        let prevSeg = segments[index - 1].toLowerCase();
        try { prevSeg = decodeURIComponent(prevSeg).toLowerCase(); } catch {}
        const looksLikeToken = decodedSeg.length >= 24 && /^[a-zA-Z0-9_-]+$/.test(decodedSeg);
        const isJwt = /^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(decodedSeg);
        if (
          SENSITIVE_PATH_MARKERS.has(prevSeg) ||
          looksLikeToken ||
          isJwt ||
          isLikelyOpaqueSecret(decodedSeg)
        ) {
          segments[index] = '[REDACTED]';
        }
      }
      pathPart = segments.join('/');
    }

    // 3. Redact sensitive query/fragment key=value pairs and standalone opaque fragments
    let sanitizedSuffix = suffixPart;
    if (suffixPart) {
      const hashInSuffix = suffixPart.indexOf('#');
      let queryPart = hashInSuffix === -1 ? suffixPart : suffixPart.slice(0, hashInSuffix);
      let fragmentPart = hashInSuffix === -1 ? '' : suffixPart.slice(hashInSuffix);

      if (queryPart) {
        queryPart = queryPart.replace(
          /([?&])([^=&#]+)=([^&#]*)/g,
          (full, sep: string, rawKey: string, rawVal: string) => {
            let decodedVal = rawVal;
            try { decodedVal = decodeURIComponent(rawVal); } catch {}
            if (isSensitiveParamName(rawKey) || isLikelyOpaqueSecret(decodedVal) || isLikelyOpaqueSecret(rawVal)) {
              return `${sep}${rawKey}=[REDACTED]`;
            }
            return full;
          }
        );
      }

      if (fragmentPart.length > 1) {
        const rawFragment = fragmentPart.slice(1);
        if (rawFragment.includes('=')) {
          fragmentPart = `#${rawFragment.replace(
            /(^|&)([^=&#]+)=([^&#]*)/g,
            (full, sep: string, rawKey: string, rawVal: string) => {
              let decodedVal = rawVal;
              try { decodedVal = decodeURIComponent(rawVal); } catch {}
              if (isSensitiveParamName(rawKey) || isLikelyOpaqueSecret(decodedVal) || isLikelyOpaqueSecret(rawVal)) {
                return `${sep}${rawKey}=[REDACTED]`;
              }
              return full;
            }
          )}`;
        } else {
          let decodedFrag = rawFragment;
          try { decodedFrag = decodeURIComponent(rawFragment); } catch {}
          if (isLikelyOpaqueSecret(decodedFrag) || isLikelyOpaqueSecret(rawFragment)) {
            fragmentPart = '#[REDACTED]';
          }
        }
      }

      sanitizedSuffix = `${queryPart}${fragmentPart}`;
    }

    return `${pathPart}${sanitizedSuffix}`;
  }
}

/**
 * Loads recent scans safely from browser localStorage.
 */
export function loadScanHistory(): ScanHistoryItem[] {
  if (typeof window === 'undefined') {
    return [];
  }

  try {
    if (!window.localStorage) return [];
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const items = JSON.parse(raw);
    if (!Array.isArray(items)) return [];

    // Validate structure, redact legacy entries, and persist the sanitized migration.
    const sanitizedItems = items
      .filter((item) => item && typeof item.displayUrl === 'string' && typeof item.score === 'number')
      .slice(0, MAX_HISTORY_ITEMS)
      .map((item) => ({
        ...item,
        displayUrl: redactSensitiveUrl(item.displayUrl),
      }));

    const sanitizedRaw = JSON.stringify(sanitizedItems);
    if (sanitizedRaw !== raw) {
      try {
        localStorage.setItem(STORAGE_KEY, sanitizedRaw);
      } catch {
        // Return sanitized entries even if the browser refuses the migration write.
      }
    }

    return sanitizedItems;
  } catch {
    return [];
  }
}

/**
 * Saves recent scans into browser localStorage, capped strictly at the 10 most recent.
 */
export function saveScanHistory(items: ScanHistoryItem[]): void {
  if (typeof window === 'undefined') {
    return;
  }

  try {
    if (!window.localStorage) return;
    const cappedAndSanitized = items
      .slice(0, MAX_HISTORY_ITEMS)
      .map((item) => ({
        ...item,
        displayUrl: redactSensitiveUrl(item.displayUrl),
      }));
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cappedAndSanitized));
  } catch {
    // Gracefully handle storage quota or privacy mode exceptions
  }
}

/**
 * Adds a new scan result to history with secrets redacted and caps at 10 items.
 */
export function addScanToHistory(
  parsed: ParsedUrlDetails,
  assessment: RiskAssessment
): ScanHistoryItem[] {
  const current = loadScanHistory();
  const redactedUrl = redactSensitiveUrl(parsed.normalizedUrl);

  const now = new Date();
  const formattedDateTime = now.toLocaleDateString([], {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }) + ' · ' + now.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  });

  const newItem: ScanHistoryItem = {
    id: `${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
    displayUrl: redactedUrl,
    hostname: parsed.hostname,
    score: assessment.score,
    level: assessment.level,
    scannedAt: formattedDateTime,
    timestamp: Date.now(),
    indicatorsCount: assessment.indicators.length,
  };

  // Prepend new item and filter out duplicate displayUrl to keep list relevant
  const updated = [newItem, ...current.filter((item) => item.displayUrl !== redactedUrl)].slice(
    0,
    MAX_HISTORY_ITEMS
  );

  saveScanHistory(updated);
  return updated;
}

/**
 * Clears scan history from browser localStorage.
 */
export function clearScanHistory(): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    if (!window.localStorage) return;
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
}
