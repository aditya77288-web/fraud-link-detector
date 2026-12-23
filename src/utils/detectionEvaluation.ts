import { parseUrl } from './urlParser';
import { assessUrlRisk, RiskAssessment } from './riskEngine';
import { analyzeBrandImpersonation } from './lookalikeEngine';

export type GroundTruthLabel = 'benign' | 'malicious';

export interface EvaluationSample {
  id: string;
  url: string;
  label: GroundTruthLabel;
  category: string;
  note: string;
}

export interface EvaluatedSampleResult {
  sample: EvaluationSample;
  score: number;
  level: RiskAssessment['level'];
  triggeredRules: number[];
  impersonationStatus: string;
  predictedAtMedium: boolean;
  predictedAtHigh: boolean;
}

export interface ClassificationMetrics {
  thresholdLabel: string;
  minScore: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
  falsePositives: EvaluatedSampleResult[];
  falseNegatives: EvaluatedSampleResult[];
}

export interface EvaluationReport {
  totalSamples: number;
  benignCount: number;
  maliciousCount: number;
  results: EvaluatedSampleResult[];
  atMediumThreshold: ClassificationMetrics;
  atHighThreshold: ClassificationMetrics;
}

/**
 * Safe, synthetic evaluation dataset using RFC 2606 / example domains and
 * representative legitimate/deceptive URL patterns. No live malicious URLs.
 */
export const SYNTHETIC_EVALUATION_DATASET: readonly EvaluationSample[] = [
  // --- BENIGN (30 samples) ---
  { id: 'B-01', url: 'https://www.example.com/about-us', label: 'benign', category: 'standard_https', note: 'Clean marketing page' },
  { id: 'B-02', url: 'https://docs.example.org/guides/getting-started', label: 'benign', category: 'standard_https', note: 'Documentation page' },
  { id: 'B-03', url: 'https://blog.example.net/2026/security-basics', label: 'benign', category: 'standard_https', note: 'Blog post with security word in path' },
  { id: 'B-04', url: 'https://www.google.com/search?q=weather', label: 'benign', category: 'official_brand', note: 'Official Google domain' },
  { id: 'B-05', url: 'https://accounts.google.com/signin', label: 'benign', category: 'official_brand_auth', note: 'Official Google sign-in subdomain' },
  { id: 'B-06', url: 'https://login.microsoft.com/', label: 'benign', category: 'official_brand_auth', note: 'Official Microsoft sign-in' },
  { id: 'B-07', url: 'https://www.paypal.com/us/home', label: 'benign', category: 'official_brand', note: 'Official PayPal home' },
  { id: 'B-08', url: 'https://paypal.me/exampleuser', label: 'benign', category: 'official_alias', note: 'Official PayPal alias domain' },
  { id: 'B-09', url: 'https://www.apple.com/support/', label: 'benign', category: 'official_brand', note: 'Official Apple support' },
  { id: 'B-10', url: 'https://www.amazon.com/gp/help/customer', label: 'benign', category: 'official_brand', note: 'Official Amazon help' },
  { id: 'B-11', url: 'https://www.netflix.com/browse', label: 'benign', category: 'official_brand', note: 'Official Netflix browse' },
  { id: 'B-12', url: 'https://github.com/login', label: 'benign', category: 'auth_path_legit', note: 'Legitimate login path on HTTPS' },
  { id: 'B-13', url: 'https://www.wikipedia.org/wiki/Phishing', label: 'benign', category: 'informational', note: 'Reference article' },
  { id: 'B-14', url: 'https://news.example.com/articles?id=42&lang=en', label: 'benign', category: 'benign_query', note: 'Short non-sensitive query params' },
  { id: 'B-15', url: 'https://shop.example.com/checkout?gateway=paypal', label: 'benign', category: 'brand_in_query', note: 'Brand keyword only in query' },
  { id: 'B-16', url: 'https://microstrategy.com/company', label: 'benign', category: 'unrelated_brand_stem', note: 'Legitimate unrelated company' },
  { id: 'B-17', url: 'https://appletree.com/catalog', label: 'benign', category: 'unrelated_brand_stem', note: 'Legitimate unrelated company' },
  { id: 'B-18', url: 'https://www.example.com/contact?email=user@example.com', label: 'benign', category: 'at_in_query', note: '@ inside query, not authority' },
  { id: 'B-19', url: 'https://example.com/@author/post', label: 'benign', category: 'at_in_path', note: '@ inside path, not authority' },
  { id: 'B-20', url: 'https://cdn.example.com/assets/release-notes-2026.pdf', label: 'benign', category: 'asset_download', note: 'Static PDF asset' },
  { id: 'B-21', url: 'https://www.chase.com/personal/checking', label: 'benign', category: 'official_brand', note: 'Official Chase domain' },
  { id: 'B-22', url: 'https://stripe.com/docs/api', label: 'benign', category: 'official_brand', note: 'Official Stripe docs' },
  { id: 'B-23', url: 'https://www.coinbase.com/learn', label: 'benign', category: 'official_brand', note: 'Official Coinbase learn' },
  { id: 'B-24', url: 'https://example.com/account/settings', label: 'benign', category: 'auth_path_legit', note: 'Routine account path' },
  { id: 'B-25', url: 'https://www.example.org/pricing?plan=starter&currency=usd', label: 'benign', category: 'benign_query', note: 'Pricing page' },
  { id: 'B-26', url: 'https://a.b.c.example.com/status', label: 'benign', category: 'deep_subdomain_benign', note: 'Benign internal-style nested subdomain (expected FP candidate test)' },
  { id: 'B-27', url: 'https://example.com:8080/health', label: 'benign', category: 'alt_port_benign', note: 'Alternative dev/status port on HTTPS' },
  { id: 'B-28', url: 'https://docs.example.com/reference/very/deep/nested/documentation/section/overview/introduction/getting-started-guide', label: 'benign', category: 'long_url_benign', note: 'Legitimate long documentation URL' },
  { id: 'B-29', url: 'https://пример.рф/о-нас', label: 'benign', category: 'pure_idn', note: 'Legitimate pure Cyrillic IDN (Punycode label still triggers Rule 9)' },
  { id: 'B-30', url: 'http://example.com/archive/2020', label: 'benign', category: 'plain_http_benign', note: 'Plain HTTP archive page without lure' },

  // --- MALICIOUS / DECEPTIVE PATTERNS (30 samples) ---
  { id: 'M-01', url: 'http://192.0.2.1:8080/login', label: 'malicious', category: 'ip_port_http', note: 'Direct IP, HTTP, non-standard port, login path' },
  { id: 'M-02', url: 'https://example.com@192.0.2.1/login', label: 'malicious', category: 'authority_spoof_ip', note: 'Authority @ spoofing + IP + login path' },
  { id: 'M-03', url: 'http://paypal.com@198.51.100.5/verify', label: 'malicious', category: 'authority_spoof_ip', note: 'Brand authority spoofing + HTTP + verify' },
  { id: 'M-04', url: 'https://xn--pple-43d.com/login', label: 'malicious', category: 'punycode_homograph', note: 'Homograph lookalike Apple with login path' },
  { id: 'M-05', url: 'https://xn--e1afmkfd.example/login', label: 'malicious', category: 'punycode_lure', note: 'Punycode hostname with login path' },
  { id: 'M-06', url: 'http://paypa1-security.example/login', label: 'malicious', category: 'substitution_hyphen', note: 'Leetspeak + hyphen + HTTP + login' },
  { id: 'M-07', url: 'http://rnicrosoft-verify.com/signin', label: 'malicious', category: 'substitution_hyphen', note: 'rn/m substitution + hyphen + HTTP + signin' },
  { id: 'M-08', url: 'https://micros0ft-support.com/account/verify', label: 'malicious', category: 'substitution_hyphen', note: '0/o substitution + hyphen + account/verify' },
  { id: 'M-09', url: 'http://paypal.com.attacker.example/login', label: 'malicious', category: 'misleading_subdomain', note: 'Brand placed in attacker subdomain + HTTP' },
  { id: 'M-10', url: 'https://login.microsoft.com.phish.example/verify', label: 'malicious', category: 'misleading_subdomain', note: 'Nested brand subdomain on attacker domain' },
  { id: 'M-11', url: 'https://secure.chase.com.verify-alert.example/banking', label: 'malicious', category: 'misleading_subdomain', note: 'Deep misleading bank subdomain' },
  { id: 'M-12', url: 'http://apple-login.example/password', label: 'malicious', category: 'hyphenated_brand', note: 'Hyphenated brand lure + HTTP + password' },
  { id: 'M-13', url: 'http://paypal.xyz/verify?token=abc123', label: 'malicious', category: 'unofficial_tld', note: 'Brand on unofficial TLD + HTTP + query token' },
  { id: 'M-14', url: 'http://goolge.com/signin?redirect=http://evil.example', label: 'malicious', category: 'typosquat_open_redirect', note: 'Typosquat + HTTP + redirect param' },
  { id: 'M-15', url: 'http://amazone.com/claim/prize', label: 'malicious', category: 'typosquat_lure', note: 'Typosquat + HTTP + prize claim' },
  { id: 'M-16', url: 'http://netfllix.com/billing/update', label: 'malicious', category: 'typosquat_lure', note: 'Typosquat + HTTP + update path' },
  { id: 'M-17', url: 'http://bit.ly/3xSampleNotice', label: 'malicious', category: 'shortener_http', note: 'URL shortener over plaintext HTTP' },
  { id: 'M-18', url: 'https://tinyurl.com/verify-wallet-now?redirect=https://evil.example', label: 'malicious', category: 'shortener_lure', note: 'Shortener + sensitive path + redirect query' },
  { id: 'M-19', url: 'http://203.0.113.10/banking/update?session=xyz', label: 'malicious', category: 'ip_http_query', note: 'Direct IP + HTTP + banking + session query' },
  { id: 'M-20', url: 'https://secure.account.verify.billing.example.com/login?token=123456&redirect=http://203.0.113.9', label: 'malicious', category: 'deep_sub_long_query', note: 'Deep subdomains + long URL + lure path + query' },
  { id: 'M-21', url: 'http://coinbase-wallet-verify.example/recover', label: 'malicious', category: 'crypto_lure', note: 'Crypto brand hyphen lure + HTTP + recover' },
  { id: 'M-22', url: 'https://whatsapp-security.example/verification?code=123', label: 'malicious', category: 'messaging_lure', note: 'Messaging brand hyphen lure + verification' },
  { id: 'M-23', url: 'http://telegram-login.example/auth?redirect=http://198.51.100.7', label: 'malicious', category: 'messaging_lure', note: 'Telegram lure + HTTP + redirect IP' },
  { id: 'M-24', url: 'https://paypal.com.login.verify.example.net/update?password=reset&callback=https://192.0.2.4', label: 'malicious', category: 'multi_signal_phish', note: 'Stacked deceptive signals' },
  { id: 'M-25', url: 'http://example.com:8443/credential/verify?auth=1', label: 'malicious', category: 'port_http_lure', note: 'HTTP + non-standard port + credential path + query' },
  { id: 'M-26', url: 'https://paypa1.com/', label: 'malicious', category: 'single_signal_lookalike', note: 'Minimal single-signal leetspeak (expected FN at high/medium threshold test)' },
  { id: 'M-27', url: 'https://bit.ly/3xSampleNotice', label: 'malicious', category: 'single_signal_shortener', note: 'Bare HTTPS shortener without path clues (hard FN case)' },
  { id: 'M-28', url: 'https://testа.example/login', label: 'malicious', category: 'mixed_script_homoglyph', note: 'Mixed Latin/Cyrillic homoglyph + login' },
  { id: 'M-29', url: 'http://wellsfargo-urgent.example/account?urgent=true&gift=claim', label: 'malicious', category: 'bank_lure_query', note: 'Bank lure + HTTP + urgent path/query' },
  { id: 'M-30', url: 'https://clean-domain.example/news/article-1', label: 'malicious', category: 'compromised_clean_url', note: 'Represents compromised legit host with no structural cues (inherent heuristic FN)' },
];

function computeMetrics(
  results: EvaluatedSampleResult[],
  thresholdLabel: string,
  minScore: number,
  predicate: (r: EvaluatedSampleResult) => boolean
): ClassificationMetrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const falsePositives: EvaluatedSampleResult[] = [];
  const falseNegatives: EvaluatedSampleResult[] = [];

  for (const result of results) {
    const predictedPositive = predicate(result);
    const actualPositive = result.sample.label === 'malicious';

    if (predictedPositive && actualPositive) tp += 1;
    else if (predictedPositive && !actualPositive) {
      fp += 1;
      falsePositives.push(result);
    } else if (!predictedPositive && !actualPositive) tn += 1;
    else {
      fn += 1;
      falseNegatives.push(result);
    }
  }

  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const accuracy = results.length === 0 ? 0 : (tp + tn) / results.length;

  return {
    thresholdLabel,
    minScore,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    f1,
    accuracy,
    falsePositives,
    falseNegatives,
  };
}

export function evaluateDetectionDataset(
  dataset: readonly EvaluationSample[] = SYNTHETIC_EVALUATION_DATASET
): EvaluationReport {
  const results: EvaluatedSampleResult[] = dataset.map((sample) => {
    const parsed = parseUrl(sample.url);
    const impersonation = parsed && parsed.isValid ? analyzeBrandImpersonation(parsed) : null;
    const assessment = assessUrlRisk(parsed, impersonation);

    return {
      sample,
      score: assessment.score,
      level: assessment.level,
      triggeredRules: assessment.indicators.map((i) => i.ruleNumber),
      impersonationStatus: impersonation?.status ?? 'Invalid',
      predictedAtMedium: assessment.score >= 30,
      predictedAtHigh: assessment.score >= 60,
    };
  });

  const benignCount = dataset.filter((s) => s.label === 'benign').length;
  const maliciousCount = dataset.filter((s) => s.label === 'malicious').length;

  return {
    totalSamples: dataset.length,
    benignCount,
    maliciousCount,
    results,
    atMediumThreshold: computeMetrics(results, 'Medium+ (>= 30)', 30, (r) => r.predictedAtMedium),
    atHighThreshold: computeMetrics(results, 'High (>= 60)', 60, (r) => r.predictedAtHigh),
  };
}
