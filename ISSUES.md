# Repository Issue Register

Review baseline: `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57` (fresh checkout, 2026-12-17)
Working branch: `audit/comprehensive-remediation`

This register distinguishes source-confirmed issues from environmental limitations and risks that need live deployment/provider evidence. No finding is called an exploitable vulnerability without a demonstrated path.

## Fixed and verified

| ID | Title | Category | Severity | Status | Affected files | Evidence and impact | Fix and acceptance criteria |
|---|---|---|---|---|---|---|---|
| BUG-001 | Missing HelpCircle import caused type-check failure | Build bug | High | Fixed on prior merged commit; regression-covered here | `src/components/ScanResultsSection.tsx`, `src/components/ScanResultsSection.test.tsx` | The component rendered HelpCircle for unavailable brand analysis without importing it. This caused TS2304 and could also fail when that UI state rendered. | Import retained; added server-render regression test for the unavailable state. Test passed; full TypeScript check passed. |
| API-001 | Safe Browsing adapter discarded correlation cancellation and timeout | Reliability bug | Medium | Fixed | `src/server/threatProviders/safeBrowsingProvider.ts`, `src/server/safeBrowsing.ts`, `src/server/threatCorrelation.test.ts` | Adapter called `querySafeBrowsing` without `ProviderCheckOptions.signal` or `timeoutMs`, so the provider used a fixed 5-second timeout and ignored caller cancellation. | Combine caller abort signal with configured timeout and pass through adapter. Regression test asserts timeout abort reaches request and yields `unavailable`; passed. |
| API-002 | URLhaus and PhishTank stopped their timeout before response-body parsing | Reliability bug | Medium | Fixed | `src/server/threatProviders/urlhausProvider.ts`, `src/server/threatProviders/phishtankProvider.ts`, `src/server/threatCorrelation.test.ts` | Both providers cleared their timeout immediately after `fetch()` returned headers, before `response.json()` consumed the body. A stalled body could therefore hang provider work beyond its timeout. | Use combined `AbortSignal.timeout()` through response parsing. Added stalled-body regressions for both providers; passed. |
| DET-001 | Correlation score and feed consensus wording overstated confidence | Detection communication | Medium | Fixed | `src/server/correlationEngine.ts`, `src/types/threatIntel.ts`, `src/components/ScanResultsSection.tsx`, `src/server/threatCorrelation.test.ts` | Score uses fixed application rules, not calibration against a labeled dataset. Summary described feeds as independent without establishing independence. | Label as a rule-based score, disclose it is not a probability, remove independence claim, and state coverage may overlap. Updated assertions and full suite passed. |
| DOC-001 | Documented test totals lagged the repository | Documentation | Low | Fixed | `README.md`, `docs/API-TEST-REPORT.md`, `package.json` | Prior docs reported 292 while CI history reported 297; this branch adds four regression tests. | Update counts and test specification list to the verified current run. Final expected count: 301 tests across 16 specifications. |

## Open risks requiring live or deployment validation

| ID | Title | Category | Severity | Status | Affected files | Evidence and impact | Recommended validation / acceptance criteria |
|---|---|---|---|---|---|---|---|
| SEC-001 | Screenshot rendering relies on provider-side destination controls | Potential security risk | High | Needs Verification | `src/server/screenshotService.ts` | Local DNS preflight blocks special-use destinations, but Microlink resolves and visits the submitted target on its own infrastructure. Local checks cannot prove the provider's connection-time policy. | Verify Microlink SSRF controls and authorized staging behavior. Document provider guarantees and residual risk. No live provider verification was performed. |
| SEC-002 | Screenshot image host preflight does not pin the later CDN socket | Potential security risk | Medium | Needs Verification | `src/server/screenshotService.ts` | Provider-returned image host is resolved and checked, then fetched by hostname. A DNS change between check and fetch is not prevented by local connection pinning. The URL is provider-returned, so exploitability depends on provider trust and DNS control. | Add pinned HTTPS image retrieval or document a justified trusted-host boundary; add a DNS-change regression test. |
| SEC-003 | In-memory rate limits are not shared across instances | Deployment reliability/security | Medium | Needs Verification | `src/server/safeBrowsing.ts`, `.env.example`, `README.md` | Without complete Upstash configuration each process tracks its own counters; serverless instance scaling multiplies the effective limit. | Verify production has shared Redis enabled when multi-instance limits are required; test outage behavior in staging. |
| SEC-004 | Proxy trust must match the actual deployment chain | Deployment security | Medium | Needs Verification | `src/server/app.ts`, `.env.example`, `README.md` | Express `trust proxy` controls client IP used for rate limiting. Trusting too many hops or all forwarded headers permits spoofing; default is false and README recommends one hop for Vercel. | Verify deployed proxy topology and forwarded-header behavior in staging. Do not set production configuration from this review. |
| PRIV-001 | URL sharing and history redaction have no exhaustive secret guarantee | Privacy risk | Medium | Needs Verification | `src/utils/historyStorage.ts`, `src/server/redirectInspector.ts`, `src/components/SafetyNotice.tsx`, `src/server/screenshotService.ts` | History redaction masks known query keys and token-like path segments. Submitted URLs are also sent to external threat feeds, RDAP/target services, or Microlink depending on enabled features. | Add edge cases for magic links, OAuth codes, JWTs, opaque/path tokens and personal identifiers; review and make provider data disclosures explicit. |

## Verification and quality gaps

| ID | Title | Category | Severity | Status | Affected files | Evidence and impact | Required next step / acceptance criteria |
|---|---|---|---|---|---|---|---|
| TEST-001 | External API compatibility has not been verified with live credentials | Verification gap | Medium | Needs Verification | `src/server/threatProviders/*`, `src/server/screenshotService.ts` | Current automated provider tests use mocked fetches. They prove adapter behavior for fixtures, not live credentials, quotas, or provider schema changes. | Run opt-in, authorized checks with valid keys and sanitized output; record provider, date, and outcome. |
| DET-002 | Detection false-positive and false-negative rates are unknown | Evaluation gap | Medium | Needs Verification | `src/utils/riskEngine.ts`, `src/utils/lookalikeEngine.ts`, `src/server/correlationEngine.ts` | No labeled corpus with held-out evaluation was present or measured. Unit tests establish selected behavior only. | Create documented legitimate/phishing labeled sets, measure precision/recall and false-positive/negative rates, and tune thresholds using separate validation data. No accuracy claim is made. |
| TEST-002 | No independent security audit or production smoke test evidence | Security verification gap | Medium | Needs Verification | Whole application / deployment | Local mocked SSRF, redirect, DNS-rebinding, and rate-limit tests exist; no independent penetration test or staging deployment was available. | Perform authorized staging smoke tests and independent security assessment; do not test external systems without authorization. |
| CODE-001 | `lint` script is a TypeScript check, not a separate linter | Tooling gap | Low | Open | `package.json`, `.github/workflows/ci.yml` | `npm run lint` maps to `tsc --noEmit`; no ESLint configuration or dependency exists. | Decide whether TypeScript-only validation is intended or configure a real linter. Current verification reports type-check separately and does not claim ESLint passed. |

## Feature recommendations

PDF/PNG exports, favicon similarity, Safe Browsing caching, broader RDAP coverage, scan comparison, an evaluation dashboard, and deployment monitoring are product roadmap suggestions, not confirmed defects. They are not implemented as part of this remediation.

## Verification record for this branch

- Fresh clone was clean on `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57`; branch created as `audit/comprehensive-remediation`.
- Full automated test command (same test files as `package.json`, including four added regression cases) passed: **301 passed, 0 failed, 0 skipped**, 2026-12-17.
- TypeScript (`tsc --noEmit`) passed.
- Production Vite build passed.
- The repository's `lint` script is only the TypeScript check; no independent linter is configured.
- Automated provider and SSRF tests are mocked. No live provider credentials, staging deployment, or independent penetration test were available.
