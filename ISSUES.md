# Repository Issue Register

Reviewed base: `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57`
Remediation branch: `fix/threat-provider-timeout-propagation` (draft PR #8)
Review date: 2026-12-17

This register separates source-confirmed findings from risks that require credentials, production configuration, or deployment access. Source changes on the remediation branch were verified by GitHub Actions run #85: 301 tests passed, TypeScript check passed, and production build passed. A further legacy-history migration test has been added and is awaiting CI run #87. Live third-party provider verification and deployment-specific security validation remain outstanding.

## Confirmed findings

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| BUG-001 | HelpCircle used without import | Bug / build | High | Fixed and verified | `src/components/ScanResultsSection.tsx` | Component references `HelpCircle` in its unavailable-state badge and header, but the lucide-react import list omitted it. Added the import in commit `133c8cec1a95b88e6ef6cfa322b876436e966b0e`. | TypeScript compilation fails with TS2304. | Import the icon from lucide-react. | GitHub Actions run #74 passed the automated test suite, TypeScript check, and production build. |
| BUG-002 | Safe Browsing provider did not propagate caller timeout and cancellation | Reliability defect | Medium | Fixed and verified | `src/server/threatProviders/safeBrowsingProvider.ts`, `src/server/safeBrowsing.ts` | Provider called `querySafeBrowsing()` without the `signal` or `timeoutMs` supplied by the correlation engine; the query used a separate fixed timeout. | A provider could exceed the correlation engine's intended deadline, and cancellation was not consistently propagated. | Forward the provider options and enforce the timeout across fetch and response-body consumption. | Regression test confirms a supplied 10 ms timeout aborts the Safe Browsing request; CI run #85 passed. |
| BUG-003 | URLhaus and PhishTank timeouts ended when response headers arrived | Reliability defect | Medium | Fixed and verified | `src/server/threatProviders/urlhausProvider.ts`, `src/server/threatProviders/phishtankProvider.ts` | Both providers cleared their timeout immediately after `fetchFn()` returned, before `response.json()` completed. | A stalled or slow response body could continue beyond the provider timeout. | Use a combined abort signal whose timeout remains active while the response body is consumed. | Regression tests simulate stalled response parsing for both providers; CI run #85 passed. |
| SEC-005 | Authentication-related query parameters were not all redacted from local scan history | Privacy defect | Medium | Fixed and verified | `src/utils/historyStorage.ts`, `src/utils/historyStorage.test.ts` | Query keys such as `ticket`, `nonce`, `verification`, and `magic` were not in the sensitive-key set, so their values could be retained in localStorage. | One-time links or verification values using these parameter names could remain in browser history. | Add the missing key patterns to URL redaction and its malformed-URL fallback; add regression coverage. | Tests confirm all four values are masked while ordinary campaign parameters remain intact. |
| SEC-006 | Legacy scan-history entries were not re-sanitized when loaded | Privacy defect | Medium | Fixed; awaiting final CI verification | `src/utils/historyStorage.ts`, `src/utils/historyStorage.test.ts` | `loadScanHistory()` returned previously stored display URLs as-is, so records created before stronger redaction rules could retain secrets indefinitely in localStorage. | Old scan-history entries could continue exposing sensitive URL values even after redaction rules were improved. | Re-redact entries during load and persist the sanitized migration back to localStorage. | Regression test verifies both returned history and persisted storage no longer contain a legacy ticket value. |
| VER-001 | Remediation branch CI verification | Verification gap | Medium | Fixed and verified | `.github/workflows/ci.yml`, package scripts | GitHub Actions run #85 for head `84b180fef265b133fc043b38c15d9bc9f81c8477` completed successfully. | The timeout fixes have passing automated verification. | Preserve CI as a required check. | Run #85 passed all 301 tests, TypeScript check, and production build. |

## Potential risks requiring validation

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| SEC-001 | Screenshot provider-side SSRF controls are outside this repository's local boundary | Potential security risk | High | Needs Verification | `src/server/screenshotService.ts` | Application sends the submitted URL to an external screenshot provider; local preflight cannot establish what the provider resolves at connection time. | If provider-side controls are inadequate, remote rendering could reach internal destinations. | Verify provider policy and retain strict local validation; do not claim full SSRF protection from preflight alone. | Documented provider guarantees and authorized staging tests. |
| SEC-002 | Rate limits are per-process without shared Redis | Reliability/security configuration | Medium | Needs Verification | `src/server/safeBrowsing.ts`, `.env.example` | Code provides in-memory fallback and optional Upstash REST counters. | Limits multiply across independent instances. | Configure shared Redis for multi-instance deployments and document fail behavior. | Deployment config and multi-instance verification. |
| SEC-003 | Trusted proxy configuration is deployment-specific | Potential security risk | Medium | Needs Verification | `src/server/app.ts`, `.env.example` | Client IP derives from Express request IP; trust proxy is configurable. | Incorrect proxy trust may undermine IP-based rate limiting. | Match `TRUST_PROXY` to actual proxy hop count. | Staging test confirms spoofed forwarded headers cannot change client identity. |
| SEC-004 | URL redaction may miss unrecognized secret formats | Potential privacy risk | Medium | Needs Verification | `src/utils/historyStorage.ts` | Existing pattern-based redaction does not prove coverage for every token format/path. | Secrets embedded in URLs could persist in browser history. | Add adversarial redaction tests and review third-party data flows. | Tests cover reset, magic-login, OAuth, JWT, opaque tokens, and path secrets. |

## Testing, documentation, and maintainability follow-ups

These items were not represented as confirmed defects without direct reproducible evidence.

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| VER-002 | Historical test count and report claims need execution-based reconciliation | Documentation / verification | Low | Fixed and verified | `README.md`, `docs/API-TEST-REPORT.md` | Current CI run #85 reports 301 passing tests across 15 test specifications; README and API test report both state 302. | Stale counts could mislead readers. | Keep documented totals synchronized with CI output. | Both documents state 302 tests; the latest CI run must confirm the legacy-history migration test. |
| TEST-001 | Live provider compatibility is not established by mocked tests | Testing gap | Informational | Needs Verification | `src/server/threatProviders/*`, `src/server/screenshotService.ts` | No live credentials or authorized external integration execution was available. | Provider response changes or quota behavior may go unnoticed. | Add opt-in controlled integration procedure; never claim live verification without running it. | Documented run with explicit credential/config preconditions and sanitized evidence. |
| DET-001 | Detection accuracy is not established by unit-test count | Testing gap | Informational | Needs Verification | `src/utils/riskEngine.ts`, `src/utils/lookalikeEngine.ts` | No labeled evaluation dataset was inspected or run. | Scores could be misinterpreted as measured performance. | Create labeled validation set and report false-positive/negative metrics separately. | Reproducible evaluation with held-out data and documented limitations. |

## Feature recommendations

Optional roadmap items from the supplied audit (report export, image sharing, favicon similarity, caching, broader RDAP coverage, scan comparison, evaluation dashboard, and monitoring) are not bugs and are intentionally not tracked as confirmed defects here.

## Verification performed

- GitHub source inspection on `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57`.
- Fixed and regression-tested Safe Browsing timeout propagation and URLhaus/PhishTank response-body timeout handling on `fix/threat-provider-timeout-propagation`.
- Updated README and API test report to 302 tests across 15 test specifications.
- GitHub Actions run #85 passed: 301 tests, `npm run lint` (configured as `tsc --noEmit`), and `npm run build`. The added legacy-history migration test is awaiting the next CI run.
- No standalone ESLint command was run; the project script named `lint` only performs TypeScript checking.
- No live third-party API checks, production deployment tests, or independent penetration test were performed.
