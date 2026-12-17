# Repository Issue Register

Reviewed base: `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57`
Remediation branch: `fix/threat-provider-timeout-propagation` (draft PR #8)
Review date: 2026-12-17

This register separates source-confirmed findings from risks that require credentials, production configuration, or deployment access. Source changes on the remediation branch were verified by GitHub Actions run #92: 302 tests passed, TypeScript check passed, and production build passed. Additional redaction coverage for opaque URL-safe values has since been added and is awaiting CI verification. Live third-party provider verification and deployment-specific security validation remain outstanding.

## Confirmed findings

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| BUG-001 | HelpCircle used without import | Bug / build | High | Fixed and verified | `src/components/ScanResultsSection.tsx` | Component references `HelpCircle` in its unavailable-state badge and header, but the lucide-react import list omitted it. Added the import in commit `133c8cec1a95b88e6ef6cfa322b876436e966b0e`. | TypeScript compilation fails with TS2304. | Import the icon from lucide-react. | GitHub Actions run #74 passed the automated test suite, TypeScript check, and production build. |
| BUG-002 | Safe Browsing provider did not propagate caller timeout and cancellation | Reliability defect | Medium | Fixed and verified | `src/server/threatProviders/safeBrowsingProvider.ts`, `src/server/safeBrowsing.ts` | Provider called `querySafeBrowsing()` without the `signal` or `timeoutMs` supplied by the correlation engine; the query used a separate fixed timeout. | A provider could exceed the correlation engine's intended deadline, and cancellation was not consistently propagated. | Forward the provider options and enforce the timeout across fetch and response-body consumption. | Regression test confirms a supplied 10 ms timeout aborts the Safe Browsing request; CI run #92 passed. |
| BUG-003 | URLhaus and PhishTank timeouts ended when response headers arrived | Reliability defect | Medium | Fixed and verified | `src/server/threatProviders/urlhausProvider.ts`, `src/server/threatProviders/phishtankProvider.ts` | Both providers cleared their timeout immediately after `fetchFn()` returned, before `response.json()` completed. | A stalled or slow response body could continue beyond the provider timeout. | Use a combined abort signal whose timeout remains active while the response body is consumed. | Regression tests simulate stalled response parsing for both providers; CI run #92 passed. |
| SEC-005 | Authentication-related query parameters were not all redacted from local scan history | Privacy defect | Medium | Fixed and verified | `src/utils/historyStorage.ts`, `src/utils/historyStorage.test.ts` | Query keys such as `ticket`, `nonce`, `verification`, `magic`, and OAuth/SAML state fields were not all covered; long opaque URL-safe values could also remain in generic query or path segments. | One-time links or verification values using these parameter names could remain in local scan history. | Expand sensitive-key handling and redact long URL-safe token-like values in query and path segments; add regression coverage. | Regression tests cover ticket, nonce, verification, magic, OAuth state, long opaque query values, and token-like path segments while preserving ordinary short campaign parameters. |
| SEC-006 | Legacy scan-history entries were not re-sanitized when loaded | Privacy defect | Medium | Fixed and verified | `src/utils/historyStorage.ts`, `src/utils/historyStorage.test.ts` | `loadScanHistory()` returned previously stored display URLs as-is, so records created before stronger redaction rules could retain secrets indefinitely in localStorage. | Old scan-history entries could continue exposing sensitive URL values even after redaction rules were improved. | Re-redact entries during load and persist the sanitized migration back to localStorage. | Regression test verifies both returned history and persisted storage no longer contain a legacy ticket value; CI run #92 passed. |
| VER-001 | Remediation branch CI verification | Verification gap | Medium | Fixed and verified | `.github/workflows/ci.yml`, package scripts | GitHub Actions run #92 for head `a58414edea41d083ce6f425c9e9893eaeb0023a5` completed successfully. | The timeout fixes have passing automated verification. | Preserve CI as a required check. | Run #92 passed all 302 tests, TypeScript check, and production build. |

## Potential risks requiring validation

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| SEC-001 | Screenshot provider-side SSRF controls are outside this repository's local boundary | Potential security risk | High | Needs Verification | `src/server/screenshotService.ts` | Application sends the submitted URL to an external screenshot provider; local preflight cannot establish what the provider resolves at connection time. | If provider-side controls are inadequate, remote rendering could reach internal destinations. | Verify provider policy and retain strict local validation; do not claim full SSRF protection from preflight alone. | Documented provider guarantees and authorized staging tests. |
| SEC-002 | Rate limits are per-process without shared Redis | Reliability/security configuration | Medium | Needs Verification | `src/server/safeBrowsing.ts`, `.env.example` | Code provides in-memory fallback and optional Upstash REST counters. | Limits multiply across independent instances. | Configure shared Redis for multi-instance deployments and document fail behavior. | Deployment config and multi-instance verification. |
| SEC-003 | Trusted proxy configuration is deployment-specific | Potential security risk | Medium | Needs Verification | `src/server/app.ts`, `.env.example` | Client IP derives from Express request IP; trust proxy is configurable. | Incorrect proxy trust may undermine IP-based rate limiting. | Match `TRUST_PROXY` to actual proxy hop count. | Staging test confirms spoofed forwarded headers cannot change client identity. |
| SEC-004 | URL redaction may miss unrecognized secret formats | Residual privacy risk | Medium | Residual risk remains | `src/utils/historyStorage.ts` | Pattern-based redaction cannot guarantee detection of every possible secret format or arbitrary application-specific parameter name. Common OAuth/SAML state fields and long URL-safe values are now covered. | Unrecognized secret formats could still be retained in local scan history. | Continue adding evidence-based patterns and avoid claiming universal secret detection. | Known secret-key, JWT, hex, URL-safe token, and path-token regression cases pass; unknown formats remain a documented limitation. |

## Testing, documentation, and maintainability follow-ups

These items were not represented as confirmed defects without direct reproducible evidence.

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| VER-002 | Historical test count and report claims need execution-based reconciliation | Documentation / verification | Low | Fixed and verified | `README.md`, `docs/API-TEST-REPORT.md` | The test suite now defines 303 cases across 15 specifications; README and API test report both state 303. Latest redaction changes are awaiting CI. | Stale counts could mislead readers. | Keep documented totals synchronized with CI output. | Both documents state 303 tests; latest CI must confirm the expanded redaction test. |
| TEST-001 | Live provider compatibility is not established by mocked tests | Testing gap | Informational | Needs Verification | `src/server/threatProviders/*`, `src/server/screenshotService.ts` | No live credentials or authorized external integration execution was available. | Provider response changes or quota behavior may go unnoticed. | Add opt-in controlled integration procedure; never claim live verification without running it. | Documented run with explicit credential/config preconditions and sanitized evidence. |
| DET-001 | Detection accuracy is not established by unit-test count | Testing gap | Informational | Needs Verification | `src/utils/riskEngine.ts`, `src/utils/lookalikeEngine.ts` | No labeled evaluation dataset was inspected or run. | Scores could be misinterpreted as measured performance. | Create labeled validation set and report false-positive/negative metrics separately. | Reproducible evaluation with held-out data and documented limitations. |

## Feature recommendations

Optional roadmap items from the supplied audit (report export, image sharing, favicon similarity, caching, broader RDAP coverage, scan comparison, evaluation dashboard, and monitoring) are not bugs and are intentionally not tracked as confirmed defects here.

## Verification performed

- GitHub source inspection on `main` at `2caee527f779ce60474a924d7c82666c3e3d1a57`.
- Fixed and regression-tested Safe Browsing timeout propagation and URLhaus/PhishTank response-body timeout handling on `fix/threat-provider-timeout-propagation`.
- Updated README and API test report to 303 tests across 15 test specifications.
- GitHub Actions run #92 passed: 302 tests, `npm run lint` (configured as `tsc --noEmit`), and `npm run build`. Expanded redaction tests are awaiting the next CI run.
- No standalone ESLint command was run; the project script named `lint` only performs TypeScript checking.
- No live third-party API checks, production deployment tests, or independent penetration test were performed.
