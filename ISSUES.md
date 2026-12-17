# Repository Issue Register

Reviewed branch: `main` at `7cedf743188668ea0537fe03fe61e3804110c0ca`
Remediation branch: `review/repository-audit-remediation`
Review date: 2026-12-17

This register separates source-confirmed findings from claims that require execution, credentials, or deployment access. Statuses reflect evidence available through GitHub source inspection; no local test runner or build was available during this pass.

## Confirmed findings

| ID | Title | Category | Severity | Status | Affected files | Evidence | Impact | Recommended fix | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|
| BUG-001 | HelpCircle used without import | Bug / build | High | Fixed in remediation branch | `src/components/ScanResultsSection.tsx` | Component references `HelpCircle` in its unavailable-state badge and header, but the lucide-react import list omitted it. Added the import in commit `133c8cec1a95b88e6ef6cfa322b876436e966b0e`. | TypeScript compilation fails with TS2304. | Import the icon from lucide-react. | `npm run lint` and production build pass on the remediation branch. Pending execution. |
| VER-001 | Branch test/build status not verified | Verification gap | Medium | Needs Verification | `.github/workflows/ci.yml`, package scripts | CI workflow runs tests, type check, then production build. The connected GitHub API workflow evidence was not inspected in this pass. | Repository health cannot be established from documentation claims alone. | Run CI on the fix branch and record the exact run and commit. | Full tests, type check, and build all pass on the reviewed head. |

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
| VER-002 | Historical test count and report claims need execution-based reconciliation | Documentation / verification | Low | Needs Verification | `README.md`, `docs/API-TEST-REPORT.md` | Audit reports a mismatch, but current test execution was not available in this session. | Readers may rely on stale verification claims. | Run current test script, record date and commit, reconcile counts/suites. | Report matches actual command output and identifies commit. |
| TEST-001 | Live provider compatibility is not established by mocked tests | Testing gap | Informational | Needs Verification | `src/server/threatProviders/*`, `src/server/screenshotService.ts` | No live credentials or authorized external integration execution was available. | Provider response changes or quota behavior may go unnoticed. | Add opt-in controlled integration procedure; never claim live verification without running it. | Documented run with explicit credential/config preconditions and sanitized evidence. |
| DET-001 | Detection accuracy is not established by unit-test count | Testing gap | Informational | Needs Verification | `src/utils/riskEngine.ts`, `src/utils/lookalikeEngine.ts` | No labeled evaluation dataset was inspected or run. | Scores could be misinterpreted as measured performance. | Create labeled validation set and report false-positive/negative metrics separately. | Reproducible evaluation with held-out data and documented limitations. |

## Feature recommendations

Optional roadmap items from the supplied audit (report export, image sharing, favicon similarity, caching, broader RDAP coverage, scan comparison, evaluation dashboard, and monitoring) are not bugs and are intentionally not tracked as confirmed defects here.

## Verification performed

- GitHub source inspection on `main` at `7cedf743188668ea0537fe03fe61e3804110c0ca`.
- Fixed the missing icon import on the feature branch.
- Tests, TypeScript, lint, and production build have **not** been run in a local checkout.
