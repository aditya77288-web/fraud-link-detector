# Detection Evaluation & Security Verification Record

**Date:** 2026-12-23
**Status:** Current `main` commit `a846b0d7ddbd7df0ba7ae6fec917b8f6c27ed4ac` is deployed to Vercel production and reports READY. GitHub Actions CI #244 passed with 344 tests and zero failures; dependency audit reported 0 vulnerabilities. Production Smoke Tests #43 passed. During this audit, the production homepage and `/api/health` both returned HTTP 200. No application code or production configuration was changed during this audit.

---

## Priority 1 — Security Verification

### 1. Microlink Redirect-to-Private-Address Protections (`SEC-001`)
- **What is verified from public provider documentation:** Microlink's public docs (`microlink.io/features/isolation`, `microlink.io/security`, `microlink.io/privacy`) describe ephemeral per-request isolated browser contexts destroyed after each response, a pre-navigation SSRF gate targeting private/loopback/metadata endpoints, 24-hour default CDN asset caching, and ~15-day operational log retention.
- **What is NOT independently verified:** This project has **not** performed an authorized penetration test or received written vendor attestation confirming how Microlink handles multi-hop HTTP redirects to private/link-local IPs, `<meta http-equiv="refresh">`, JavaScript redirects, or DNS rebinding inside its rendering fleet.
- **Action required outside this repo:** Obtain written confirmation from Microlink support or perform authorized testing under Microlink's security testing terms; keep treating Microlink as an external trust boundary.

### 2. External Screenshot-Provider Security Boundary (`SEC-001`)
- **Application-side safeguards verified in code (`src/server/screenshotService.ts`):**
  - Restricts schemes to `http:` / `https:` and caps URL length at 2,048 characters.
  - Pre-flight DNS/IP check blocks special-use, loopback, RFC 1918, CGNAT, link-local, metadata, and deprecated IPv4-compatible IPv6 addresses before contacting Microlink.
  - Authenticated requests send `x-api-key` strictly to `pro.microlink.io` (never `api.microlink.io`).
  - CDN image URLs returned by Microlink must use `https:`, resolve exclusively to public IPs, use pinned socket lookup (`fetchPinnedHttpsUrl`) in production (and `redirect: 'error'` in test injection), and pass 2 MiB incremental byte limits plus JPEG/PNG/WebP magic-byte verification.
  - Upstream transport errors return generic messages so raw URLs, keys, or hostnames are not reflected.
- **Unverified external boundary:** Because rendering executes on Microlink's infrastructure, the application cannot pin the provider's eventual target socket.

### 3. Production Client-IP and Trusted-Proxy Behaviour (`SEC-003`)
- **Verified locally (`src/server.test.ts`):**
  - `TRUST_PROXY=false`: Express ignores spoofed `X-Forwarded-For: 203.0.113.9, 198.51.100.42` headers and resolves `req.ip` from the direct socket (`127.0.0.1`).
  - `TRUST_PROXY=1`: Express trusts exactly one proxy hop, resolves `req.ip` to the rightmost proxy-appended address (`198.51.100.42`), and ignores the client-injected leftmost spoofed address (`203.0.113.9`).
- **Platform documentation reviewed (2026-12-23):** Vercel's [request headers documentation](https://vercel.com/docs/headers/request-headers) states that Vercel overwrites incoming `X-Forwarded-For` and does not forward externally supplied values to prevent IP spoofing. It documents `x-vercel-forwarded-for` as equivalent and notes that `X-Forwarded-For` may be overwritten by a proxy placed in front of Vercel.
- **Configuration confirmed:** Vercel project environment metadata shows `TRUST_PROXY=1` in production and preview. Express therefore trusts exactly one proxy hop; the two local spoofed-header tests pass.
- **Live request limitation:** A crafted spoofed-header request was not completed through the production ingress in this audit. The platform documentation and local tests support the configuration, but a direct live end-to-end spoofing test remains outstanding.

### 4. Shared Redis Rate Limiting Decision (`SEC-002`)
- **Current implementation (`src/server/safeBrowsing.ts`):**
  - When both `UPSTASH_REDIS_REST_URL` (HTTPS) and `UPSTASH_REDIS_REST_TOKEN` are set, counters are shared across serverless instances using hashed client IP digests (`SHA-256`) and atomic Lua `INCR`/`PEXPIRE`.
  - When only one variable is set (partial config), rate-limited routes fail closed with HTTP `503`.
  - When neither variable is set, bounded per-process counters apply (evicting only expired entries; returning HTTP `503` at 10,000 active records). Vercel's edge firewall also applies a recorded 180 req/min/IP limit on `/api`.
- **Recommendation:**
  - **Keep per-process fallback + Vercel edge limit** if deployment remains a low-to-moderate-traffic portfolio app without paid screenshot/threat-intel quotas at risk.
  - **Enable Upstash Redis** when any of the following holds: (a) paid `SCREENSHOT_API_KEY` or high-cost provider quotas require strict global per-IP enforcement, (b) concurrent serverless scaling makes per-instance limits ineffective, or (c) multi-instance abuse appears in logs.

---

## Priority 2 — Detection Evaluation (`DET-001`)

Executed via `npx tsx scripts/evaluate-detection.ts` against `SYNTHETIC_EVALUATION_DATASET` in `src/utils/detectionEvaluation.ts` (**60 safe, synthetic URLs**: 30 benign, 30 malicious-pattern; no live malicious URLs, no external API/DNS/RDAP calls).

### Results Summary (Post-Remediation, 2026-12-23)

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | Change vs. Initial Baseline |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Medium+ (`>= 30`)** | 27 | 0 | 30 | 3 | 100.0% | 90.0% | 94.7% | 95.0% | `+1 TP, -1 FN` (`M-08` `20 → 45`) |
| **High (`>= 60`)** | 16 | 0 | 30 | 14 | 100.0% | 53.3% | 69.6% | 76.7% | `+2 TP, -2 FN` (`M-06`/`M-07` `35 → 60`) |

*(Initial pre-remediation baseline: `Medium+`: `TP=26, FP=0, TN=30, FN=4, P=100.0%, R=86.7%, F1=92.9%, A=93.3%`; `High`: `TP=14, FP=0, TN=30, FN=16, P=100.0%, R=46.7%, F1=63.6%, A=73.3%`.)*

### Observed False Negatives at `Medium+ (>= 30)`
1. **`M-26` (`https://paypa1.com/`, score `25`, Low, rules `[11]`):** Single-signal leetspeak alone stays below `30` by design.
2. **`M-27` (`https://bit.ly/3xSampleNotice`, score `20`, Low, rules `[6]`):** Bare HTTPS URL shortener without lure path/query cues stays below `30` until redirect inspection or threat feeds run.
3. **`M-30` (`https://clean-domain.example/news/article-1`, score `0`, Low, rules `[]`):** Representative compromised legitimate host with no structural cues (inherent limitation of offline URL heuristics).

### Fixed Lookalike Gap (`lookalikeEngine.ts` Step 5)
- Visual substitution variants (`0/o`, `1/l`, `rn/m`, `vv/w`, `cl/d`, `5/s`, `@/a`, `3/e`) are now evaluated on hyphenated domain tokens and concatenated/hyphenated phishing-affix combinations, catching `micros0ft-support.com`, `paypa1-security.example`, `rnicrosoft-verify.com`, and `paypa1login.com` without flagging unrelated hyphenated domains (`acme-gardening-tools.org`, `microstrategy-blog.com`, `appletree-shop.com`, `0range-support.com`).

### Risk-Scoring Consistency Checks (`src/utils/detectionEvaluation.test.ts`)
- Determinism / idempotency across repeated calls verified.
- Bounds strictly clamped to `0–100`; bands match `0–29` (`Low`), `30–59` (`Medium`), `60–100` (`High`).
- Monotonicity verified when adding HTTP downgrade and non-standard port indicators.
- Punycode (`Rule 9 = +25`) + Unicode homograph (`Rule 11 = +10`) combine to `35` (no double-count to `50`).
- Official brand domains (`accounts.google.com`, `login.microsoft.com`, `www.paypal.com`) remain exempt from Rule 11.

### Dataset Limitations
These metrics evaluate **offline synthetic heuristic rules only**. Real-world precision/recall on live phishing feeds will be materially lower on compromised legitimate hosts, newly registered clean-looking domains, and benign complex corporate/dev URLs. Do not cite these numbers as real-world phishing accuracy.

---

## Priority 3 — Privacy & Reliability

### 9. Automatic Scan-History Expiry Decision (`SEC-017`)
- **Current behavior (`src/utils/historyStorage.ts`):** Stores up to `10` redacted entries in `localStorage` indefinitely until cleared via the **Clear History** button or browser storage clearing. Service worker (`public/sw.js`) does not cache API responses or scan history.
- **Owner decision (2026-12-24):** Keep **manual deletion only**. Scan history remains until the user selects **Clear History** or clears browser storage. Do not add automatic 30-day or 7-day expiry. This preserves the existing implementation; no application-code change is required.

### 10. Redaction Regression Hardening (`SEC-004`)
- Enhanced `redactSensitiveUrl()` in `src/utils/historyStorage.ts` (both standard `URL` and malformed-URL fallback paths) to additionally cover:
  - Authority credentials (`user:pass@` and `scheme://user@`) and sensitive path segments (`/reset/...`, `/verify/...`, token-like/JWT/prefixed path values).
  - Standard Base64 tokens containing `+`, `/`, `=` under arbitrary/unknown parameter names (length `>= 32`).
  - Hex tokens (`>= 32` chars) under arbitrary parameter names.
  - Prefixed credential-like tokens (`sk_live_`, `sk_test_`, `pk_live_`, `pk_test_`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `xox*`, `AKIA`, `AIza`, JWT prefixes) under arbitrary parameter names.
  - URL hash fragment secrets (`#access_token=...`, `#id_token=...`, standalone opaque fragment tokens) while preserving ordinary anchors (`#getting-started`) and short benign parameters (`lang=en`, `tab=overview`, `page=2`).
- **RDAP log hygiene (`src/server/dnsRecon.ts`):** `INVALID_REDIRECT_URL` now logs `(redirect location omitted)` instead of raw untrusted `Location` header values, verified by a secret-bearing regression test in `src/server/dnsRecon.test.ts`.
- **Residual limitation:** Short, arbitrary, unprefixed secret words under non-standard parameter names cannot be universally detected without breaking benign query values.

### 11. Live Third-Party Provider Compatibility (`TEST-001`)

- **Google Safe Browsing:** An owner-reported production POST request returned HTTP 200; the tested `https://example.com` URL was reported CLEAN. This verifies one request only and does not establish universal detection accuracy.
- **Screenshot provider:** An owner-reported production screenshot request returned HTTP 200 with a valid WebP response for `example.com`. The production environment inventory did not show `SCREENSHOT_API_KEY`; the keyless Microlink path worked for this test.
- **URLhaus and PhishTank:** Remain UNCONFIGURED in production. Their results must not be interpreted as clean.
- **Microlink security boundary:** Public documentation describes provider isolation and SSRF protections, but redirect-to-private-address behavior has not been independently verified.
- **Live proxy-header behavior:** `TRUST_PROXY=1` is configured, but client-supplied `X-Forwarded-For` handling has not been confirmed against production.

**Remaining verification:** Complete an authorized live proxy-header test and obtain vendor confirmation or perform authorized testing of Microlink redirect-to-private behavior.
---

## Priority 4 — Documentation & Tooling Reconciliation

### Historical vs. Current Test Count Reconciliation
| Checkpoint | Test Count | Suites | Source |
| :--- | ---: | ---: | :--- |
| CI run #118 (`971d1a88`) | 308 | 15 | `ISSUES.md` historical log |
| CI run #125 | 309 | 15 | `ISSUES.md` historical log |
| CI run #144 (`4aeb7eca`) | 315 | 15 | `ISSUES.md` historical log |
| CI run #146 (`6d9c9086`) | 317 | 15 | `ISSUES.md` historical log |
| CI run #159 (`94b21d8d`) | 318 | 15 | `ISSUES.md` historical log |
| CI run #188 / #193 / #198 (`029207d1` / `5ff5567f`) | 322 | 15 | `ISSUES.md` / `PROJECT-CASE-STUDY.md` prior baseline |
| CI run #236 (`9d7707eb`) | 333 | 15 | `README.md` / `docs/API-TEST-REPORT.md` prior CI baseline |
| CI run #238 (`41d356a6`) | Passed | 15 | GitHub Actions `main` (docs reconciliation PR #36) |
| CI run #239 (`9150d1a7`) | Failed (`npm ci`) | — | `@rolldown/binding-*` lockfile drift (`1.3.4` vs `1.5.1`) |
| CI run #240 (`ccdaa2db`) | Passed | 15 | GitHub Actions `main` (Dependabot dev-dependency update) |
| **Current local workspace (uncommitted)** | **344** | **16** | `npm ci`, `npm test`, `npm run lint` (`tsc --noEmit`), `npm run build`, `npm audit --audit-level=high` (0 vulns) passed 2026-12-23 (+1 malformed-URL redaction, +1 RDAP log redaction vs 342); plus `src/utils/defang.test.ts` (4 tests) |

### TypeScript Checking vs. Linting Clarification
- `npm run lint` executes **`tsc --noEmit`** (static TypeScript type checking only).
- There is **no standalone ESLint** or style-linting configuration in this repository.


## Audit update — 2026-12-23 (latest verification)

- **Current deployment:** Vercel production deployment `dpl_7scCDPX9obJrMHcipgJXszYwXm1J`, READY, sourced from `main` commit `a846b0d7ddbd7df0ba7ae6fec917b8f6c27ed4ac`.
- **Current CI:** GitHub Actions CI run #244 passed; the workflow job completed all steps, including dependency installation, `npm audit --audit-level=high` (0 vulnerabilities), API-backed automated tests, TypeScript check, production frontend build, and production-server smoke test. Exact test summary: 344 passed, 0 failed.
- **Production smoke:** Production Smoke Tests run #43 passed.
- **Live read-only checks:** Production homepage returned HTTP 200; `/api/health` returned HTTP 200 with service status `ok`. The response included HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, Referrer-Policy, and Permissions-Policy headers.
- **Proxy configuration:** Vercel environment metadata confirms `TRUST_PROXY=1` for production and preview. Values were not decrypted. The active Vercel Firewall is enabled and has a valid API path rule limiting `/api` to 180 requests per client IP per 60 seconds. This is an edge rate limit, not authentication.
- **Firewall managed protections:** The active configuration reports CRS generic, RCE, SQLi, and XSS protections enabled with action `log`; other listed CRS categories are inactive. Do not describe these log-mode rules as blocking protections.
- **Environment inventory (names only):** `TRUST_PROXY` and `GOOGLE_SAFE_BROWSING_API_KEY` are present in the returned inventory. `SCREENSHOT_API_KEY`, `URLHAUS_API_KEY`, `PHISHTANK_API_KEY`, `UPSTASH_REDIS_REST_URL`, and `UPSTASH_REDIS_REST_TOKEN` were not present in that inventory. Secret values were not requested or exposed. The screenshot provider's keyless path is therefore still the observed configuration; URLhaus/PhishTank remain unconfigured; application-level rate limiting uses bounded per-process fallback unless both Upstash variables are added.
- **Vercel Security Review API:** The project-scoped findings request returned HTTP 404. This is recorded as unavailable/inconclusive, not as evidence that no vulnerabilities exist.
- **Isolated local verification:** In an isolated local environment with the API server running, 326/344 tests passed and 18 RDAP-related tests failed. The suite was rerun after allowing outbound network access; the same 18 failures remained. The captured output showed the external IANA RDAP bootstrap request returning HTTP 302 / malformed or oversized bootstrap data, causing dependent RDAP status and redirect-security tests to fail. This is an environment/provider-response discrepancy, not enough evidence to label an application defect; the same commit's GitHub Actions CI #244 completed all 344 tests successfully. Separately, both targeted `TRUST_PROXY` tests passed, `npm run lint` passed, `npm run build` passed, and `npm audit --audit-level=high` reported 0 vulnerabilities in that environment.
- **Third-party SSRF boundary:** Microlink redirect-to-private testing remains blocked pending the vendor's written authorization response. No probes against Microlink production infrastructure were performed.
- **Changes made in this audit:** Documentation-only status reconciliation; no application code, environment variables, firewall rules, DNS, or production deployment settings were changed.


## Follow-up verification — 2026-12-23 (CI #247 / smoke #46)

- **Latest committed main:** `66f34f87f248ced739d4198271cd08057069e576` (`docs: clarify isolated RDAP test environment results`).
- **GitHub Actions CI #247:** passed; exact job summary reported **344 tests, 344 passed, 0 failed**. Dependency installation, TypeScript check, production frontend build, production server smoke check, and `npm audit --audit-level=high` (0 vulnerabilities) completed successfully.
- **Production Smoke Tests #46:** passed.
- **Vercel production deployment:** `dpl_AwV6xWmpnsmeWhjRYGdbTaHhPJxQ`, state READY, sourced from the same `main` commit. Production homepage and `/api/health` returned HTTP 200; the health response included the expected security headers. No Vercel runtime errors were reported in the reviewed 24-hour window, and no warning/error/fatal runtime logs were returned for the reviewed 30-minute window.
- **Microlink authorization follow-up:** No vendor reply was received after the initial request to `hello@microlink.io`. No Microlink production probing was performed.
- **Provider credential requirements checked against current official documentation:** URLhaus Community API requires an abuse.ch Auth-Key. PhishTank's individual `/checkurl/` lookup accepts an optional `app_key` but imposes more restrictive rate limits without one; bulk database downloads require registration/application-key use. The project currently has neither provider key configured, so these sources remain UNCONFIGURED rather than clean. See [URLhaus API documentation](https://urlhaus.abuse.ch/api/), [PhishTank API information](https://phishtank.org/api_info.php), and [PhishTank developer information](https://phishtank.org/developer_info.php).
- **Scope:** This follow-up changed documentation only. No source code, secrets, provider credentials, firewall rules, or production environment settings were changed.


## Final validation update — 2026-12-24

- **Current production commit at start of this check:** `0719d92f52cffabb890f3f8b8239a03b5d2b9a13` (`docs: update README to latest CI and smoke checks`).
- **GitHub Actions CI #249:** completed successfully. All workflow steps passed: clean dependency install, `npm audit --audit-level=high`, API-backed automated tests, TypeScript type-check, production frontend build, and production server smoke check. The repository's README records 344 tests across 16 specifications; CI job conclusion is success.
- **Production Smoke Tests #48:** completed successfully.
- **Vercel:** production deployment `dpl_BfcdhKELYSk7aKVEUfyXPrbgJTNS` is READY and serves the same `main` commit. The production alias `fraud-link-detector-phi.vercel.app` is attached.
- **Fresh live checks:** homepage returned HTTP 200; `GET /api/health` returned HTTP 200 with `status: ok`. The response included HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, Referrer-Policy, and Permissions-Policy.
- **Live threat-intelligence check:** one POST request for `https://example.com` returned a partial-availability assessment. Google Safe Browsing v5 returned `clean` for this test URL. URLhaus and PhishTank returned `unconfigured`; these are not clean results. The API correctly reported two unconfigured feeds and did not present the overall assessment as fully verified clean.
- **Provider configuration boundary:** URLhaus requires an abuse.ch Auth-Key; PhishTank's application key is not configured. No credentials were available to configure either provider. No paid plan or external service was purchased.
- **Microlink SSRF boundary:** a temporary controlled redirector was created for loopback, RFC1918 private IPv4, and link-local test destinations. Microlink's API returned HTTP 429 `ERATE` for all requests after the daily quota was reached. The redirect-to-private handling therefore remains **inconclusive**; no SSRF protection pass or fail is claimed. The temporary test environment was stopped. A follow-up email was sent to Microlink requesting a small test allowance or an approved test endpoint.
- **Proxy-header behavior:** local regression tests and Vercel's documented forwarded-header handling support the current `TRUST_PROXY=1` configuration. A production ingress spoofing test remains unverified; the response does not expose the resolved client IP, so a reliable end-to-end assertion needs an approved observable test or platform confirmation.
- **No application code, production environment variables, secrets, firewall rules, DNS records, or deployment settings were changed during this validation.**

### Final outstanding external dependencies

1. Configure URLhaus and PhishTank credentials if the owner wants those feeds enabled. Until then, their UI status must remain `unconfigured`.
2. Obtain Microlink's response / renewed test allowance before claiming redirect-to-private SSRF behavior is verified.
3. Complete a production proxy-header spoofing assertion if an observable, non-disruptive method becomes available.
4. Scan-history retention decision is resolved: **manual deletion only**; the existing behavior is retained and documented.

The remaining external dependencies cannot be truthfully marked complete from the current credentials, vendor access, or observable production behavior. All available code/CI/build/smoke checks and the current production health check passed.


## PhishTank keyless Check URL support — implementation update (2026-12-24)

- The official PhishTank individual Check URL API documents `app_key` as optional. Requests without a key are subject to substantially lower rate limits; an over-limit response is HTTP 509. The API also asks clients to send a descriptive User-Agent. See [PhishTank API Information](https://www.phishtank.org/api_info.php).
- Fraud Link Detector now treats PhishTank as available for individual URL lookups even when `PHISHTANK_API_KEY` is absent. In keyless mode, the request includes only `url` and `format=json`; it omits `app_key` entirely. When a non-empty key is configured, the key is included for the higher published rate limit.
- HTTP 509 and 429 responses remain `unavailable` and are not interpreted as clean. No automatic retry or rate-limit bypass is implemented. The existing request timeout, abort propagation, bounded response parsing, and generic network-error handling remain in place.
- Automated regression coverage now checks keyless request construction, keyed request construction, keyless orchestration, verified phishing, clean results, invalid responses, timeout handling, and HTTP 509 handling.
- Keyless availability does not imply unlimited or high-volume access. Production behavior still requires a controlled live request to establish current provider reachability and rate-limit headers; automated mock tests do not establish live provider compatibility.


## Final security audit and remediation — 2026-12-24 (`security/final-audit-remediation`)

### Code fixes implemented and regression-tested
- **`src/server/dnsRecon.ts` (`SEC-021`, Medium):** Rewrote `isSpecialUseIpv6()` to parse IPv6 addresses into canonical 128-bit values before range checks (stripping brackets and `%zone` IDs) and fail closed on malformed IPv6 strings. Fixes bypasses for non-canonical/expanded hex IPv4-mapped IPv6 (`0::ffff:7f00:1`, `0000:0000:0000:0000:0000:ffff:7f00:0001`, `0000:0000:0000:0000:0000:ffff:a9fe:a9fe`, `::0:ffff:c0a8:0101`, `0::ffff:0a00:0001`), adds deprecated site-local `fec0::/10` and IPv4-translated `::ffff:0:0:0/96`, and preserves public IPv4-mapped (`::ffff:93.184.216.34`) and global IPv6 (`2001:4860:4860::8888`) handling.
- **`src/server/dnsRecon.ts` (`SEC-022`, Medium):** `isSpecialUseHostname()` now strips trailing DNS root dots and blocks `home.arpa` / `*.home.arpa`, closing bypasses such as `localhost.`, `sub.localhost.`, `metadata.google.internal.`, `printer.local.`, and `127.0.0.1.`.
- **`src/server/dnsRecon.ts` (`SEC-023`, Low):** `performRdapLookup()` now cancels unread response bodies on 3xx redirects and non-OK responses (404/501/5xx) to prevent retaining upstream sockets.
- **`src/server/screenshotService.ts` (`SEC-024`, Low):** CDN image URL validation now rejects embedded credentials (`user:pass@`) and non-443 ports; `fetchPinnedHttpsUrl()` omits TLS SNI for literal IP addresses per RFC 6066; `TimeoutError` now maps to HTTP `504` alongside `AbortError`.
- **`src/server/app.ts` (`SEC-025`, Low):** Hardened `TRUST_PROXY` parsing (trim, case-insensitive `false`/`true`, empty string as `false`, unsigned integer hop counts only, invalid numeric values fail closed to `false`, warns on `TRUST_PROXY=true`). Restricted `x-vercel-original-url` / `x-matched-path` fallback recovery strictly to known `/api/<endpoint>` paths without `..` or `\`.
- **`src/server/safeBrowsing.ts` (`SEC-026`, Low):** `createRateLimiter()` canonicalizes IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x` → `x.x.x.x`) so both representations share the same bucket. `querySafeBrowsing()` sets `redirect: 'manual'` so unexpected 3xx responses fail closed as `502 unavailable` without forwarding the API key.

- **`src/server/threatProviders/phishtankProvider.ts` (`BUG-007`, Low):** Distinguished community-rejected submissions (`verified: true, valid: false` → `clean` with explicit historical-rejection evidence) from pending/unverified submissions (`verified: false` → `suspicious`). Verified by regression tests in `src/server/threatCorrelation.test.ts`.
- **`vercel.json` & `src/server/app.ts` (`SEC-016`, Low):** Added `Content-Security-Policy-Report-Only` (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'`). Observe violations after deploy (including the inline theme-init script in `index.html`) before promoting to enforcing mode.

### Automated verification (local branch `security/final-audit-remediation`)
- `npm ci`: passed (144 packages added, 0 vulnerabilities).
- `npm test`: **361 tests, 361 passed, 0 failed, 0 skipped** across 16 test specifications (+17 new security/accuracy regression tests vs 344).
- Standalone `src/utils/defang.test.ts`: **4 tests, 4 passed, 0 failed**.
- `npm run lint` (`tsc --noEmit`): passed (exit 0).
- `npm audit --audit-level=high`: **0 vulnerabilities**.
- `npm run build` (`vite build`): passed (330 ms).

### Live production verification (2026-12-24, `https://fraud-link-detector-phi.vercel.app`)
- **HTTP → HTTPS enforcement:** `http://fraud-link-detector-phi.vercel.app/api/health` returned `HTTP 308` redirecting to HTTPS.
- **Security headers (PASS):** `/` and `/api/health` returned `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, and no `X-Powered-By`. API routes (`/api/health`, `/api/`, `/api/nonexistent-security-check`) returned `Cache-Control: no-store`. `Content-Security-Policy` remains unconfigured (`SEC-016`).
- **Production smoke script (`scripts/production-smoke.mjs`):** **10 passed, 0 failed**.
- **Threat-intelligence live check (1 request, `POST /api/threat-intel` for `https://example.com`):**
  - `google_safe_browsing`: `clean` (74 ms)
  - `urlhaus`: `clean` (566 ms) — confirms URLhaus is now configured and reachable in production.
  - `phishtank`: `suspicious` (126 ms) — overall `Suspicious Intelligence` (confidence 65), `0` unavailable, `0` unconfigured.
  - **Accuracy fix (`BUG-007`, Low):** PhishTank's `checkurl` API defines `verified: true, valid: false` as a community-verified *non-phish* (rejected/false-positive submission), whereas `phishtankProvider.ts` previously returned `suspicious` whenever `isValid === false || isVerified === false`. Fixed on branch `security/final-audit-remediation` (not yet deployed to production).
- **Microlink SSRF redirect testing (`SEC-001`):** **BLOCKED / INCONCLUSIVE** for live provider testing (daily quota previously returned HTTP 429 `ERATE`; not bypassed). Local mock server and redirect-inspector SSRF tests all passed, but do not substitute for live vendor-side redirect verification.
- **Production `TRUST_PROXY=1` spoofing probe (`SEC-003`):** **INCONCLUSIVE** on production ingress (effective client IP is not exposed in HTTP responses); **PASS** locally across normal, spoofed `X-Forwarded-For`, spoofed `X-Real-IP`, spoofed `Forwarded`, multiple `X-Forwarded-For` header lines, malformed headers, and rate-limit enforcement tests.
- **Scan-history retention policy (`SEC-017`):** Retained as **manual deletion only**; no automatic expiry added.


---

## Reconciliation addendum — 2026-12-24 (PR #41 production deployment)

This addendum supersedes any earlier "current" or "not yet deployed" statements above. Earlier dated entries remain as historical audit snapshots and must not be read as the present production state.

- **Current production commit:** `78fc65b2ad882a17c148853e3871024f5e13801b`, merged by PR #41 and deployed to Vercel production deployment `dpl_G4nnqeZ36P798XPe4DahhLFxp7Ek` (state `READY`).
- **Current GitHub CI:** run #51562523267 on the current `main` commit completed successfully. All workflow steps passed, including dependency installation, high/critical dependency audit, automated tests, TypeScript check, production build, and production-server smoke test.
- **Current production smoke workflow:** run #51562523291 completed successfully on the same commit.
- **Security remediation merged by PR #41:** SEC-021 through SEC-026, BUG-007, and CSP Report-Only rollout are merged. The earlier statements that BUG-007 was not deployed and that CSP was unconfigured are historical and superseded.
- **CSP status:** `Content-Security-Policy-Report-Only` is configured; enforcing `Content-Security-Policy` is not yet enabled. Review browser violation reports and inline theme initialization compatibility before enforcement. Report-only mode does not block resources.
- **Automated test evidence:** the PR #41 branch reports 361/361 tests passing across 16 specifications, plus 4/4 standalone defang tests. Current main CI run #51562523267 is green. Do not infer an exact current-main test count from the workflow conclusion alone; consult the run log for its printed summary.
- **Proxy validation:** all six local spoofed-header scenarios pass according to the PR #41 audit record. Production effective-client-IP verification remains INCONCLUSIVE because the production response does not expose the effective IP and no suitable ingress-level evidence was available.
- **Microlink:** local mock-server and redirect-inspector SSRF tests pass. Live vendor-side redirect-to-private-address validation remains BLOCKED / INCONCLUSIVE due to the previously exhausted vendor quota. No quota bypass or out-of-scope probing was performed.
- **Threat-intelligence configuration:** production environment metadata lists `URLHAUS_API_KEY` and `GOOGLE_SAFE_BROWSING_API_KEY`; PhishTank keyless mode is supported and does not require `PHISHTANK_API_KEY`. Secret values were not accessed.
- **Rate limiting:** the Vercel edge rule remains configured at 180 requests per 60 seconds per IP for `/api`. Upstash shared Redis variables are absent; the application uses its bounded per-process fallback in addition to the edge rule.
- **Scan history:** owner decision remains manual deletion only; no automatic expiry is configured.

### Current readiness conclusion

The code remediation is merged and production-deployed; current main CI and production smoke workflows pass. The application is operational. The security audit is **not fully independently verified**: live Microlink SSRF behavior and production effective-client-IP handling remain inconclusive. CSP is report-only, not enforcing. These limitations are explicit and must not be described as completed security certification.


---

## Three-task security finalization — 2026-12-24 (`security/proxy-csp-redis-finalization`)

Scope strictly limited to: (1) effective-client-IP verification, (2) CSP enforcement, and (3) Upstash Redis shared rate limiting.

### 1. Effective-client-IP verification (`SEC-003`)
- **Hardening added (`src/server/safeBrowsing.ts`):** Extracted and exported `canonicalizeClientIp()` to normalize dotted (`::ffff:198.51.100.42`), expanded (`0:0:0:0:0:ffff:198.51.100.42`), and hex (`::ffff:c633:642a`, `0::FFFF:C633:642A`) IPv4-mapped IPv6 addresses, bracketed literals, zone IDs, and empty values (`unknown`).
- **Local automated tests (`src/server.test.ts`) — PASS:** Normal request, spoofed `X-Forwarded-For`, spoofed `X-Real-IP`, spoofed `Forwarded`, multiple `X-Forwarded-For` values/header lines, malformed forwarding headers, missing forwarded headers, IPv4-mapped IPv6 canonicalization, invalid `TRUST_PROXY` configs (`-1`, `1.5`, `NaN`, `Infinity`, `''`, whitespace, case-insensitivity), and rate-limit enforcement under `TRUST_PROXY=1`.
- **Trusted proxy assumption:** Production sets `TRUST_PROXY=1` matching Vercel's single edge proxy hop. Vercel documents overwriting client-supplied `X-Forwarded-For`. No diagnostic endpoint exposing client IPs was added, and `TRUST_PROXY` was not changed.
- **Production ingress verification:** **INCONCLUSIVE** — HTTP responses intentionally omit resolved client IP, and Vercel Hobby 30-minute runtime logs returned no entries. Local tests cannot substitute for direct production ingress observation.

### 2. Content Security Policy (CSP) enforcement (`SEC-016`)
- **Updated policy (`vercel.json` and `src/server/app.ts`):**
  `default-src 'self'; script-src 'self' 'sha256-EkzpyoHFjR9PbR01bwhWTLbVCbvGdvAnzhZZuBTKsLM='; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'`
- **Inline script authorization:** Computed exact LF-normalized SHA-256 hash (`sha256-EkzpyoHFjR9PbR01bwhWTLbVCbvGdvAnzhZZuBTKsLM=`) matching both `index.html` and live production HTML (`https://fraud-link-detector-phi.vercel.app/`). No `'unsafe-inline'`, no `'unsafe-eval'`, and no wildcards in `script-src`. Verified production HTML does **not** include `vercel.live` (only Vercel preview deployments inject the feedback script).
- **Drift guard (`src/server/vercelApi.test.ts`):** Automated test recomputes the SHA-256 hash of the inline script in `index.html` and asserts `script-src` includes it and forbids `'unsafe-inline'` and `'unsafe-eval'`.
- **Real headless Chrome verification (CDP, production `npm run build` + `NODE_ENV=production`):**
  - Stage 1 (`Content-Security-Policy-Report-Only`): **PASS** — 0 CSP violations, 0 console errors, 0 exceptions, 0 network failures; all 4 fonts loaded (`Schibsted Grotesk`, `Recursive`, `Source Code Pro`, `Material Symbols Outlined`); dark→light theme toggle persisted across reload via the hashed inline script; `/api/health`, `/manifest.json`, `/icon.svg`, and `POST /api/threat-check` returned HTTP 200.
  - Stage 2 (enforcing `Content-Security-Policy`): **PASS** — identical results: 0 CSP violations, 0 console errors, 0 exceptions, 0 network failures; all 4 fonts loaded; theme toggle + reload persistence worked; API calls returned HTTP 200; all other security headers preserved.
- **Status:** Promoted to enforcing `Content-Security-Policy` on branch `security/proxy-csp-redis-finalization` (not yet deployed to production until PR merge). Note: `style-src` retains `'unsafe-inline'` for React inline style attributes.

### 3. Upstash Redis shared rate limiting (`SEC-002`)
- **Hardening added (`src/server/safeBrowsing.ts`):** Trimmed `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN`, enforced integer `count >= 1` and finite `ttl` on Redis Lua responses, and reused `canonicalizeClientIp()` prior to SHA-256 hashing. Preserved atomic `INCR`/`PEXPIRE` Lua script, 2,000 ms timeout, HTTPS-only URL requirement, `Retry-After` header on HTTP 429, fail-closed HTTP 503 on partial/invalid/unavailable/timeout/malformed Redis responses, and bounded per-process fallback when both variables are absent.
- **Automated test matrix (`src/server.test.ts`) — PASS:** Both vars configured, both absent (bounded fallback), URL-only (`503`), token-only (`503`), non-HTTPS URL (`503`), Redis exceeded (`429` + `Retry-After`), SHA-256 hashed IP key (raw IP absent), `PEXPIRE` window expiry, Redis HTTP 500 (`503`), timeout (`503`), malformed payloads (`503`), no credential leak, and shared counter across two independent limiter instances.
- **Live Upstash status:** **BLOCKED** — `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are absent from the Vercel Production environment inventory. Production remains protected by Vercel's edge rule (`180 req/60s/IP` on `/api`) plus bounded per-process fallback. No fake credentials were created.
- **Setup steps (when ready to enable):**
  1. Sign in to Upstash Console → **Create Database** (Redis, regional close to `iad1`).
  2. Copy the **HTTPS REST URL** and **REST Token** from the database details page (do **not** commit it to Git or share it publicly).
  3. In Vercel Dashboard → **Project Settings → Environment Variables**, add both `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` as **Sensitive** targeting **Production** (add both together—setting only one triggers fail-closed HTTP `503`).
  4. Redeploy Production and verify a single API request returns HTTP `200` (and confirm `429` behavior in a controlled staging check).

### 4. Local test environment note (2026-12-24)
- On the local Windows host, ISP DNS64/NAT64 returned `64:ff9b::/96` for external RDAP domains (`rdap.verisign.com`), so the SSRF guard correctly blocked those lookups, producing 16 environment-specific RDAP test failures (`348/364` passed locally; all new IP, CSP, and Redis tests passed). `npm ci`, `npm run lint` (`tsc --noEmit`), `npm audit --audit-level=high` (`0` vulnerabilities), and `npm run build` all exited `0`. GitHub Actions CI (`ubuntu-latest`) is authoritative for full non-NAT64 execution.


---

## Production verification addendum — 2026-12-24 (post-PR #43)

This addendum supersedes the earlier production status statements for SEC-002 and SEC-003 above. Historical observations remain in place as dated audit snapshots.

### SEC-002 — Upstash Redis shared rate limiting: VERIFIED
- **Production deployment:** Vercel deployment sourced from main commit d6c011d0a0493007784304e86dddcdac0e81f490 is READY and serves the production alias.
- **Environment configuration:** Both UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are present as Sensitive variables targeting Production. Secret values were not decrypted or exposed.
- **Database health:** The configured Upstash Redis database returned PONG.
- **Controlled production threshold test:** 61 invalid-body POST /api/threat-check requests were sent from an isolated test environment. Requests 1–60 returned HTTP 400 (request validation), and request 61 returned HTTP 429. The matching SHA-256-derived Redis counter was 61 with an active expiry. Vercel's corresponding request detail showed an outbound Upstash REST invocation for the 429 request.
- **Result:** Production shared Redis rate limiting is enabled and the configured threshold is enforced. The probe intentionally used invalid request bodies and did not initiate URL scanning or threat-intelligence provider calls.

### SEC-003 — Production effective-client-IP and spoofed-forwarding-header test: PASS
- **Production configuration:** Vercel environment inventory confirms TRUST_PROXY=1 for Production and Preview. The application configures Express to trust exactly one proxy hop and derives the limiter identity from canonicalized req.ip; the Redis key contains only the SHA-256 digest.
- **Platform behavior:** Vercel's [official request-header documentation](https://vercel.com/docs/headers/request-headers) states that it overwrites incoming client-supplied X-Forwarded-For and does not forward externally supplied values, specifically to prevent IP spoofing. It also documents x-real-ip as equivalent to x-forwarded-for.
- **Controlled live probe:** From an isolated Vercel Sandbox egress address, four invalid-body production POST /api/threat-check requests were sent: two with forged X-Forwarded-For, X-Real-IP, and Forwarded values set to documentation IP 203.0.113.41, and two with all three set to 203.0.113.42. All four returned HTTP 400 as expected.
- **Redis correlation:** The SHA-256-derived production limiter key for the sandbox-reported public egress IP contained counter 4 with an active TTL. Redis lookups for the two forged IP identities returned no key. No raw client IP was written to Redis; no diagnostic endpoint or application logging was added.
- **Interpretation:** All four requests shared the real egress-IP rate-limit identity despite rotating the three client-supplied forwarding headers. Together with the production TRUST_PROXY=1 configuration, Vercel's documented header overwrite behavior, and the passing local proxy tests, this is sufficient evidence that the production limiter did not accept the forged forwarding values in this controlled test.
- **Limits:** This is a controlled verification of the tested Vercel ingress path and configuration, not a guarantee against a future proxy-chain or platform configuration change. Re-run if the ingress topology or TRUST_PROXY setting changes.

### Validation and change boundary
- GitHub Actions CI run #261 for commit d6c011d: **success**.
- Production Smoke Tests run #53 for the same commit: **success**.
- The production probe changed only rate-limit counters that expire normally. No source code, environment variables, secrets, Firewall rules, CSP, threat-intelligence configuration, SSRF protections, or UI were changed.
- The temporary Vercel Sandbox was stopped after the test.
- **SEC-002 and SEC-003 are closed as verified for the current production deployment.** This does not certify unrelated security boundaries such as Microlink's provider-side SSRF behavior.


## Authoritative production recheck — 2026-12-24 (post-PR #46)

This section supersedes conflicting earlier dated snapshots for current status. See [Production Security Recheck](PRODUCTION-SECURITY-STATUS-2026-12-24.md) for evidence and completion criteria.

- **Upstash shared Redis (SEC-002): VERIFIED** — both Sensitive Production variables are present; Redis PING returned PONG; a controlled 61-request validation-only test produced HTTP 429 on request 61 with an expiring SHA-256-derived shared counter.
- **Effective client IP (SEC-003): PASS for tested production ingress** — spoofed forwarding headers did not create distinct limiter identities; `TRUST_PROXY=1` is configured for the single Vercel proxy hop. Revalidate after any topology change.
- **CSP (SEC-016): ENFORCING IN PRODUCTION** — live responses include the enforcing policy with the exact inline theme script hash. Earlier report-only statements are historical.
- **Production health and discovery:** live `/api/health` and `/api/` returned HTTP 200; homepage returned HTTP 200 and standard security headers were present.
- **Latest CI repair:** PR #46 aligned the development-only `@types/react` declaration with the committed lockfile after CI failed `npm ci`. PR CI passed install, audit, automated tests, type-check, build, and smoke test. Post-merge CI and deployment verification are tracked separately.
- **Microlink (SEC-001): INCONCLUSIVE** — vendor authorized limited testing, but the controlled redirect tests received HTTP 429 `ERATE`; a follow-up allowance/sandbox request has no reply as of this recheck. Do not bypass quota or claim a provider-side SSRF pass.
- **Vercel managed firewall categories (SEC-010): OWNER REVIEW REQUIRED** — GEN, RCE, SQLi, and XSS are enabled in log mode; the API rate-limit rule remains active and denies above 180 requests per client IP per 60 seconds. No managed-rule enforcement change was made.
- **Residual URL redaction (SEC-004):** existing defenses cover known sensitive patterns and opaque token-like values, but arbitrary short secrets in unknown formats cannot be guaranteed detectable.
- **Provider credentials:** environment-variable presence alone does not establish that a provider key is valid. Unconfigured/unavailable threat-intelligence providers must not be reported as clean.

No changes to CSP, threat-intelligence provider configuration, SSRF protections, application UI, or Firewall enforcement were made during this recheck.
