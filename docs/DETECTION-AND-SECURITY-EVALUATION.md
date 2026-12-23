# Detection Evaluation & Security Verification Record

**Date:** 2026-12-23
**Status:** Current `main` commit `70460de8b7131e8d7d7063901155c61a27aee365` is deployed to Vercel production and reports READY. GitHub Actions CI #241 passed with 344 tests and zero failures. Production Smoke Tests #41 passed. The production homepage and health endpoint returned HTTP 200 in the owner-reported live verification. No repository changes were made during that verification.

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
- **Still pending in live deployment:** Per `ISSUES.md`, the linked Vercel project has `TRUST_PROXY=1`. Confirming live production/staging header overwriting still requires sending an authorized request with a spoofed `X-Forwarded-For` header to the deployed staging/preview environment and confirming Vercel overwrites/appends as expected.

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
- **Recommended product decision (not silently changed):** Retain manual Clear History as default for single-user devices, and consider adding an optional **30-day automatic TTL expiry** (evicting entries where `Date.now() - item.timestamp > 30 * 86400 * 1000` inside `loadScanHistory()` and documenting it in the UI) — or a **7-day default** if the app targets shared/kiosk environments. Requires explicit owner confirmation before changing retention behavior.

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
