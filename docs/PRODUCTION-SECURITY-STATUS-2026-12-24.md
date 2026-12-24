# Fraud Link Detector — Production Security Recheck

**Rechecked:** 2026-12-24  
**Repository:** https://github.com/aditya77288-web/fraud-link-detector  
**Production:** https://fraud-link-detector-phi.vercel.app/

## Executive result

The production application is operational and its primary controls have direct evidence. This is not an independent security certification. Microlink provider-side redirect behavior remains inconclusive; Vercel managed-rule enforcement is constrained by the project's current plan; URL redaction retains a documented residual limitation.

## Current deployment and application

- Latest source change: `039e4cbc28d49f58f5694330941a495f3040af77` — PR #47, production-security status reconciliation.
- Latest production deployment: `dpl_4TUCDchE5CUiNZs7kwd232y5SC4w`, state `READY`, serving the `main` commit above.
- Post-merge CI run `51591554878` and Production Smoke Tests run `51591554970` both completed successfully.
- A fresh runtime-log check over the latest 30-minute window returned no entries; this is not a guarantee that no errors occurred outside that window.
- Live homepage, `/api/health`, and `/api/` returned HTTP 200.
- The API discovery route listed health, threat-check, threat-intel, recon, redirect-chain, and screenshot endpoints.

## Verified controls

### Upstash shared rate limiting

- Both `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are present as Sensitive Production environment variables. Secret values were not read or exposed.
- The configured Redis database returned PONG.
- A controlled production test issued 61 invalid-body POST requests to `/api/threat-check`: the first 60 returned HTTP 400 from validation and request 61 returned HTTP 429.
- The corresponding SHA-256-derived Redis counter reached 61 and had an active expiry. Vercel request detail showed an outbound Upstash REST call for the rate-limited request.
- This verifies the production shared-counter path and threshold behavior; it is not a high-concurrency multi-region stress test.

### Effective client IP and proxy trust

- `TRUST_PROXY=1` is configured for Production and Preview.
- Express trusts one Vercel proxy hop and the limiter hashes the canonicalized `req.ip`.
- A controlled production probe rotated spoofed `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` values; all test requests shared the real test-client limiter identity and forged identities did not create separate counters.
- This supports the tested ingress path and current topology; revalidate if the proxy chain or deployment topology changes.

### CSP and response headers

- Live production responses carry enforcing `Content-Security-Policy`, including the SHA-256 authorization for the inline theme initialization script.
- HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` were present on live homepage/API responses.

### CI and production smoke

- The latest `main` CI failure was caused by `package.json` requesting `@types/react ^19.3.4` while `package-lock.json` still declared `^19.3.0` and resolved 19.3.3.
- PR #46 aligned the development dependency range with the committed lockfile. Its CI run passed install, dependency audit, automated tests, type-check, build, and smoke test before merge.
- Post-merge CI and production smoke for commit `6282cc6` must also be confirmed before closing this follow-up.

## Outstanding and qualified items

### SEC-001 — Microlink provider-side SSRF behavior

- Microlink's initial reply authorized the limited test ("Please do it and tell us").
- Controlled redirect attempts toward loopback, private IPv4, and link-local test destinations were blocked from producing a result by Microlink HTTP 429 `ERATE` daily quota.
- A follow-up requested a small test allowance/reset or approved sandbox procedure. No response to that specific quota follow-up was present at the latest mailbox check.
- Per the current task scope, no further Microlink-dependent testing or vendor follow-up is being performed in this completion pass. Do not bypass quotas or probe beyond the authorized scope. The vendor-side redirect-to-private behavior remains **INCONCLUSIVE**, not PASS.

### SEC-010 — Vercel managed attack categories

- Active configuration: Firewall enabled; API rate-limit rule denies above 180 requests per client IP per 60 seconds.
- GEN, RCE, SQLi, and XSS managed categories are enabled in `log` mode. Other listed categories are inactive.
- An attempted least-scope update to enable `deny` for RCE, SQLi, and XSS was rejected by Vercel with HTTP 402: the OWASP Core Ruleset must be enabled to modify CRS rules. The API supplied a user-action-required billing/plan remediation; no bypass or alternative-team mutation was attempted.
- Current firewall state is therefore unchanged: firewall enabled, API rate limit active, managed categories log-only. To change managed enforcement, the project owner must resolve the Vercel plan/OWASP Core Ruleset requirement and then review false-positive impact before rollout.

### SEC-004 — URL redaction residual limitation

- Existing hardening covers known sensitive parameter names, long opaque token-like values, fragments, userinfo, path segments, and malformed-URL fallback cases.
- Arbitrary short secrets in unknown formats may not be reliably identifiable. This remains a residual limitation, not a claim that every secret format is redacted.

### Threat-intelligence provider configuration

- URLhaus production configuration and PhishTank keyless lookup support are recorded in the latest post-PR #41 production addendum. PhishTank's individual Check URL API may operate without an application key but is subject to stricter rate limits.
- Presence of `GOOGLE_SAFE_BROWSING_API_KEY` in Vercel metadata does not prove the secret is valid. A controlled successful provider response is needed to verify it.
- Unconfigured or unavailable provider responses must never be described as clean.

## Change boundary

No changes were made to CSP policy, threat-intelligence providers, SSRF protections, application UI, or Vercel Firewall enforcement as part of this recheck. The CI fix changed only the development dependency declaration to match the existing lockfile.

## Completion criteria

1. Post-merge GitHub CI succeeds on the merged commit. **Complete:** run `51591554878` passed.
2. The latest Vercel production deployment reaches READY and the production smoke workflow succeeds. **Complete:** deployment `dpl_4TUCDchE5CUiNZs7kwd232y5SC4w` is READY; run `51591554970` passed.
3. Microlink provides a renewed quota/sandbox response and the authorized limited test yields observable results; otherwise keep SEC-001 explicitly inconclusive. **External dependency; intentionally left pending.**
4. Vercel managed-rule enforcement requires enabling the OWASP Core Ruleset under the applicable Vercel plan and then an owner-approved rollout. **Blocked by Vercel HTTP 402 plan requirement; no firewall policy change was applied.**
5. Any future security claims remain limited to the tests and evidence actually obtained.


## Final operational recheck — 2026-12-24 (PR #47)

- Main commit: `039e4cbc28d49f58f5694330941a495f3040af77`. PR #47 merged successfully; no open repository issues were returned by the connected GitHub issue search.
- Latest production deployment `dpl_4TUCDchE5CUiNZs7kwd232y5SC4w` is READY. CI run `51591554878` and production smoke run `51591554970` both passed.
- Active Vercel firewall was re-read: firewall enabled; `/api` rate limit denies above 180 requests per IP per 60 seconds; GEN/RCE/SQLi/XSS are active in log mode; other listed CRS categories are inactive.
- Vercel rejected a narrowly scoped attempt to move RCE/SQLi/XSS to deny with HTTP 402 because the OWASP Core Ruleset must be enabled. No change was made. This is a platform/plan prerequisite, not a code defect.
- Runtime logs for the latest 30 minutes returned no records, including no error/fatal records. Absence of retained logs is not proof of zero production errors.
- Microlink remains the only external-provider-dependent test intentionally deferred in this work pass; its redirect-to-private SSRF behavior remains inconclusive because the controlled attempts encountered the provider daily quota.
- Residual limitations remain: arbitrary short unknown-format secrets may evade local URL redaction; Google Safe Browsing key presence does not prove credential validity; no independent penetration test or certification is claimed.

