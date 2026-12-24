# Fraud Link Detector — Production Security Recheck

**Rechecked:** 2026-12-24  
**Repository:** https://github.com/aditya77288-web/fraud-link-detector  
**Production:** https://fraud-link-detector-phi.vercel.app/

## Executive result

The production application is operational and its primary controls have direct evidence. This is not an independent security certification. One external provider behavior remains inconclusive, the Vercel managed-rule enforcement policy remains an owner decision, and URL redaction retains a documented residual limitation.

## Current deployment and application

- Production deployment serving the public alias was verified READY before the latest dependency-only merge.
- Latest source change: `6282cc6b53c66e6e6785be52a2f859d2775114cf` — PR #46, CI lockfile consistency fix.
- The production deployment for that merge was observed BUILDING during this recheck; verify READY and smoke tests before declaring deployment complete.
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

- Microlink replied to the initial disclosure request with permission to proceed.
- Controlled redirect attempts toward loopback, private IPv4, and link-local test destinations were blocked from producing a result by Microlink HTTP 429 `ERATE` daily quota.
- A follow-up requested a small test allowance or approved sandbox procedure. No response to that follow-up was present at recheck time.
- Do not bypass quotas or probe beyond the authorized scope. The vendor-side redirect-to-private behavior remains **INCONCLUSIVE**, not PASS.

### SEC-010 — Vercel managed attack categories

- Active configuration: Firewall enabled; API rate-limit rule denies above 180 requests per client IP per 60 seconds.
- GEN, RCE, SQLi, and XSS managed categories are enabled in `log` mode. Other listed categories are inactive.
- Log mode records matching requests but does not block them. Whether to use challenge/deny requires owner review of false positives and an explicit enforcement decision. No firewall policy was changed during this recheck.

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

1. Post-merge GitHub CI succeeds on the merged commit.
2. The latest Vercel production deployment reaches READY and the production smoke workflow succeeds.
3. Microlink provides a renewed quota/sandbox response and the authorized limited test yields observable results; otherwise keep SEC-001 explicitly inconclusive.
4. Owner reviews the Vercel managed-rule log evidence and decides whether selected categories should remain log-only or move to challenge/deny.
5. Any future security claims remain limited to the tests and evidence actually obtained.
