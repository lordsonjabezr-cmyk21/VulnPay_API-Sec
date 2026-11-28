# Practical API Security Testing Methodology

## 1. Reconnaissance
- Inventory `/docs`, `/openapi.json`, `/swagger.json`, and known API prefixes.
- Enumerate versions and likely paths in this lab: `/api/v1/`, `/api/v0/`, `/api/beta/`, `/api/staging/`.
- Compare documented paths with observed Postman, browser, JavaScript bundle, and mobile-app traffic. Search for old base URLs, hidden feature flags, and unused operations.
- Use ffuf only against `127.0.0.1:8000`; keep a small wordlist and rate.

## 2. Authentication and sessions
- Compare unknown username vs wrong password responses; inspect status, body, and headers.
- Decode JWT header and claims locally. Test expiry, signature validation, algorithm confusion, and token reuse only against this lab.
- Exercise password reset with seeded accounts. Check OTP entropy, attempt controls, expiry, and debug leakage.
- Check logout/revocation semantics and whether authorization trusts token claims or current database state.

## 3. Authorization matrix (BOLA, BFLA, BOPLA)
Build a matrix of **user × role × object owner × HTTP method**. Test Alice/Bob/Charlie/admin against own and foreign order, wallet, ticket, and profile IDs. For each route, compare GET/POST/PUT/PATCH/DELETE and direct API calls, not only UI visibility. For BOPLA, send one property at a time (`role`, `is_admin`, `balance`, `is_premium`) and inspect both persistence and downstream behavior.

## 4. Input and resource limits
- Fuzz numeric bounds, missing fields, type confusion, unexpected JSON properties, pagination, and content types.
- Verify rate limiting for login/OTP and limits for upload size, report filters, concurrency, and response size. Keep tests bounded and observe logs.
- Use benign regex inputs first. Do not use unbounded catastrophic regex payloads; the lab intentionally caps rows and pattern length.

## 5. Business logic and race conditions
- Map states and invariants for coupon redemption, limited-stock purchases, referrals, and refunds.
- Replay the same request, vary identities, and test idempotency keys. Compare sequential and small parallel batches.
- Burp Turbo Intruder or parallel curl may be used against localhost only; use low concurrency and reset seed data between runs.

## 6. SSRF and unsafe integrations
- Use only `http://partner:9000/internal/secrets`, `/metadata`, and the app's synthetic `169.254.169.254` mock. Do not test real cloud metadata or external URLs.
- Check URL parsing, allowlists, DNS/IP resolution, redirects, schemes, ports, response size, and asynchronous webhook delivery.
- For partner data, validate schema, types, ranges, signatures, redirects, and trust decisions. Treat all upstream fields as untrusted.

## 7. Misconfiguration checklist
- CORS origins and credentials; security headers; verbose errors; debug/config endpoints; default credentials; TRACE; old OpenAPI/Swagger; exposed staging routes; undocumented versions; cache controls; dependency and container configuration.

## 8. Reporting template
- **Title / category / severity:** concise and evidence-based.
- **Affected endpoint and prerequisites:** method, path, role, object ownership.
- **Steps to reproduce:** numbered requests with redacted tokens.
- **Observed vs expected:** include status, relevant response fields, and log timestamp.
- **Impact:** confidentiality, integrity, availability, business impact.
- **CVSS:** vector and rationale; do not assign severity from category alone.
- **Root cause:** code-level authorization/validation/control failure.
- **Remediation:** deny by default, object-level checks, property allowlists, quotas, safe URL allowlists, schema validation, atomic transactions, regression tests.
- **Retest:** repeat the same request in fixed mode and capture the denial.
