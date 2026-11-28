# API10 — Unsafe Consumption of APIs

## Concept
1. Applications often trust data from third-party/partner APIs more than direct user input, creating a blind spot.
2. Unvalidated upstream payloads can inject unexpected strings, malformed numbers, or out-of-bounds values into downstream logic.
3. Worse, delegating trust decisions (such as `is_verified` or `amount`) to client-forwarded partner payloads enables financial fraud.
4. Upstream responses must undergo strict schema, type, and numeric range validation before use.
5. Verification and settlement decisions must be queried directly from authoritative partner endpoints and protected by idempotency.

## Vulnerable endpoints
- `GET /api/v1/partner/rates`
- `POST /api/v1/partner/verify-credit`

## Exercise objective (no spoilers)
Inspect how partner exchange-rate payloads are forwarded and test whether `/api/v1/partner/verify-credit` trusts caller-supplied verification claims.

## Tools
Postman, curl; inspect `partner:9000/rates` and `/verify/{reference}`.

## Expected evidence
Unvalidated partner `admin_note` surfaced by `/api/v1/partner/rates`, or wallet credit granted solely from client-supplied `is_verified: true`.

## Fix-it challenge
Validate numeric partner rate bounds, strip untrusted metadata, query authoritative `/verify/{reference}`, and enforce reference idempotency.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
