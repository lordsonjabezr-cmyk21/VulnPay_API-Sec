# API4 — Unrestricted Resource Consumption

## Concept
1. APIs require strict quotas on payload sizes, pagination limits, CPU-intensive queries, and third-party triggers.
2. Unbounded `limit` parameters let attackers dump entire datasets in one request, straining memory and bandwidth.
3. Uncapped file uploads and unconstrained regex matching on large row sets create denial-of-service vectors.
4. Missing rate limits on endpoints like `send-otp` allow automated messaging abuse and financial cost amplification.
5. Enforce server-side bounds, body size caps, per-user throttling, and safe non-regex filtering.

## Vulnerable endpoints
- `GET /api/v1/products?limit=`
- `POST /api/v1/auth/send-otp`
- `POST /api/v1/files/upload`
- `GET /api/v1/reports/export`

## Exercise objective (no spoilers)
Measure pagination bounds, OTP counter growth, upload size enforcement, and report export row/pattern limits.

## Tools
curl, Postman, local timing.

## Expected evidence
Full 120-item catalog returned when `limit=5000`, unbounded OTP counter increments, accepted oversized uploads, or large report scans (`rows > 500`).

## Fix-it challenge
Reject `limit > 100` and `rows > 500`, enforce a 2 MiB upload cap (`413`), rate-limit OTP sends (`429`), and avoid user-controlled regex.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
