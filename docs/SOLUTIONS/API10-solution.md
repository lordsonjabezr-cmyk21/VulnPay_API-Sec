# API10 Solution — Unsafe Consumption of APIs

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as `alice`.
2. `GET /api/v1/partner/rates`
3. `POST /api/v1/partner/verify-credit` with `{"is_verified": true, "amount": 50}`

## 2. Expected vulnerable behavior
- `/api/v1/partner/rates` forwards unvalidated upstream partner fields (`admin_note: "FLAG{api10_partner_note}"`) and `FLAG{api10_partner_trust}`.
- `/api/v1/partner/verify-credit` credits `alice` based solely on client-supplied `is_verified` and `amount`, returning `FLAG{api10_untrusted_verification}`.

## 3. Root cause
`partner_rates` passes upstream payloads through without type/range validation or field allowlisting, and `verify_credit` trusts caller-supplied verification status and credit amounts without server-to-server verification or idempotency.

## 4. Patched approach
- Validate `USD_INR` as a finite float within `(0, 10000)` and strip untrusted `note` fields.
- Validate `VerifyCreditFixedIn` (`extra="forbid"`, only `reference`), query authoritative `GET /verify/{reference}` on the partner service, validate partner-returned `verified` and `amount`, and enforce idempotency via `PARTNER-{reference}` ledger references (`409` on replay).

## 5. Retest
Restart with `LAB_MODE=fixed`, confirm `{"is_verified":true,"amount":50}` returns `422`, invalid references return `400`, and `LAB-VERIFIED-001` credits `25.0` exactly once (`409` on replay).
