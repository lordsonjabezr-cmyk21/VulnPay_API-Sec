# API9 Solution — Improper Inventory Management

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. `GET /api/v0/users` (no `Authorization` header)
2. `GET /api/beta/transactions` (no `Authorization` header)
3. `GET /api/staging/config` (no `Authorization` header)

## 2. Expected vulnerable behavior
- `/api/v0/users` exposes all user accounts including plaintext `password` and `FLAG{api9_legacy_inventory}`.
- `/api/beta/transactions` exposes all wallet transactions unauthenticated.
- `/api/staging/config` exposes `test_credentials` and `FLAG{api9_staging_config}`.

## 3. Root cause
Legacy, beta, and staging routes remain mounted without authentication or modern response DTO filtering.

## 4. Patched approach
Decommission legacy/beta/staging routes (`404 Not Found` in `LAB_MODE=fixed`) and enforce automated inventory regression checks in CI.

## 5. Retest
Restart with `LAB_MODE=fixed` and confirm `404 Not Found` on `/api/v0/users`, `/api/beta/transactions`, and `/api/staging/config`.
