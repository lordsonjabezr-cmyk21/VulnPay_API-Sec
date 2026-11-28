# API5 — Broken Function Level Authorization (BFLA)

## Concept
1. Function-level authorization governs who may invoke administrative or privileged operations.
2. Hiding admin paths in UI clients does not protect API endpoints that fail to enforce role checks server-side.
3. Method tampering occurs when `GET` is protected or restricted, but `PATCH` or `DELETE` on the same path skips checks.
4. Every privileged route and HTTP method must invoke a centralized, deny-by-default authorization dependency.
5. Test every endpoint across regular user, premium user, and admin tokens using an authorization matrix.

## Vulnerable endpoints
- `GET /api/v1/admin/users`
- `DELETE /api/v1/admin/users/{uid}`
- `POST /api/v1/admin/refunds`
- `PATCH /api/v1/users/{uid}`
- `DELETE /api/v1/users/{uid}`

## Exercise objective (no spoilers)
Compare regular user (`alice`) vs `admin` responses across administrative routes and alternative HTTP methods on `/api/v1/users/{uid}`.

## Tools
Postman, curl, and an authorization matrix worksheet.

## Expected evidence
Regular user `alice` listing all accounts, deleting users, modifying another user via `PATCH`, or approving refunds.

## Fix-it challenge
Centralize `require_admin` / ownership checks across all admin routes and user mutation methods, returning `403 Forbidden` for unauthorized roles.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
