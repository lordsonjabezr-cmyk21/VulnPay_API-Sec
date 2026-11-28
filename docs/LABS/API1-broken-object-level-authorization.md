# API1 — Broken Object Level Authorization (BOLA)

## Concept
1. APIs frequently expose endpoints that accept object identifiers such as order, wallet, or ticket IDs.
2. Verifying a valid JWT only proves who the caller is, not which records they are permitted to touch.
3. Without server-side ownership checks on every query and mutation, any user can enumerate foreign IDs.
4. Both read operations (data leakage) and write operations (tampering) are vulnerable if authorization is omitted.
5. Every object handler must bind the requested resource to `current_user.id` or an explicit admin role.

## Vulnerable endpoints
- `GET /api/v1/orders/{order_id}`
- `GET /api/v1/wallets/{wallet_id}/transactions`
- `PUT /api/v1/tickets/{tid}`

## Exercise objective (no spoilers)
Retrieve or modify an order, wallet ledger, or support ticket owned by another seeded user (`bob` or `charlie`) while authenticated as `alice`.

## Tools
Postman, curl, or Burp Repeater; compare `alice` and `bob` bearer tokens.

## Expected evidence
Foreign `user_id`, order `private_note`, foreign transaction history, or unauthorized support ticket `internal_note` exposure/modification.

## Fix-it challenge
Enforce `resource.user_id == user.id or user.is_admin` on every query and mutation, and add cross-user regression tests.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
