# API3 — Broken Object Property Level Authorization (BOPLA)

## Concept
1. BOPLA combines Excessive Data Exposure (reading sensitive fields) and Mass Assignment (writing restricted fields).
2. Returning raw ORM models leaks internal attributes such as password hashes, flags, balances, or staff notes.
3. Binding raw JSON request dictionaries directly onto database models lets callers overwrite `role`, `is_admin`, or `balance`.
4. Even when a user is authorized to read or edit an object, not every property on that object is safe to expose or mutate.
5. Use explicit output DTOs and strict input schemas (`extra="forbid"`) to control property-level access.

## Vulnerable endpoints
- `GET /api/v1/users/{uid}`
- `PUT /api/v1/users/me`
- `PATCH /api/v1/users/{uid}`

## Exercise objective (no spoilers)
Inspect full user response payloads for sensitive attributes and test submitting privileged properties when updating your profile.

## Tools
Postman, curl, or Burp Repeater.

## Expected evidence
Leaked `password_hash`, `internal_notes`, or `flag` fields on read, or privilege/balance elevation on `PUT /api/v1/users/me`.

## Fix-it challenge
Return strict public DTOs (`id`, `username`, `is_premium`) and reject unexpected properties with `422 Unprocessable Entity`.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
