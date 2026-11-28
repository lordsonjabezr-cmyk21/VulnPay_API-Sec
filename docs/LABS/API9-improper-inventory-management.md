# API9 — Improper Inventory Management

## Concept
1. Organizations often leave older API versions (`/api/v0`), beta endpoints, or staging routes live alongside production `/api/v1`.
2. Retired or undocumented endpoints frequently lack authentication, rate limits, and modern output filtering.
3. Attackers discover shadow APIs by inspecting legacy Swagger files, client code, or lightweight path enumeration.
4. Staging configurations left reachable often leak test credentials or internal environment assumptions.
5. Maintain an accurate API inventory, decommission deprecated versions, and apply uniform security policies across all routes.

## Vulnerable endpoints
- `GET /api/v0/users`
- `GET /api/beta/transactions`
- `GET /api/staging/config`

## Exercise objective (no spoilers)
Discover undocumented versioned/staging endpoints referenced by `/swagger.json` or common prefixes and compare their controls against `/api/v1`.

## Tools
curl, Postman, or `ffuf` with a small local wordlist against `127.0.0.1:8000`.

## Expected evidence
Unauthenticated user list with plaintext passwords (`/api/v0/users`), unauthenticated transaction ledger (`/api/beta/transactions`), or staging credentials (`/api/staging/config`).

## Fix-it challenge
Retire legacy/beta/staging routes (`404 Not Found`) and verify route inventory automatically in CI tests.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
