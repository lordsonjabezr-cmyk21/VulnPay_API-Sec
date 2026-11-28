# API8 — Security Misconfiguration

## Concept
1. Security misconfiguration exposes sensitive runtime internals through permissive defaults, debug routes, or verbose errors.
2. Wildcard CORS (`*`) combined with `allow_credentials=True` weakens cross-origin isolation.
3. Exposed diagnostic routes (`/debug/env`, `/actuator`), legacy specs (`/swagger.json`), and `HTTP TRACE` reveal secrets and attack surface.
4. Missing security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`) degrade browser defense-in-depth.
5. Harden defaults, strip stack traces from 500 responses, restrict CORS, and disable debug/diagnostic routes in production.

## Vulnerable endpoints
- `GET /debug/env`
- `GET /actuator`
- `GET /swagger.json`
- `TRACE /trace`

## Exercise objective (no spoilers)
Audit HTTP response headers, CORS configuration, debug/actuator endpoints, legacy Swagger metadata, and HTTP `TRACE` behavior.

## Tools
`curl -i`, browser DevTools, Postman.

## Expected evidence
Exposed `JWT_SECRET` and `DATABASE_URL` in `/debug/env`, `/actuator` health internals, permissive CORS headers, or `TRACE` reflection.

## Fix-it challenge
Return `404`/`405` for diagnostic endpoints, emit hardened security headers, restrict CORS origins, and suppress stack traces in 500 errors.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
