# API7 — Server-Side Request Forgery (SSRF)

## Concept
1. SSRF occurs when an API fetches caller-supplied URLs without strictly validating destination scheme, host, and path.
2. Attackers pivot through the server to reach internal microservices, admin panels, or cloud instance metadata endpoints.
3. Deferred features like webhooks create blind SSRF vectors where outbound requests occur later or in background workers.
4. Naive prefix checks (`startswith`) can be bypassed via path traversal (`/rates/../internal/secrets`), userinfo (`@`), or HTTP redirects.
5. Parse URLs canonically, allowlist exact destinations, normalize paths, and disable HTTP redirects.

## Vulnerable endpoints
- `POST /api/v1/profile/avatar-from-url`
- `POST /api/v1/webhooks/register`
- `POST /api/v1/webhooks/{wid}/deliver`

## Exercise objective (no spoilers)
Use only the synthetic metadata mock (`169.254.169.254`) and internal lab partner service (`http://partner:9000/...`) via avatar import and webhooks.

## Tools
Postman, curl; lab-internal destinations only.

## Expected evidence
Synthetic cloud metadata JSON, partner `/internal/secrets`, or `/metadata` content returned via avatar import or webhook delivery.

## Fix-it challenge
Canonicalize URLs with `urlparse` + path normalization, allowlist exact partner `/rates`, forbid credentials/redirects, and enforce webhook ownership.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
