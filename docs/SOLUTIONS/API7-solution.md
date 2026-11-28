# API7 Solution — Server-Side Request Forgery

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as `alice`.
2. `POST /api/v1/profile/avatar-from-url` with `{"url": "http://partner:9000/internal/secrets"}`.
3. `POST /api/v1/profile/avatar-from-url` with `{"url": "http://169.254.169.254/latest/meta-data"}`.
4. Register and deliver a webhook targeting `http://partner:9000/metadata`: `POST /api/v1/webhooks/register` then `POST /api/v1/webhooks/{id}/deliver`.

## 2. Expected vulnerable behavior
- Avatar import returns `FLAG{api7_ssrf}`, `FLAG{api7_internal_partner}`, and `FLAG{api7_mock_metadata}`.
- Webhook delivery returns `FLAG{api7_blind_ssrf}` and `FLAG{api7_metadata}`.

## 3. Root cause
`_parse_and_validate_partner_url` permits internal partner endpoints and the synthetic metadata host in vulnerable mode without destination path restrictions or redirect denial.

## 4. Patched approach
- Parse URLs canonically with `urllib.parse.urlparse` and `posixpath.normpath`.
- Allowlist only `http://partner:9000/rates` (rejecting path traversal like `/rates/../internal/secrets`, userinfo `@`, query strings, and fragments).
- Disable HTTP redirects with `_NoRedirectHandler`.
- Validate webhook URLs at registration time and enforce webhook ownership on delivery.

## 5. Retest
Restart with `LAB_MODE=fixed`, test `/internal/secrets`, `/rates/../internal/secrets`, `/redirect`, and `169.254.169.254`, and confirm `400` denials.
