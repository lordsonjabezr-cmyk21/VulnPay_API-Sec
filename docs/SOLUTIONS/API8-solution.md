# API8 Solution — Security Misconfiguration

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. `GET /debug/env`
2. `GET /actuator`
3. `GET /swagger.json`
4. `TRACE /trace`
5. Inspect CORS headers (`Access-Control-Allow-Origin: *`) and response security headers.

## 2. Expected vulnerable behavior
- `/debug/env` leaks `JWT_SECRET`, `DATABASE_URL`, and `FLAG{api8_debug_env}`.
- `/actuator` returns `FLAG{api8_actuator}`; `/trace` returns `FLAG{api8_trace}`.
- Permissive wildcard CORS with credentials enabled and missing defensive headers.

## 3. Root cause
Diagnostic endpoints and `TRACE` are active in vulnerable mode, CORS allows `*` with credentials, and defensive HTTP headers are omitted.

## 4. Patched approach
- Return `404 Not Found` for `/debug/env`, `/actuator`, `/swagger.json`, and `405 Method Not Allowed` for `TRACE /trace`.
- Restrict CORS origins to `http://127.0.0.1:8000` with `allow_credentials=False`.
- Suppress internal exception messages/stack traces on `500` responses.
- Emit `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'`.

## 5. Retest
Restart with `LAB_MODE=fixed` and verify `404`/`405` responses and hardened headers on `GET /`.
