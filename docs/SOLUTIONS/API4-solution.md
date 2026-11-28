# API4 Solution — Unrestricted Resource Consumption

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. `GET /api/v1/products?limit=5000`
2. `GET /api/v1/reports/export?rows=1000` (authenticated)
3. Repeat `POST /api/v1/auth/send-otp?username=alice` more than 5 times.
4. `POST /api/v1/files/upload` with a payload exceeding 2 MiB.

## 2. Expected vulnerable behavior
- `products?limit=5000` returns all 120 seeded products and surfaces `FLAG{api4_unbounded_pagination}` on product 120.
- `reports/export?rows=1000` scans 1,000 rows with user-controlled regex and returns `FLAG{api4_unbounded_query}`.
- `send-otp` increments without limit; oversized uploads are accepted.

## 3. Root cause
Endpoints omit strict pagination caps, row/regex bounds, body size enforcement, and per-user rate limits.

## 4. Patched approach
- Reject `limit < 1 or limit > 100` on `/api/v1/products` (`422`).
- Reject `rows < 1 or rows > 500` on `/api/v1/reports/export` (`422`) and use literal substring matching instead of `re.search`.
- Cap uploads at 2 MiB (`413 Payload Too Large`).
- Rate-limit `send-otp` to 5 requests per user (`429 Too Many Requests`).

## 5. Retest
Restart with `LAB_MODE=fixed`, confirm `422` on `limit=5000` and `rows=1000`, `413` on >2 MiB upload, and `429` on the 6th `send-otp` call.
