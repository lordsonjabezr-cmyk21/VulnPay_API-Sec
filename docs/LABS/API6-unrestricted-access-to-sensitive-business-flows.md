# API6 — Unrestricted Access to Sensitive Business Flows

## Concept
1. Business-logic vulnerabilities exploit valid API functionality in unintended sequences or high concurrency.
2. Check-then-act patterns without atomic database updates suffer from TOCTOU (time-of-check to time-of-use) race conditions.
3. Single-use coupons, limited-stock product drops, and referral bonuses can be replayed or raced to inflate balances or drive stock negative.
4. Client-side delays or single-threaded tests often miss concurrency bugs that parallel requests immediately expose.
5. Enforce state transitions with atomic conditional SQL updates, balance checks, and idempotency constraints.

## Vulnerable endpoints
- `POST /api/v1/coupons/redeem`
- `POST /api/v1/products/{pid}/buy`
- `POST /api/v1/referrals/claim`

## Exercise objective (no spoilers)
Test replaying `WELCOME100`, racing limited-stock drop purchases (`pid=1`), and claiming self-referrals (`ALICE1`) or repeat referrals.

## Tools
Postman, parallel curl, or Python `ThreadPoolExecutor` against localhost.

## Expected evidence
Repeated coupon credits, negative product stock, or repeated self-referral balance bonuses.

## Fix-it challenge
Use atomic conditional SQL `UPDATE ... WHERE` statements, verify sufficient user balance before purchase, and block self/repeat referrals.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
