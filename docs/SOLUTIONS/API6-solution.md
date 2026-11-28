# API6 Solution — Unrestricted Access to Sensitive Business Flows

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as `alice`.
2. **Coupon replay / race**: `POST /api/v1/coupons/redeem` twice with `{"code": "WELCOME100"}`.
3. **Drop stock race**: Send concurrent `POST /api/v1/products/1/buy` requests.
4. **Referral abuse**: `POST /api/v1/referrals/claim` with `{"code": "ALICE1"}` (self-referral).

## 2. Expected vulnerable behavior
- Coupon redemption can be replayed/raced (`FLAG{api6_coupon_replay}`).
- Drop purchase decrements stock non-atomically (`FLAG{api6_drop_hoarding}`).
- Self-referral and repeated claims succeed (`FLAG{api6_referral_farm}`).

## 3. Root cause
Vulnerable mode uses check-then-act patterns with artificial race windows (`time.sleep`) instead of atomic database state transitions, skips balance checks on purchase, and omits self-referral / idempotency checks.

## 4. Patched approach
- Atomic conditional SQL update for coupons (`UPDATE coupons SET used = 1, user_id = :uid WHERE id = :cid AND used = 0`).
- Atomic balance deduction (`balance >= :price`) and stock decrement (`stock >= 1`) on purchase.
- Self-referral denial (`400`) and atomic one-time `referred_by = :code WHERE referred_by = ''` update (`409` on duplicate).

## 5. Retest
Restart with `LAB_MODE=fixed`, run concurrent coupon and drop-purchase batches, and confirm exactly 1 coupon redemption and at most `stock` purchases succeed.
