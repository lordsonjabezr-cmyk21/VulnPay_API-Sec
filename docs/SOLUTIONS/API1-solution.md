# API1 Solution — Broken Object Level Authorization

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as `alice` via `POST /api/v1/auth/login`.
2. Read Bob's order: `GET /api/v1/orders/2` with `Authorization: Bearer <alice_token>`.
3. Read Bob's wallet ledger: `GET /api/v1/wallets/2/transactions`.
4. Modify Charlie's support ticket: `PUT /api/v1/tickets/3` with `{"status": "closed"}`.

## 2. Expected vulnerable behavior
- `GET /api/v1/orders/2` returns `user_id: 2` and `private_note: "FLAG{api1_order_private_note}"`.
- `PUT /api/v1/tickets/3` succeeds and exposes `internal_note: "FLAG{api1_ticket_internal_note}"`.
- Submit discovered flags to `POST /lab/flags/submit`.

## 3. Root cause
`get_order`, `wallet_transactions`, and `edit_ticket` in `app/main.py` fetch records directly by caller-supplied primary key (`order_id`, `wallet_id`, `tid`) without verifying `resource.user_id == user.id or user.is_admin`.

## 4. Patched approach
```python
if settings.is_fixed and order.user_id != user.id and not user.is_admin:
    raise HTTPException(403, "Forbidden")
```
For `PUT /api/v1/tickets/{tid}`, fixed mode also validates inputs with `TicketUpdateFixedIn` (`extra="forbid"`) so callers cannot overwrite `status` or `internal_note`.

## 5. Retest
Restart with `LAB_MODE=fixed`, repeat the requests as `alice`, and verify `403 Forbidden` on foreign records and `422` on disallowed ticket fields.
