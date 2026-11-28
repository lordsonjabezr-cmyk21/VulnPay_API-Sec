# API5 Solution — Broken Function Level Authorization

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as regular user `alice`.
2. `GET /api/v1/admin/users`
3. `POST /api/v1/admin/refunds` with `{"amount": 50}`
4. `PATCH /api/v1/users/2` with `{"is_premium": true}` and `DELETE /api/v1/users/3`

## 2. Expected vulnerable behavior
- `GET /api/v1/admin/users` succeeds for `alice` and returns `FLAG{api5_admin_function}` on the admin record.
- `POST /api/v1/admin/refunds` succeeds and returns `FLAG{api5_refund}`.
- `PATCH` and `DELETE /api/v1/users/{uid}` mutate or delete other accounts without admin privileges.

## 3. Root cause
`require_admin` in `app/main.py` skips role enforcement in vulnerable mode, and `patch_user` / `delete_user` omit function-level and ownership checks.

## 4. Patched approach
```python
def require_admin(user: User = Depends(current_user)) -> User:
    if settings.is_fixed and not user.is_admin:
        raise HTTPException(403, "Admin required")
    return user
```
All `/api/v1/admin/*` endpoints depend on `require_admin`, `DELETE /api/v1/users/{uid}` requires `user.is_admin`, and `PATCH /api/v1/users/{uid}` requires self-ownership or admin role.

## 5. Retest
Restart with `LAB_MODE=fixed` and confirm `403 Forbidden` for `alice` across all admin and foreign user mutation routes.
