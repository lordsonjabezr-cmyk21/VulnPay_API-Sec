# API3 Solution — Broken Object Property Level Authorization

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. Authenticate as `alice`.
2. **Excessive data exposure**: `GET /api/v1/users/1` (or `/api/v1/users/2`).
3. **Mass assignment**: `PUT /api/v1/users/me` with `{"is_admin":true,"role":"admin","balance":99999,"is_premium":true}`.

## 2. Expected vulnerable behavior
- `GET /api/v1/users/1` exposes `password_hash`, `internal_notes`, `balance`, `role`, and `FLAG{api3_property_leak}`.
- `PUT /api/v1/users/me` updates privileged properties and returns `FLAG{api3_mass_assignment}`.

## 3. Root cause
`get_user` returns internal model attributes directly without a public response DTO, and `update_me` iterates over an overly broad `allowed` property set on a raw `dict` payload.

## 4. Patched approach
```python
class UserSelfUpdateFixedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=2, max_length=64)
```
`get_user` returns `UserPublicOut` (`id`, `username`, `is_premium`) and enforces self-or-admin read access.

## 5. Retest
Restart with `LAB_MODE=fixed`, confirm `GET /api/v1/users/1` returns only `{id, username, is_premium}` and `PUT /api/v1/users/me` with `is_admin: true` returns `422 Unprocessable Entity`.
