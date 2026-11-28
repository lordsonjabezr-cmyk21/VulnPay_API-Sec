# API2 Solution — Broken Authentication

> Read after completing the lab. Use only the local VulnPay instance.

## 1. Reproduce

1. **Username enumeration**: Compare `POST /api/v1/auth/login` with `{"username":"nobody","password":"x"}` vs `{"username":"alice","password":"x"}`.
2. **JWT `alg=none` bypass**: Forge an unsigned token `{"alg":"none","typ":"JWT"}.{"sub":"4","username":"admin"}.` and call `GET /api/v1/auth/me`.
3. **Weak OTP reset**: Call `POST /api/v1/auth/reset-password` with `{"username":"bob","otp":"0000","new_password":"NewPassword1!"}`, read `X-Debug-OTP` from the `400` response header, then resubmit with that OTP.

## 2. Expected vulnerable behavior
- Login distinguishes `Unknown username` from `Incorrect password`.
- `GET /api/v1/auth/me` accepts `alg=none` and returns `FLAG{api2_alg_none}`.
- `POST /api/v1/auth/reset-password` leaks `X-Debug-OTP` and returns `FLAG{api2_weak_otp_reset}` upon reset.

## 3. Root cause
`login` exposes account existence and lacks brute-force throttling; `decode_access_token` in `app/security.py` skips signature verification when `alg == "none"` and omits `exp`/`iss`/`aud` enforcement; `reset_password` uses static 4-digit OTPs (`1234`) with debug header leakage.

## 4. Patched approach
- Salted PBKDF2-HMAC-SHA256 verification and uniform `401 Invalid credentials` responses.
- Per-account failure lockout (`429 Too many failed login attempts`).
- `HS256` algorithm allowlist requiring `exp`, `iat`, `sub`, `iss`, and `aud`.
- CSPRNG 6-digit OTPs with TTL, attempt lockout, and no debug headers.

## 5. Retest
Restart with `LAB_MODE=fixed`, verify uniform `401` errors, `401` on `alg=none`, `429` after 5 failed logins, and absence of `X-Debug-OTP`.
