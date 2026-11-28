# API2 — Broken Authentication

## Concept
1. Authentication controls protect identity verification, token issuance, and account recovery flows.
2. Distinct error messages during login enable attackers to enumerate valid usernames prior to brute forcing.
3. Weak JWT validation—such as accepting `alg=none`, weak secrets, or omitting `exp`/`iss`/`aud`—lets attackers forge identities.
4. Password-reset flows with low-entropy OTPs, missing attempt lockouts, or debug response leaks allow account takeover.
5. Strong password hashing, uniform errors, strict algorithm allowlists, and rate limiting are mandatory.

## Vulnerable endpoints
- `POST /api/v1/auth/login`
- `GET /api/v1/auth/me`
- `POST /api/v1/auth/send-otp`
- `POST /api/v1/auth/reset-password`

## Exercise objective (no spoilers)
Test login for username enumeration, inspect JWT signature/algorithm enforcement using `alg=none`, and audit password reset OTP handling.

## Tools
curl, Postman, or a local JWT encoder/decoder.

## Expected evidence
Distinct login error messages, accepted unsigned `alg=none` JWT claims on `/api/v1/auth/me`, leaked `X-Debug-OTP` headers, or successful password reset via weak OTP.

## Fix-it challenge
Enforce salted PBKDF2/Argon2 hashing, uniform login errors, rate limiting, `HS256` with `exp`/`iss`/`aud` claims, and CSPRNG OTPs with lockout.

**Safety:** run only against VulnPay on localhost. Reset with `POST /lab/reset`.
