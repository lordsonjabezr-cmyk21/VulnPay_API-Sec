#!/usr/bin/env bash
set -u
BASE=${BASE:-http://127.0.0.1:8000}

login=$(curl -sS -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"username":"alice","password":"Alice123!"}')
tok=$(python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' <<<"$login")

fail=0
expect_status() {
  name="$1"
  expected="$2"
  shift 2
  code=$(curl -sS -o /dev/null -w '%{http_code}' "$@")
  if [[ "$code" == "$expected" ]]; then
    echo "PASS $name ($code)"
  else
    echo "FAIL $name expected $expected got $code"
    fail=1
  fi
}

expect_status API1-foreign-order 403 -H "Authorization: Bearer $tok" "$BASE/api/v1/orders/2"
expect_status API2-uniform-login 401 -X POST -H 'Content-Type: application/json' -d '{"username":"nobody","password":"x"}' "$BASE/api/v1/auth/login"
expect_status API3-mass-assignment 422 -X PUT -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -d '{"is_admin":true}' "$BASE/api/v1/users/me"
expect_status API4-pagination-cap 422 "$BASE/api/v1/products?limit=5000"
expect_status API5-admin-route 403 -H "Authorization: Bearer $tok" "$BASE/api/v1/admin/users"
expect_status API6-self-referral 400 -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -d '{"code":"ALICE1"}' "$BASE/api/v1/referrals/claim"
expect_status API7-SSRF-secrets 400 -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -d '{"url":"http://partner:9000/internal/secrets"}' "$BASE/api/v1/profile/avatar-from-url"
expect_status API7-SSRF-traversal 400 -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -d '{"url":"http://partner:9000/rates/../internal/secrets"}' "$BASE/api/v1/profile/avatar-from-url"
expect_status API8-debug 404 "$BASE/debug/env"
expect_status API9-legacy 404 "$BASE/api/v0/users"
expect_status API10-forged-credit 422 -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -d '{"is_verified":true,"amount":10}' "$BASE/api/v1/partner/verify-credit"

exit $fail
