"""Regression security tests verifying all OWASP API Top 10 mitigations in fixed mode."""

from __future__ import annotations

import base64
import json
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from tests.helpers import login_token


def _b64url(data: dict[str, object]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


def test_api1_bola_blocked(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    headers = {"Authorization": f"Bearer {alice}"}

    assert fixed_client.get("/api/v1/orders/1", headers=headers).status_code == 200
    assert fixed_client.get("/api/v1/orders/2", headers=headers).status_code == 403
    assert fixed_client.get("/api/v1/wallets/2/transactions", headers=headers).status_code == 403
    assert (
        fixed_client.put("/api/v1/tickets/3", headers=headers, json={"subject": "hi"}).status_code
        == 403
    )
    # Even on own ticket, privileged fields like internal_note are rejected
    assert (
        fixed_client.put("/api/v1/tickets/1", headers=headers, json={"internal_note": "x"}).status_code
        == 422
    )


def test_api2_auth_hardened(fixed_client: TestClient) -> None:
    r1 = fixed_client.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})
    r2 = fixed_client.post("/api/v1/auth/login", json={"username": "alice", "password": "x"})
    assert r1.status_code == 401 and r2.status_code == 401
    assert r1.json() == r2.json() == {"detail": "Invalid credentials"}

    # alg=none rejected
    unsigned_token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'sub': '4'})}."
    assert (
        fixed_client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {unsigned_token}"}
        ).status_code
        == 401
    )

    # Brute-force lockout after 5 failures (6th request returns 429)
    for _ in range(5):
        assert (
            fixed_client.post(
                "/api/v1/auth/login", json={"username": "bob", "password": "wrong"}
            ).status_code
            == 401
        )
    assert (
        fixed_client.post(
            "/api/v1/auth/login", json={"username": "bob", "password": "wrong"}
        ).status_code
        == 429
    )

    # OTP send throttling and no debug header leak
    for _ in range(5):
        assert fixed_client.post("/api/v1/auth/send-otp?username=charlie").status_code == 200
    assert fixed_client.post("/api/v1/auth/send-otp?username=charlie").status_code == 429

    bad_reset = fixed_client.post(
        "/api/v1/auth/reset-password",
        json={"username": "charlie", "otp": "1234", "new_password": "NewPassword1!"},
    )
    assert bad_reset.status_code == 400
    assert "X-Debug-OTP" not in bad_reset.headers


def test_api3_bopla_blocked(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    headers = {"Authorization": f"Bearer {alice}"}

    own = fixed_client.get("/api/v1/users/1", headers=headers)
    assert own.status_code == 200
    assert set(own.json().keys()) == {"id", "username", "is_premium"}
    assert fixed_client.get("/api/v1/users/2", headers=headers).status_code == 403

    mass = fixed_client.put(
        "/api/v1/users/me", headers=headers, json={"is_admin": True, "balance": 99999}
    )
    assert mass.status_code == 422


def test_api4_resource_limits_enforced(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    headers = {"Authorization": f"Bearer {alice}"}

    assert fixed_client.get("/api/v1/products?limit=5000").status_code == 422
    ok_prods = fixed_client.get("/api/v1/products?limit=50")
    assert ok_prods.status_code == 200
    assert len(ok_prods.json()) == 50
    assert all("flag" not in p for p in ok_prods.json())

    assert fixed_client.get("/api/v1/reports/export?rows=1000", headers=headers).status_code == 422

    big_payload = b"A" * (2 * 1024 * 1024 + 10)
    upload = fixed_client.post(
        "/api/v1/files/upload",
        headers=headers,
        files={"file": ("big.bin", big_payload, "application/octet-stream")},
    )
    assert upload.status_code == 413


def test_api5_bfla_blocked(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    admin = login_token(fixed_client, "admin", "admin")
    alice_h = {"Authorization": f"Bearer {alice}"}
    admin_h = {"Authorization": f"Bearer {admin}"}

    assert fixed_client.get("/api/v1/admin/users", headers=alice_h).status_code == 403
    assert fixed_client.post("/api/v1/admin/refunds", headers=alice_h, json={"amount": 10}).status_code == 403
    assert fixed_client.delete("/api/v1/admin/users/2", headers=alice_h).status_code == 403
    assert fixed_client.delete("/api/v1/users/2", headers=alice_h).status_code == 403
    assert fixed_client.patch("/api/v1/users/2", headers=alice_h, json={"username": "x"}).status_code == 403

    admin_users = fixed_client.get("/api/v1/admin/users", headers=admin_h)
    assert admin_users.status_code == 200
    assert all("flag" not in u for u in admin_users.json())

    refund = fixed_client.post("/api/v1/admin/refunds", headers=admin_h, json={"amount": 25})
    assert refund.status_code == 200
    assert "flag" not in refund.json()


def test_api6_business_flows_atomic(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    headers = {"Authorization": f"Bearer {alice}"}

    # Concurrent coupon redemption: only 1 of 6 succeeds
    def redeem_once(_i: int) -> int:
        return fixed_client.post(
            "/api/v1/coupons/redeem", headers=headers, json={"code": "WELCOME100"}
        ).status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(redeem_once, range(6)))
    assert statuses.count(200) == 1
    assert statuses.count(409) == 5

    # Concurrent drop product buy (stock=2): at most 2 succeed, never negative stock
    def buy_once(_i: int) -> int:
        return fixed_client.post("/api/v1/products/1/buy", headers=headers).status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        buy_statuses = list(pool.map(buy_once, range(5)))
    assert buy_statuses.count(200) == 2
    assert buy_statuses.count(409) == 3

    # Self-referral blocked & duplicate referral blocked
    assert (
        fixed_client.post("/api/v1/referrals/claim", headers=headers, json={"code": "ALICE1"}).status_code
        == 400
    )
    assert (
        fixed_client.post("/api/v1/referrals/claim", headers=headers, json={"code": "BOB1"}).status_code
        == 200
    )
    assert (
        fixed_client.post("/api/v1/referrals/claim", headers=headers, json={"code": "CHARLIE1"}).status_code
        == 409
    )


def test_api7_ssrf_blocked(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    bob = login_token(fixed_client, "bob", "Bob123!")
    alice_h = {"Authorization": f"Bearer {alice}"}
    bob_h = {"Authorization": f"Bearer {bob}"}

    for blocked_url in [
        "http://partner:9000/internal/secrets",
        "http://partner:9000/rates/../internal/secrets",
        "http://169.254.169.254/latest/meta-data",
        "http://partner:9000/redirect",
        "http://user@partner:9000/rates",
    ]:
        resp = fixed_client.post(
            "/api/v1/profile/avatar-from-url", headers=alice_h, json={"url": blocked_url}
        )
        assert resp.status_code == 400, f"Expected 400 for {blocked_url}, got {resp.status_code}"

    allowed = fixed_client.post(
        "/api/v1/profile/avatar-from-url",
        headers=alice_h,
        json={"url": "http://partner:9000/rates"},
    )
    assert allowed.status_code == 200
    assert "flag" not in allowed.json()

    assert (
        fixed_client.post(
            "/api/v1/webhooks/register",
            headers=alice_h,
            json={"url": "http://partner:9000/internal/secrets"},
        ).status_code
        == 400
    )
    reg_ok = fixed_client.post(
        "/api/v1/webhooks/register",
        headers=alice_h,
        json={"url": "http://partner:9000/rates"},
    )
    assert reg_ok.status_code == 200
    wid = reg_ok.json()["id"]
    assert fixed_client.post(f"/api/v1/webhooks/{wid}/deliver", headers=bob_h).status_code == 403


def test_api8_and_api9_hardened(fixed_client: TestClient) -> None:
    blocked_paths = [
        "/debug/env",
        "/actuator",
        "/swagger.json",
        "/api/v0/users",
        "/api/beta/transactions",
        "/api/staging/config",
    ]
    for path in blocked_paths:
        resp = fixed_client.get(path)
        assert resp.status_code == 404, f"Expected 404 for {path}, got {resp.status_code}"

    trace = fixed_client.request("TRACE", "/trace")
    assert trace.status_code == 405

    root = fixed_client.get("/")
    assert root.headers["X-Content-Type-Options"] == "nosniff"
    assert root.headers["X-Frame-Options"] == "DENY"
    assert root.headers["Cache-Control"] == "no-store"
    assert root.headers["Referrer-Policy"] == "no-referrer"


def test_api10_partner_validation_and_idempotency(fixed_client: TestClient) -> None:
    alice = login_token(fixed_client, "alice", "Alice123!")
    headers = {"Authorization": f"Bearer {alice}"}

    rates = fixed_client.get("/api/v1/partner/rates", headers=headers)
    assert rates.status_code == 200
    body = rates.json()
    assert body["rates"]["USD_INR"] == 83.1
    assert "admin_note" not in body
    assert "flag" not in body

    # Client-supplied is_verified/amount rejected by strict schema
    forged = fixed_client.post(
        "/api/v1/partner/verify-credit",
        headers=headers,
        json={"is_verified": True, "amount": 9999},
    )
    assert forged.status_code == 422

    # Unverified reference rejected
    unverified = fixed_client.post(
        "/api/v1/partner/verify-credit",
        headers=headers,
        json={"reference": "FAKE-REF"},
    )
    assert unverified.status_code == 400

    # Valid server-verified reference succeeds once and blocks replay
    ok = fixed_client.post(
        "/api/v1/partner/verify-credit",
        headers=headers,
        json={"reference": "LAB-VERIFIED-001"},
    )
    assert ok.status_code == 200
    assert ok.json()["amount"] == 25.0
    assert "flag" not in ok.json()

    replay = fixed_client.post(
        "/api/v1/partner/verify-credit",
        headers=headers,
        json={"reference": "LAB-VERIFIED-001"},
    )
    assert replay.status_code == 409
