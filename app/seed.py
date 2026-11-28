"""Deterministic database seeding for VulnPay lab exercises."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import (
    Counter,
    Coupon,
    LabFlag,
    Order,
    Product,
    Ticket,
    Tx,
    User,
    Wallet,
    Webhook,
)
from app.security import hash_password

LAB_FLAGS: list[tuple[str, str, str]] = [
    ("API1", "FLAG{api1_order_private_note}", "Read foreign order private note via BOLA"),
    ("API1", "FLAG{api1_ticket_internal_note}", "Read/modify foreign support ticket via BOLA"),
    ("API2", "FLAG{api2_weak_otp_reset}", "Reset account password using weak/leaked OTP"),
    ("API2", "FLAG{api2_alg_none}", "Authenticate using unsigned alg=none JWT"),
    ("API3", "FLAG{api3_property_leak}", "Expose sensitive user properties via GET /users/{id}"),
    ("API3", "FLAG{api3_mass_assignment}", "Modify privileged properties via PUT /users/me"),
    ("API4", "FLAG{api4_unbounded_pagination}", "Request unbounded product page size (limit > 100)"),
    ("API4", "FLAG{api4_unbounded_query}", "Execute unbounded report export query (rows > 500)"),
    ("API5", "FLAG{api5_admin_function}", "Access admin user directory as non-admin"),
    ("API5", "FLAG{api5_refund}", "Invoke admin refund function without admin role"),
    ("API6", "FLAG{api6_coupon_replay}", "Replay or race single-use coupon redemption"),
    ("API6", "FLAG{api6_drop_hoarding}", "Purchase limited drop item without race/bot protection"),
    ("API6", "FLAG{api6_referral_farm}", "Abuse referral bonus via self-referral or replay"),
    ("API7", "FLAG{api7_ssrf}", "Fetch internal URL via avatar importer"),
    ("API7", "FLAG{api7_mock_metadata}", "Reach synthetic cloud metadata endpoint via SSRF"),
    ("API7", "FLAG{api7_internal_partner}", "Access partner /internal/secrets via SSRF"),
    ("API7", "FLAG{api7_metadata}", "Access partner /metadata via SSRF"),
    ("API7", "FLAG{api7_blind_ssrf}", "Trigger deferred webhook delivery SSRF"),
    ("API8", "FLAG{api8_debug_env}", "Expose debug environment secrets via /debug/env"),
    ("API8", "FLAG{api8_actuator}", "Expose actuator diagnostics via /actuator"),
    ("API8", "FLAG{api8_trace}", "Invoke HTTP TRACE diagnostic endpoint"),
    ("API9", "FLAG{api9_legacy_inventory}", "Access unauthenticated legacy /api/v0/users route"),
    ("API9", "FLAG{api9_staging_config}", "Access exposed /api/staging/config credentials"),
    ("API10", "FLAG{api10_partner_trust}", "Consume unvalidated partner exchange rate payload"),
    ("API10", "FLAG{api10_partner_note}", "Observe raw untrusted partner note field"),
    ("API10", "FLAG{api10_untrusted_verification}", "Forge client-controlled partner verification credit"),
]


def seed_database(db: Session) -> None:
    """Reset all lab tables and populate deterministic synthetic training data."""
    for model in [
        Tx,
        Order,
        Ticket,
        Webhook,
        Wallet,
        Coupon,
        Product,
        User,
        LabFlag,
        Counter,
    ]:
        db.query(model).delete()
    db.flush()

    users_spec = [
        {
            "username": "alice",
            "password": "Alice123!",
            "role": "user",
            "is_admin": False,
            "is_premium": False,
            "balance": 500.0,
            "internal_notes": "Customer support: verify identity",
            "referral_code": "ALICE1",
            "flag": "FLAG{api3_property_leak}",
        },
        {
            "username": "bob",
            "password": "Bob123!",
            "role": "user",
            "is_admin": False,
            "is_premium": False,
            "balance": 250.0,
            "internal_notes": "VIP prospect",
            "referral_code": "BOB1",
            "flag": "",
        },
        {
            "username": "charlie",
            "password": "Charlie123!",
            "role": "user",
            "is_admin": False,
            "is_premium": False,
            "balance": 120.0,
            "internal_notes": "Refund review pending",
            "referral_code": "CHARLIE1",
            "flag": "",
        },
        {
            "username": "admin",
            "password": "admin",
            "role": "admin",
            "is_admin": True,
            "is_premium": False,
            "balance": 10000.0,
            "internal_notes": "Default lab administrator",
            "referral_code": "ADMIN1",
            "flag": "FLAG{api5_admin_function}",
        },
        {
            "username": "premium",
            "password": "Premium123!",
            "role": "user",
            "is_admin": False,
            "is_premium": True,
            "balance": 800.0,
            "internal_notes": "Premium tier",
            "referral_code": "PREM1",
            "flag": "",
        },
    ]

    users: list[User] = []
    for spec in users_spec:
        u = User(
            username=spec["username"],
            password=spec["password"],
            password_hash=hash_password(spec["password"], salt=f"lab_{spec['username']}"),
            role=spec["role"],
            is_admin=spec["is_admin"],
            is_premium=spec["is_premium"],
            balance=spec["balance"],
            internal_notes=spec["internal_notes"],
            referral_code=spec["referral_code"],
            flag=spec["flag"],
        )
        users.append(u)

    db.add_all(users)
    db.flush()

    for u in users:
        w = Wallet(user_id=u.id, balance=u.balance)
        db.add(w)
        db.flush()
        db.add(
            Tx(
                wallet_id=w.id,
                amount=25.0,
                kind="credit",
                note="Welcome credit",
            )
        )

    for i in range(1, 121):
        db.add(
            Product(
                name=f"Gadget {i}",
                price=round(9.99 * i, 2),
                stock=2 if i < 4 else 100,
                category="drop" if i < 4 else "general",
                flag="FLAG{api4_unbounded_pagination}" if i == 120 else "",
            )
        )
    db.flush()

    for u in users[:3]:
        db.add(
            Order(
                user_id=u.id,
                product_id=1,
                total=9.99,
                status="shipped",
                private_note=(
                    "FLAG{api1_order_private_note}" if u.username == "bob" else "Fulfilment note"
                ),
            )
        )
        db.add(
            Ticket(
                user_id=u.id,
                subject="Delivery question",
                message="Where is my order?",
                status="open",
                internal_note=(
                    "FLAG{api1_ticket_internal_note}" if u.username == "charlie" else ""
                ),
            )
        )

    db.add(Coupon(code="WELCOME100", amount=100.0, used=False))
    db.add(Coupon(code="DROP20", amount=20.0, used=False))

    for category, flag, desc in LAB_FLAGS:
        db.add(LabFlag(category=category, flag=flag, description=desc, captured=False))

    db.add(Counter(key="otp_sends", value=0, meta=""))
    db.commit()
