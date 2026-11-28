"""Authentication, password hashing, and JWT helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from app.models import User

JWT_ISSUER = "vulnpay"
JWT_AUDIENCE = "vulnpay-api"
PBKDF2_ITERATIONS = 100_000


def hash_password(password: str, salt: str | None = None) -> str:
    """Return a salted PBKDF2-HMAC-SHA256 password hash."""
    salt_hex = salt or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${salt_hex}${derived}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash in constant time."""
    parts = stored_hash.split("$", 2)
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    _, salt_hex, expected_hex = parts
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return hmac.compare_digest(candidate, expected_hex)


def create_access_token(user: User, jwt_secret: str, fixed_mode: bool) -> str:
    """Create a JWT access token for the user according to the active lab mode."""
    now = datetime.now(timezone.utc)
    claims: dict[str, Any] = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "is_admin": user.is_admin,
    }
    if fixed_mode:
        claims.update(
            {
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "iat": now,
                "exp": now + timedelta(minutes=15),
            }
        )
    return jwt.encode(claims, jwt_secret, algorithm="HS256")


def decode_access_token(
    token: str, jwt_secret: str, fixed_mode: bool
) -> tuple[dict[str, Any], str]:
    """Decode and validate a JWT access token; returns (claims, header_alg)."""
    header = jwt.get_unverified_header(token)
    alg = str(header.get("alg", ""))

    if not fixed_mode:
        # VULN: API2-BROKEN-AUTH — accepts unsigned alg=none and omits exp/iss/aud checks
        if alg.lower() == "none":
            payload = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False},
            )
            return payload, alg
        payload = jwt.decode(
            token,
            jwt_secret,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
        return payload, alg

    # FIX: Enforce HS256 only, signature verification, expiry, issuer, and audience
    payload = jwt.decode(
        token,
        jwt_secret,
        algorithms=["HS256"],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )
    return payload, alg
