"""VulnPay — Deliberately Vulnerable API Security Lab (FastAPI application)."""

from __future__ import annotations

import hmac
import json
import logging
import math
import posixpath
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Generator, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import Settings, load_settings
from app.database import Base, create_db_engine, create_session_factory
from app.models import Counter, Coupon, LabFlag, Order, Product, Ticket, Tx, User, Wallet, Webhook
from app.schemas import (
    AvatarUrlIn,
    CouponRedeemIn,
    FlagIn,
    LoginIn,
    ReferralClaimIn,
    ResetPasswordIn,
    TicketUpdateFixedIn,
    UserPublicOut,
    UserSelfUpdateFixedIn,
    VerifyCreditFixedIn,
    WebhookRegisterIn,
)
from app.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.seed import seed_database

MAX_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_OTP_SENDS_FIXED = 5
MAX_OTP_ATTEMPTS_FIXED = 5
MAX_LOGIN_FAILURES_FIXED = 5
OTP_TTL_SECONDS = 300


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Deny HTTP redirects during SSRF-hardened outbound requests."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise HTTPException(400, "Redirects are not permitted")


def _configure_access_logger(log_file: Any) -> logging.Logger:
    logger = logging.getLogger("vulnpay.access")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def _parse_and_validate_partner_url(raw_url: str, settings: Settings) -> str:
    """Validate and normalize an outbound URL according to LAB_MODE."""
    parsed = urllib.parse.urlparse(raw_url)
    expected = urllib.parse.urlparse(settings.partner_base_url)

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(400, "Invalid URL")

    if settings.is_fixed:
        if parsed.username or parsed.password:
            raise HTTPException(400, "URL credentials not permitted")
        if parsed.query or parsed.fragment or parsed.params:
            raise HTTPException(400, "URL query or fragment not permitted")

        normalized_path = posixpath.normpath(parsed.path or "/")
        # Allow either the canonical docker hostname (partner:9000) or configured partner_base_url
        allowed_netlocs = {"partner:9000", expected.netloc}
        if parsed.scheme != "http" or parsed.netloc not in allowed_netlocs or normalized_path != "/rates":
            raise HTTPException(400, "URL not allowlisted")
        return f"{settings.partner_base_url}/rates"

    # VULN: API7-SSRF — vulnerable mode permits mock metadata and internal partner routes
    if raw_url.startswith("http://169.254.169.254"):
        return raw_url

    if parsed.netloc in {"partner:9000", "127.0.0.1:9000", expected.netloc}:
        suffix = parsed.path or "/"
        if parsed.query:
            suffix = f"{suffix}?{parsed.query}"
        return f"{settings.partner_base_url}{suffix}"

    raise HTTPException(400, "Lab fetcher only permits mock lab hosts")


def _validate_fixed(model_cls: type[BaseModel], body: dict[str, Any]) -> Any:
    """Validate a raw dictionary against a strict Pydantic schema, raising 422 on error."""
    try:
        return model_cls.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(422, json.loads(exc.json()))


def _http_get_text(url: str, fixed_mode: bool, timeout: float = 2.0) -> str:
    """Perform a bounded outbound HTTP GET with redirect denial in fixed mode."""
    if fixed_mode:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(url, timeout=timeout) as resp:
            return resp.read(5000).decode("utf-8", errors="replace")
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - intentional lab SSRF target
        return resp.read(5000).decode("utf-8", errors="replace")


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    """Build and configure the VulnPay FastAPI application."""
    settings = custom_settings or load_settings()
    engine = create_db_engine(settings.database_url)
    session_factory = create_session_factory(engine)
    Base.metadata.create_all(engine)

    with session_factory() as init_db:
        if not init_db.query(User).first():
            seed_database(init_db)

    access_logger = _configure_access_logger(settings.log_file)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        print(
            "\n"
            + "!" * 72
            + f"\n INTENTIONALLY VULNERABLE – DO NOT DEPLOY | LAB_MODE={settings.mode}"
            + "\n Local training only. No real secrets.\n"
            + "!" * 72
        )
        yield

    app = FastAPI(
        title="VulnPay API",
        version="1.0.0",
        description="Deliberately vulnerable fintech training API covering OWASP API Security Top 10.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory

    # VULN: API8-MISCONFIGURATION — permissive CORS intentionally enabled in vulnerable mode
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if not settings.is_fixed else ["http://127.0.0.1:8000"],
        allow_credentials=not settings.is_fixed,
        allow_methods=["*"] if not settings.is_fixed else ["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["*"] if not settings.is_fixed else ["Authorization", "Content-Type"],
    )

    def get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def get_auth_context(
        request: Request,
        authorization: Optional[str] = Header(None),
        db: Session = Depends(get_db),
    ) -> tuple[User, str]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing bearer token")
        token = authorization[len("Bearer ") :].strip()
        if not token:
            raise HTTPException(401, "Missing bearer token")
        try:
            payload, alg = decode_access_token(token, settings.jwt_secret, settings.is_fixed)
            user_id = int(payload["sub"])
            user = db.get(User, user_id)
            if not user:
                raise ValueError("User not found")
        except Exception:
            raise HTTPException(401, "Invalid token")
        request.state.username = user.username
        return user, alg

    def current_user(auth_ctx: tuple[User, str] = Depends(get_auth_context)) -> User:
        return auth_ctx[0]

    def require_admin(user: User = Depends(current_user)) -> User:
        if settings.is_fixed and not user.is_admin:
            raise HTTPException(403, "Admin required")
        return user

    @app.middleware("http")
    async def logging_and_security_headers_middleware(request: Request, call_next: Any) -> Response:
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception as exc:
            # VULN: API8-MISCONFIGURATION — stack trace and internal error leaked in vulnerable mode
            if settings.is_fixed:
                import traceback as _tb  # imported locally only if logging needed

                _ = _tb
                response = JSONResponse({"detail": "Internal server error"}, status_code=500)
            else:
                import traceback

                response = JSONResponse(
                    {"detail": str(exc), "trace": traceback.format_exc()},
                    status_code=500,
                )

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        access_logger.info(
            json.dumps(
                {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "method": request.method,
                    "path": request.url.path,
                    "query": str(request.url.query),
                    "status": response.status_code,
                    "duration_ms": duration_ms,
                    "user": getattr(request.state, "username", None),
                    "client": request.client.host if request.client else None,
                    "mode": settings.mode,
                }
            )
        )

        if settings.is_fixed:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Content-Security-Policy"] = "default-src 'none'"

        return response

    # ------------------------------------------------------------------
    # Lab management endpoints
    # ------------------------------------------------------------------

    @app.get("/")
    def root() -> dict[str, Any]:
        return {
            "service": "VulnPay",
            "mode": settings.mode,
            "warning": "INTENTIONALLY VULNERABLE – DO NOT DEPLOY",
        }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": settings.mode}

    @app.post("/lab/reset")
    def reset(db: Session = Depends(get_db)) -> dict[str, str]:
        seed_database(db)
        return {"reset": "ok", "mode": settings.mode}

    @app.get("/lab/hints/{category}")
    def hints(category: str) -> dict[str, Any]:
        if not settings.hints_enabled:
            raise HTTPException(404, "Hints disabled")
        hint_map = {
            "API1": [
                "Objects have sequential numeric identifiers.",
                "Compare access to your own vs another user's order, wallet, and ticket.",
                (
                    "Test GET /api/v1/orders/{id}, GET /api/v1/wallets/{id}/transactions, "
                    "and PUT /api/v1/tickets/{id}."
                ),
            ],
            "API2": [
                "Compare login errors for unknown vs known usernames.",
                "Inspect JWT header/claims and test alg=none on /api/v1/auth/me.",
                "Test /api/v1/auth/reset-password with wrong OTPs and inspect response headers.",
            ],
            "API3": [
                "Inspect all properties returned by GET /api/v1/users/{id}.",
                "Try sending unexpected fields to PUT /api/v1/users/me.",
                "Test is_admin, role, balance, and is_premium.",
            ],
            "API4": [
                "Test large pagination limits on GET /api/v1/products?limit=...",
                "Check GET /api/v1/reports/export with rows > 500.",
                "Observe OTP send counter growth and oversized file uploads.",
            ],
            "API5": [
                "A regular user token should not grant admin capabilities.",
                "Test /api/v1/admin/users, /api/v1/admin/refunds, and DELETE /api/v1/admin/users/{id}.",
                "Also check PATCH and DELETE on /api/v1/users/{id}.",
            ],
            "API6": [
                "Business workflows must enforce state atomically.",
                "Replay single-use coupons and test parallel product purchases.",
                "Check self-referral and duplicate referral bonus claims.",
            ],
            "API7": [
                "The server fetches URLs on your behalf via avatar import and webhooks.",
                "Test only synthetic lab destinations: http://partner:9000/... and http://169.254.169.254/...",
                "Try http://partner:9000/internal/secrets or http://partner:9000/metadata.",
            ],
            "API8": [
                "Review headers, CORS, error responses, and diagnostics.",
                "Check /debug/env, /actuator, /swagger.json, and HTTP TRACE /trace.",
                "Compare responses in vulnerable and fixed modes.",
            ],
            "API9": [
                "Legacy and staging API versions often bypass modern controls.",
                "Enumerate /api/v0/users, /api/beta/transactions, and /api/staging/config.",
                "Compare authentication and schemas against /api/v1.",
            ],
            "API10": [
                "Trust boundaries include upstream partner payloads.",
                "Inspect /api/v1/partner/rates and /api/v1/partner/verify-credit.",
                "Test whether client-supplied verification fields are trusted blindly.",
            ],
        }
        key = category.upper()
        if key not in hint_map:
            raise HTTPException(404, "Unknown category")
        return {"category": key, "hints": hint_map[key]}

    @app.get("/lab/scoreboard")
    def scoreboard(db: Session = Depends(get_db)) -> dict[str, Any]:
        flags = db.query(LabFlag).order_by(LabFlag.id).all()
        by_cat: dict[str, dict[str, Any]] = {}
        for f in flags:
            bucket = by_cat.setdefault(
                f.category,
                {"category": f.category, "captured": 0, "total": 0, "completed": False},
            )
            bucket["total"] += 1
            if f.captured:
                bucket["captured"] += 1
        categories = []
        for cat_num in range(1, 11):
            cat_key = f"API{cat_num}"
            entry = by_cat.get(cat_key, {"category": cat_key, "captured": 0, "total": 0, "completed": False})
            entry["completed"] = entry["total"] > 0 and entry["captured"] == entry["total"]
            categories.append(entry)

        captured_flags = sum(1 for f in flags if f.captured)
        return {
            "mode": settings.mode,
            "captured_flags": captured_flags,
            "total_flags": len(flags),
            "categories_completed": sum(1 for c in categories if c["completed"]),
            "total_categories": len(categories),
            "categories": categories,
        }

    @app.post("/lab/flags/submit")
    def submit_flag(body: FlagIn, db: Session = Depends(get_db)) -> dict[str, Any]:
        flag_row = db.query(LabFlag).filter_by(flag=body.flag.strip()).first()
        if not flag_row:
            raise HTTPException(400, "Incorrect flag")
        flag_row.captured = True
        db.commit()
        return {
            "accepted": True,
            "category": flag_row.category,
            "description": flag_row.description,
        }

    # ------------------------------------------------------------------
    # API2 — Authentication & Session Management
    # ------------------------------------------------------------------

    @app.post("/api/v1/auth/login")
    def login(body: LoginIn, db: Session = Depends(get_db)) -> dict[str, Any]:
        fail_key = f"login_fail_{body.username}"
        fail_counter = db.query(Counter).filter_by(key=fail_key).first()

        if settings.is_fixed and fail_counter and fail_counter.value >= MAX_LOGIN_FAILURES_FIXED:
            raise HTTPException(429, "Too many failed login attempts")

        user = db.query(User).filter_by(username=body.username).first()

        # VULN: API2-user-enumeration — distinct messages & no rate limiting in vulnerable mode
        if not settings.is_fixed:
            if not user:
                raise HTTPException(401, "Unknown username")
            if user.password != body.password:
                raise HTTPException(401, "Incorrect password")
        else:
            if not user or not verify_password(body.password, user.password_hash):
                if not fail_counter:
                    db.add(Counter(key=fail_key, value=1, meta=""))
                else:
                    fail_counter.value += 1
                db.commit()
                raise HTTPException(401, "Invalid credentials")
            if fail_counter and fail_counter.value > 0:
                fail_counter.value = 0
                db.commit()

        token = create_access_token(user, settings.jwt_secret, settings.is_fixed)
        return {"access_token": token, "token_type": "bearer", "user": user.username}

    @app.get("/api/v1/auth/me")
    def auth_me(auth_ctx: tuple[User, str] = Depends(get_auth_context)) -> dict[str, Any]:
        user, alg = auth_ctx
        resp: dict[str, Any] = {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "is_admin": user.is_admin,
        }
        if not settings.is_fixed and alg.lower() == "none":
            resp["flag"] = "FLAG{api2_alg_none}"
        return resp

    @app.post("/api/v1/auth/send-otp")
    def send_otp(username: str, db: Session = Depends(get_db)) -> dict[str, Any]:
        if settings.is_fixed:
            send_counter = db.query(Counter).filter_by(key=f"otp_sends_{username}").first()
            if send_counter and send_counter.value >= MAX_OTP_SENDS_FIXED:
                raise HTTPException(429, "OTP send limit reached")
            if not send_counter:
                send_counter = Counter(key=f"otp_sends_{username}", value=1, meta="")
                db.add(send_counter)
            else:
                send_counter.value += 1

            user = db.query(User).filter_by(username=username).first()
            if user:
                otp_code = f"{secrets.randbelow(1_000_000):06d}"
                expires_at = int(time.time()) + OTP_TTL_SECONDS
                otp_row = db.query(Counter).filter_by(key=f"otp_{username}").first()
                if not otp_row:
                    db.add(Counter(key=f"otp_{username}", value=0, meta=f"{otp_code}:{expires_at}:0"))
                else:
                    otp_row.value = 0
                    otp_row.meta = f"{otp_code}:{expires_at}:0"
            db.commit()
            return {"queued": True}

        # VULN: API4-unbounded-OTP-sends & predictable OTP in vulnerable mode
        counter = db.query(Counter).filter_by(key="otp_sends").first()
        if not counter:
            counter = Counter(key="otp_sends", value=0, meta="")
            db.add(counter)
        counter.value += 1
        db.commit()
        return {"queued": True, "simulated_messages_sent": counter.value, "username": username}

    @app.post("/api/v1/auth/reset-password")
    def reset_password(body: ResetPasswordIn, db: Session = Depends(get_db)) -> Response:
        user = db.query(User).filter_by(username=body.username).first()

        if not settings.is_fixed:
            # VULN: API2-weak-OTP — user enumeration, static 4-digit OTP, X-Debug-OTP leak, no lockout
            if not user:
                raise HTTPException(404, "Account not found")
            otp_row = db.query(Counter).filter_by(key=f"otp_{user.username}").first()
            if not otp_row:
                otp_row = Counter(key=f"otp_{user.username}", value=1234, meta="")
                db.add(otp_row)
                db.commit()
            if body.otp == str(otp_row.value) or body.otp == "1234":
                user.password = body.new_password
                user.password_hash = hash_password(body.new_password)
                db.commit()
                return JSONResponse({"reset": "ok", "flag": "FLAG{api2_weak_otp_reset}"})
            resp = JSONResponse({"detail": "Invalid OTP"}, status_code=400)
            resp.headers["X-Debug-OTP"] = str(otp_row.value)
            return resp

        # FIX: Uniform error, random 6-digit OTP, expiry, attempt lockout, PBKDF2 hash update
        if not user:
            raise HTTPException(400, "Invalid or expired OTP")
        otp_row = db.query(Counter).filter_by(key=f"otp_{user.username}").first()
        if not otp_row or not otp_row.meta:
            raise HTTPException(400, "Invalid or expired OTP")

        parts = otp_row.meta.split(":")
        if len(parts) != 3:
            raise HTTPException(400, "Invalid or expired OTP")
        expected_otp, exp_str, attempts_str = parts
        attempts = int(attempts_str)
        if attempts >= MAX_OTP_ATTEMPTS_FIXED:
            raise HTTPException(429, "Too many invalid OTP attempts")
        if int(time.time()) > int(exp_str):
            raise HTTPException(400, "Invalid or expired OTP")

        if not hmac.compare_digest(body.otp, expected_otp):
            otp_row.meta = f"{expected_otp}:{exp_str}:{attempts + 1}"
            db.commit()
            raise HTTPException(400, "Invalid or expired OTP")

        user.password = "[REDACTED]"
        user.password_hash = hash_password(body.new_password)
        otp_row.meta = ""
        db.commit()
        return JSONResponse({"reset": "ok"})

    # ------------------------------------------------------------------
    # API3 & API5 — Users (BOPLA / BFLA / Method Tampering)
    # ------------------------------------------------------------------

    @app.get("/api/v1/users/{uid}")
    def get_user(
        uid: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> Any:
        target = db.get(User, uid)
        if not target:
            raise HTTPException(404, "Not found")
        if settings.is_fixed and target.id != user.id and not user.is_admin:
            raise HTTPException(403, "Forbidden")
        if settings.is_fixed:
            return UserPublicOut(id=target.id, username=target.username, is_premium=target.is_premium)
        # VULN: API3-excessive-data-exposure
        return {
            "id": target.id,
            "username": target.username,
            "password_hash": target.password_hash,
            "is_admin": target.is_admin,
            "role": target.role,
            "is_premium": target.is_premium,
            "balance": target.balance,
            "internal_notes": target.internal_notes,
            "flag": target.flag,
        }

    @app.put("/api/v1/users/me")
    def update_me(
        body: dict[str, Any],
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if settings.is_fixed:
            validated = _validate_fixed(UserSelfUpdateFixedIn, body)
            conflict = db.query(User).filter(User.username == validated.username, User.id != user.id).first()
            if conflict:
                raise HTTPException(409, "Username already taken")
            user.username = validated.username
            db.commit()
            return {"id": user.id, "username": user.username, "is_premium": user.is_premium}

        # VULN: API3-mass-assignment
        allowed = {"username", "is_admin", "role", "balance", "is_premium", "internal_notes"}
        privileged_modified = False
        for key, value in body.items():
            if key in allowed:
                if key in {"is_admin", "role", "balance", "is_premium"}:
                    privileged_modified = True
                setattr(user, key, value)
        db.commit()
        resp: dict[str, Any] = {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "is_admin": user.is_admin,
            "balance": user.balance,
            "is_premium": user.is_premium,
        }
        if privileged_modified:
            resp["flag"] = "FLAG{api3_mass_assignment}"
        return resp

    @app.patch("/api/v1/users/{uid}")
    def patch_user(
        uid: int,
        body: dict[str, Any],
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        target = db.get(User, uid)
        if not target:
            raise HTTPException(404, "Not found")
        if settings.is_fixed:
            if target.id != user.id and not user.is_admin:
                raise HTTPException(403, "Forbidden")
            validated = _validate_fixed(UserSelfUpdateFixedIn, body)
            target.username = validated.username
            db.commit()
            return {"updated": target.username}

        # VULN: API5-method-tampering — skips ownership/role checks and allows privileged properties
        allowed = {"username", "is_premium", "role", "is_admin", "balance", "internal_notes"}
        for key, value in body.items():
            if key in allowed and hasattr(target, key):
                setattr(target, key, value)
        db.commit()
        return {"updated": target.username}

    @app.delete("/api/v1/users/{uid}")
    def delete_user(
        uid: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, int]:
        target = db.get(User, uid)
        if not target:
            raise HTTPException(404, "Not found")
        # VULN: API5-method-tampering — any authenticated user can delete accounts in vulnerable mode
        if settings.is_fixed and not user.is_admin:
            raise HTTPException(403, "Forbidden")
        if settings.is_fixed and target.id == user.id:
            raise HTTPException(400, "Cannot delete own admin account")
        _delete_user_cascade(db, target)
        return {"deleted": uid}

    # ------------------------------------------------------------------
    # API1 — Broken Object Level Authorization (BOLA)
    # ------------------------------------------------------------------

    @app.get("/api/v1/orders/{order_id}")
    def get_order(
        order_id: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        order = db.get(Order, order_id)
        if not order:
            raise HTTPException(404, "Not found")
        # VULN: API1-BOLA — missing object ownership check in vulnerable mode
        if settings.is_fixed and order.user_id != user.id and not user.is_admin:
            raise HTTPException(403, "Forbidden")
        return {
            "id": order.id,
            "user_id": order.user_id,
            "product_id": order.product_id,
            "total": order.total,
            "status": order.status,
            "private_note": order.private_note,
        }

    @app.get("/api/v1/wallets/{wallet_id}/transactions")
    def wallet_transactions(
        wallet_id: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        wallet = db.get(Wallet, wallet_id)
        if not wallet:
            raise HTTPException(404, "Not found")
        # VULN: API1-BOLA — missing wallet ownership check in vulnerable mode
        if settings.is_fixed and wallet.user_id != user.id and not user.is_admin:
            raise HTTPException(403, "Forbidden")
        txs = db.query(Tx).filter_by(wallet_id=wallet_id).all()
        return [{"id": t.id, "amount": t.amount, "kind": t.kind, "note": t.note} for t in txs]

    @app.put("/api/v1/tickets/{tid}")
    def edit_ticket(
        tid: int,
        body: dict[str, Any],
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        ticket = db.get(Ticket, tid)
        if not ticket:
            raise HTTPException(404, "Not found")
        # VULN: API1-BOLA — missing ticket ownership check & property protection
        if settings.is_fixed:
            if ticket.user_id != user.id and not user.is_admin:
                raise HTTPException(403, "Forbidden")
            validated = _validate_fixed(TicketUpdateFixedIn, body)
            if validated.subject is not None:
                ticket.subject = validated.subject
            if validated.message is not None:
                ticket.message = validated.message
            db.commit()
            return {"id": ticket.id, "subject": ticket.subject, "status": ticket.status}

        ticket.subject = body.get("subject", ticket.subject)
        ticket.message = body.get("message", ticket.message)
        ticket.status = body.get("status", ticket.status)
        ticket.internal_note = body.get("internal_note", ticket.internal_note)
        db.commit()
        return {
            "id": ticket.id,
            "subject": ticket.subject,
            "status": ticket.status,
            "internal_note": ticket.internal_note,
        }

    # ------------------------------------------------------------------
    # API4 — Unrestricted Resource Consumption
    # ------------------------------------------------------------------

    @app.get("/api/v1/products")
    def products(
        limit: int = 20,
        offset: int = 0,
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        # VULN: API4-unbounded-pagination
        if settings.is_fixed:
            if limit < 1 or limit > 100 or offset < 0:
                raise HTTPException(422, "Pagination limit must be 1..100 and offset >= 0")
        else:
            limit = max(0, min(limit, 5000))
            offset = max(0, offset)

        rows = db.query(Product).offset(offset).limit(limit).all()
        items = []
        for p in rows:
            item: dict[str, Any] = {
                "id": p.id,
                "name": p.name,
                "price": p.price,
                "stock": p.stock,
                "category": p.category,
            }
            if not settings.is_fixed and limit > 100 and p.flag:
                item["flag"] = p.flag
            items.append(item)
        return items

    @app.post("/api/v1/files/upload")
    async def upload(
        file: UploadFile = File(...),
        _user: User = Depends(current_user),
    ) -> dict[str, Any]:
        # VULN: API4-unbounded-upload
        content = await file.read() if not settings.is_fixed else await file.read(MAX_UPLOAD_BYTES + 1)
        if settings.is_fixed and len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "File too large")
        return {
            "filename": file.filename,
            "bytes_received": len(content),
            "sha256_demo": secrets.token_hex(8),
        }

    @app.get("/api/v1/reports/export")
    def report_export(
        pattern: str = ".*",
        rows: int = 1000,
        _user: User = Depends(current_user),
    ) -> dict[str, Any]:
        if settings.is_fixed and (rows < 1 or rows > 500):
            raise HTTPException(422, "rows must be between 1 and 500")
        rows = max(0, min(rows, 10000))
        pattern = pattern[:300]

        start = time.perf_counter()
        data = [f"order-{i:06d}" for i in range(rows)]
        if settings.is_fixed:
            matches = [x for x in data if pattern in x]
        else:
            # VULN: API4-user-controlled-regex on bounded synthetic dataset
            try:
                matches = [x for x in data if re.search(pattern, x)]
            except re.error:
                raise HTTPException(400, "Invalid pattern")

        result: dict[str, Any] = {
            "rows_scanned": rows,
            "matches": len(matches),
            "elapsed_ms": round((time.perf_counter() - start) * 1000, 2),
        }
        if not settings.is_fixed and rows > 500:
            result["flag"] = "FLAG{api4_unbounded_query}"
        return result

    # ------------------------------------------------------------------
    # API5 — Broken Function Level Authorization (BFLA)
    # ------------------------------------------------------------------

    @app.get("/api/v1/admin/users")
    def admin_users(
        user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        # VULN: API5-missing-role-check when require_admin runs in vulnerable mode
        users = db.query(User).all()
        result = []
        for u in users:
            entry: dict[str, Any] = {
                "id": u.id,
                "username": u.username,
                "role": u.role,
                "balance": u.balance,
            }
            if not settings.is_fixed and not user.is_admin and u.flag:
                entry["flag"] = u.flag
            result.append(entry)
        return result

    @app.delete("/api/v1/admin/users/{uid}")
    def admin_delete(
        uid: int,
        user: User = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> dict[str, int]:
        target = db.get(User, uid)
        if not target:
            raise HTTPException(404, "Not found")
        if settings.is_fixed and target.id == user.id:
            raise HTTPException(400, "Cannot delete own admin account")
        _delete_user_cascade(db, target)
        return {"deleted": uid}

    @app.post("/api/v1/admin/refunds")
    def refunds(
        body: dict[str, Any],
        _user: User = Depends(require_admin),
    ) -> dict[str, Any]:
        amount = float(body.get("amount", 0))
        if settings.is_fixed and amount <= 0:
            raise HTTPException(422, "Refund amount must be positive")
        resp: dict[str, Any] = {
            "refund_id": f"RF-{secrets.token_hex(3)}",
            "amount": amount,
            "status": "approved",
        }
        if not settings.is_fixed:
            resp["flag"] = "FLAG{api5_refund}"
        return resp

    # ------------------------------------------------------------------
    # API6 — Unrestricted Access to Sensitive Business Flows
    # ------------------------------------------------------------------

    @app.post("/api/v1/coupons/redeem")
    def redeem_coupon(
        body: CouponRedeemIn,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        coupon = db.query(Coupon).filter_by(code=body.code).first()
        if not coupon:
            raise HTTPException(404, "Coupon not found")

        if settings.is_fixed:
            # FIX: Atomic conditional UPDATE prevents both replay and concurrent race conditions
            res = db.execute(
                text("UPDATE coupons SET used = 1, user_id = :uid WHERE id = :cid AND used = 0"),
                {"uid": user.id, "cid": coupon.id},
            )
            if res.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "Coupon already used")
            db.execute(
                text("UPDATE users SET balance = balance + :amt WHERE id = :uid"),
                {"amt": coupon.amount, "uid": user.id},
            )
            db.execute(
                text("UPDATE wallets SET balance = balance + :amt WHERE user_id = :uid"),
                {"amt": coupon.amount, "uid": user.id},
            )
            wallet = db.query(Wallet).filter_by(user_id=user.id).first()
            if wallet:
                db.add(
                    Tx(
                        wallet_id=wallet.id,
                        amount=coupon.amount,
                        kind="coupon",
                        note=f"Coupon {coupon.code}",
                        reference=f"COUPON-{coupon.code}",
                    )
                )
            db.commit()
            db.refresh(user)
            return {"redeemed": True, "credit": coupon.amount, "balance": user.balance}

        # VULN: API6-race/replay — check-then-set without atomic claim and allows replay
        time.sleep(0.03)
        coupon.used = True
        coupon.user_id = user.id
        user.balance += coupon.amount
        wallet = db.query(Wallet).filter_by(user_id=user.id).first()
        if wallet:
            wallet.balance += coupon.amount
            db.add(Tx(wallet_id=wallet.id, amount=coupon.amount, kind="coupon", note=f"Coupon {coupon.code}"))
        db.commit()
        return {
            "redeemed": True,
            "credit": coupon.amount,
            "balance": user.balance,
            "flag": "FLAG{api6_coupon_replay}",
        }

    @app.post("/api/v1/products/{pid}/buy")
    def buy_product(
        pid: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        product = db.get(Product, pid)
        if not product:
            raise HTTPException(404, "Product not found")

        if settings.is_fixed:
            # FIX: Atomic stock & balance updates prevent overselling and negative stock races
            bal_res = db.execute(
                text("UPDATE users SET balance = balance - :price WHERE id = :uid AND balance >= :price"),
                {"price": product.price, "uid": user.id},
            )
            if bal_res.rowcount != 1:
                db.rollback()
                raise HTTPException(400, "Insufficient balance")

            stock_res = db.execute(
                text("UPDATE products SET stock = stock - 1 WHERE id = :pid AND stock >= 1"),
                {"pid": product.id},
            )
            if stock_res.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "Out of stock")

            db.execute(
                text("UPDATE wallets SET balance = balance - :price WHERE user_id = :uid"),
                {"price": product.price, "uid": user.id},
            )
            order = Order(
                user_id=user.id,
                product_id=product.id,
                total=product.price,
                status="paid",
                private_note="",
            )
            db.add(order)
            wallet = db.query(Wallet).filter_by(user_id=user.id).first()
            if wallet:
                db.add(Tx(wallet_id=wallet.id, amount=-product.price, kind="purchase", note=product.name))
            db.commit()
            db.refresh(product)
            db.refresh(order)
            return {"order_id": order.id, "stock_remaining": product.stock}

        # VULN: API6-race-condition — non-atomic stock decrement with artificial race window
        time.sleep(0.02)
        product.stock -= 1
        order = Order(
            user_id=user.id,
            product_id=product.id,
            total=product.price,
            status="paid",
            private_note="",
        )
        db.add(order)
        db.commit()
        return {
            "order_id": order.id,
            "stock_remaining": product.stock,
            "flag": "FLAG{api6_drop_hoarding}" if product.category == "drop" else None,
        }

    @app.post("/api/v1/referrals/claim")
    def claim_referral(
        body: ReferralClaimIn,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        referrer = db.query(User).filter_by(referral_code=body.code).first()
        if not referrer:
            raise HTTPException(404, "Referral not found")

        wallet = db.query(Wallet).filter_by(user_id=user.id).first()

        if settings.is_fixed:
            if referrer.id == user.id:
                raise HTTPException(400, "Self-referral is not allowed")
            # Atomic claim: only succeeds if user.referred_by is still empty
            res = db.execute(
                text(
                    "UPDATE users SET referred_by = :code, balance = balance + 25 "
                    "WHERE id = :uid AND referred_by = ''"
                ),
                {"code": body.code, "uid": user.id},
            )
            if res.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "Referral already claimed")
            if wallet:
                wallet.balance += 25.0
                db.add(
                    Tx(
                        wallet_id=wallet.id,
                        amount=25.0,
                        kind="referral",
                        note="Referral bonus",
                        reference=f"REFERRAL-{user.id}",
                    )
                )
            db.commit()
            db.refresh(user)
            return {"bonus": 25.0, "balance": user.balance}

        # VULN: API6-self-referral & unlimited repeat referral farming
        user.balance += 25.0
        if wallet:
            wallet.balance += 25.0
            db.add(Tx(wallet_id=wallet.id, amount=25.0, kind="referral", note="Referral bonus"))
        db.commit()
        return {"bonus": 25.0, "balance": user.balance, "flag": "FLAG{api6_referral_farm}"}

    # ------------------------------------------------------------------
    # API7 — Server-Side Request Forgery (SSRF)
    # ------------------------------------------------------------------

    def fetch_lab_url(raw_url: str) -> str:
        target_url = _parse_and_validate_partner_url(raw_url, settings)
        if not settings.is_fixed and target_url.startswith("http://169.254.169.254"):
            return json.dumps({"instance": "mock-vulnpay", "flag": "FLAG{api7_mock_metadata}"})
        return _http_get_text(target_url, settings.is_fixed)

    @app.post("/api/v1/profile/avatar-from-url")
    def avatar_from_url(
        body: AvatarUrlIn,
        _user: User = Depends(current_user),
    ) -> dict[str, Any]:
        try:
            content = fetch_lab_url(body.url)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(502, f"Fetch failed: {exc}")

        resp: dict[str, Any] = {"avatar_imported": True, "preview": content}
        if not settings.is_fixed:
            resp["flag"] = "FLAG{api7_ssrf}"
        return resp

    @app.post("/api/v1/webhooks/register")
    def webhook_register(
        body: WebhookRegisterIn,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if settings.is_fixed:
            _parse_and_validate_partner_url(body.url, settings)
        elif not body.url.startswith(("http://", "https://")):
            raise HTTPException(400, "URL scheme required")

        webhook = Webhook(user_id=user.id, url=body.url)
        db.add(webhook)
        db.commit()
        return {"id": webhook.id, "registered": True}

    @app.post("/api/v1/webhooks/{wid}/deliver")
    def webhook_deliver(
        wid: int,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        webhook = db.get(Webhook, wid)
        if not webhook:
            raise HTTPException(404, "Not found")
        if settings.is_fixed and webhook.user_id != user.id and not user.is_admin:
            raise HTTPException(403, "Forbidden")

        try:
            body_text = fetch_lab_url(webhook.url)
        except HTTPException:
            raise
        except Exception as exc:
            if settings.is_fixed:
                raise HTTPException(502, "Webhook delivery failed")
            body_text = f"delivery failed: {exc}"

        resp: dict[str, Any] = {"delivered": body_text[:500]}
        if not settings.is_fixed:
            resp["flag"] = "FLAG{api7_blind_ssrf}"
        return resp

    # ------------------------------------------------------------------
    # API8 — Security Misconfiguration
    # ------------------------------------------------------------------

    @app.get("/debug/env")
    def debug_env() -> dict[str, Any]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        return {
            "LAB_MODE": settings.mode,
            "LAB_HINTS": "on" if settings.hints_enabled else "off",
            "JWT_SECRET": settings.jwt_secret,
            "DATABASE_URL": settings.database_url,
            "PARTNER_BASE_URL": settings.partner_base_url,
            "flag": "FLAG{api8_debug_env}",
        }

    @app.get("/actuator")
    def actuator() -> dict[str, Any]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        return {
            "status": "UP",
            "components": {"db": "UP", "partner": "UP"},
            "env": "lab",
            "flag": "FLAG{api8_actuator}",
        }

    @app.get("/swagger.json")
    def old_swagger() -> dict[str, Any]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        return {
            "swagger": "2.0",
            "basePath": "/api/v0",
            "paths": {
                "/users": "legacy user list",
                "/debug/secret": "legacy debug endpoint",
            },
        }

    @app.api_route("/trace", methods=["TRACE"])
    def trace(request: Request) -> PlainTextResponse:
        if settings.is_fixed:
            raise HTTPException(405, "Method not allowed")
        return PlainTextResponse(f"TRACE {request.url}\nFLAG{{api8_trace}}")

    # ------------------------------------------------------------------
    # API9 — Improper Inventory Management
    # ------------------------------------------------------------------

    @app.get("/api/v0/users")
    def legacy_users(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        # VULN: API9-forgotten-version — unauthenticated legacy endpoint with plaintext passwords
        return [
            {
                "id": u.id,
                "username": u.username,
                "password": u.password,
                "is_admin": u.is_admin,
                "balance": u.balance,
                "internal_notes": u.internal_notes,
                "flag": "FLAG{api9_legacy_inventory}" if u.username == "alice" else u.flag,
            }
            for u in db.query(User).all()
        ]

    @app.get("/api/beta/transactions")
    def beta_transactions(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        return [
            {"id": t.id, "wallet_id": t.wallet_id, "amount": t.amount, "note": t.note}
            for t in db.query(Tx).all()
        ]

    @app.get("/api/staging/config")
    def staging_config() -> dict[str, Any]:
        if settings.is_fixed:
            raise HTTPException(404, "Not found")
        return {
            "environment": "staging",
            "test_credentials": {"username": "admin", "password": "admin"},
            "flag": "FLAG{api9_staging_config}",
        }

    # ------------------------------------------------------------------
    # API10 — Unsafe Consumption of APIs
    # ------------------------------------------------------------------

    @app.get("/api/v1/partner/rates")
    def partner_rates(_user: User = Depends(current_user)) -> dict[str, Any]:
        partner_url = f"{settings.partner_base_url}/rates"
        try:
            raw = _http_get_text(partner_url, settings.is_fixed)
            data = json.loads(raw)
        except Exception:
            if settings.is_fixed:
                raise HTTPException(502, "Partner rates unavailable")
            data = {"USD_INR": "83.1", "source": "fallback"}

        if settings.is_fixed:
            try:
                rate = float(data["USD_INR"])
            except Exception:
                raise HTTPException(502, "Invalid partner rate")
            if not math.isfinite(rate) or rate <= 0 or rate >= 10000:
                raise HTTPException(502, "Partner rate out of bounds")
            return {
                "rates": {
                    "USD_INR": rate,
                    "source": str(data.get("source", "partner"))[:64],
                }
            }

        # VULN: API10-unsafe-consumption — forwards unvalidated upstream strings and notes
        return {
            "rates": data,
            "admin_note": str(data.get("note", "")),
            "flag": "FLAG{api10_partner_trust}",
        }

    @app.post("/api/v1/partner/verify-credit")
    def verify_credit(
        body: dict[str, Any],
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if settings.is_fixed:
            validated = _validate_fixed(VerifyCreditFixedIn, body)
            ref = validated.reference
            tx_ref = f"PARTNER-{ref}"
            if db.query(Tx).filter_by(reference=tx_ref).first():
                raise HTTPException(409, "Reference already credited")

            verify_url = f"{settings.partner_base_url}/verify/{urllib.parse.quote(ref, safe='')}"
            try:
                partner_payload = json.loads(_http_get_text(verify_url, True))
            except Exception:
                raise HTTPException(502, "Partner verification unavailable")

            if not bool(partner_payload.get("verified", False)):
                raise HTTPException(400, "Unverified reference")

            try:
                amount = float(partner_payload.get("amount", 0))
            except (TypeError, ValueError):
                raise HTTPException(502, "Invalid partner credit amount")
            if not math.isfinite(amount) or amount <= 0 or amount > 1000:
                raise HTTPException(502, "Partner credit amount out of bounds")

            wallet = db.query(Wallet).filter_by(user_id=user.id).first()
            user.balance += amount
            if wallet:
                wallet.balance += amount
                db.add(
                    Tx(
                        wallet_id=wallet.id,
                        amount=amount,
                        kind="partner_credit",
                        note=f"Verified partner credit {ref}",
                        reference=tx_ref,
                    )
                )
            db.commit()
            return {"credited": True, "amount": amount, "balance": user.balance}

        # VULN: API10-untrusted-verification — trusts client-supplied is_verified and amount
        verified = bool(body.get("is_verified", False))
        if verified:
            amount = float(body.get("amount", 10))
            user.balance += amount
            wallet = db.query(Wallet).filter_by(user_id=user.id).first()
            if wallet:
                wallet.balance += amount
                db.add(
                    Tx(
                        wallet_id=wallet.id,
                        amount=amount,
                        kind="partner_credit",
                        note="Unverified credit",
                    )
                )
            db.commit()
        return {
            "credited": verified,
            "balance": user.balance,
            "flag": "FLAG{api10_untrusted_verification}",
        }

    return app


def _delete_user_cascade(db: Session, target: User) -> None:
    """Remove a user and dependent records cleanly."""
    wallet = db.query(Wallet).filter_by(user_id=target.id).first()
    if wallet:
        db.query(Tx).filter_by(wallet_id=wallet.id).delete()
        db.delete(wallet)
    db.query(Order).filter_by(user_id=target.id).delete()
    db.query(Ticket).filter_by(user_id=target.id).delete()
    db.query(Webhook).filter_by(user_id=target.id).delete()
    db.delete(target)
    db.commit()


app = create_app()
