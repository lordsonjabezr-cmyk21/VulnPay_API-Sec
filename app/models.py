"""SQLAlchemy ORM models for the VulnPay lab domain."""

from __future__ import annotations

from sqlalchemy import Boolean, Column, Float, ForeignKey, Integer, String, Text

from app.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False, index=True)
    password = Column(String, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="user", nullable=False)
    is_admin = Column(Boolean, default=False, nullable=False)
    is_premium = Column(Boolean, default=False, nullable=False)
    balance = Column(Float, default=0.0, nullable=False)
    internal_notes = Column(Text, default="", nullable=False)
    referral_code = Column(String, unique=True, nullable=False)
    referred_by = Column(String, default="", nullable=False)
    flag = Column(String, default="", nullable=False)


class Wallet(Base):
    __tablename__ = "wallets"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    balance = Column(Float, default=0.0, nullable=False)


class Tx(Base):
    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True)
    wallet_id = Column(Integer, ForeignKey("wallets.id"), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    kind = Column(String, nullable=False)
    note = Column(String, default="", nullable=False)
    reference = Column(String, nullable=True, index=True)


class Product(Base):
    __tablename__ = "products"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    price = Column(Float, nullable=False)
    stock = Column(Integer, nullable=False)
    category = Column(String, default="general", nullable=False)
    flag = Column(String, default="", nullable=False)


class Order(Base):
    __tablename__ = "orders"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    product_id = Column(Integer, ForeignKey("products.id"), nullable=False)
    total = Column(Float, nullable=False)
    status = Column(String, nullable=False)
    private_note = Column(String, default="", nullable=False)


class Ticket(Base):
    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    subject = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String, nullable=False)
    internal_note = Column(String, default="", nullable=False)


class Coupon(Base):
    __tablename__ = "coupons"

    id = Column(Integer, primary_key=True)
    code = Column(String, unique=True, nullable=False)
    amount = Column(Float, nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    user_id = Column(Integer, default=0, nullable=False)


class Webhook(Base):
    __tablename__ = "webhooks"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    url = Column(String, nullable=False)
    active = Column(Boolean, default=True, nullable=False)


class LabFlag(Base):
    __tablename__ = "flags"

    id = Column(Integer, primary_key=True)
    category = Column(String, nullable=False, index=True)
    flag = Column(String, unique=True, nullable=False)
    description = Column(String, default="", nullable=False)
    captured = Column(Boolean, default=False, nullable=False)


class Counter(Base):
    __tablename__ = "counters"

    key = Column(String, primary_key=True)
    value = Column(Integer, default=0, nullable=False)
    meta = Column(String, default="", nullable=False)
