"""Pydantic request and response schemas."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class FlagIn(BaseModel):
    flag: str = Field(..., min_length=1, max_length=128)


class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ResetPasswordIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    otp: str = Field(..., min_length=1, max_length=16)
    new_password: str = Field(..., min_length=1, max_length=128)


class UserPublicOut(BaseModel):
    id: int
    username: str
    is_premium: bool


class UserSelfUpdateFixedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=2, max_length=64)


class TicketUpdateFixedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: Optional[str] = Field(default=None, min_length=1, max_length=120)
    message: Optional[str] = Field(default=None, min_length=1, max_length=2000)


class RefundIn(BaseModel):
    amount: float = Field(..., gt=0, le=10000)
    reason: Optional[str] = Field(default="customer_request", max_length=200)


class CouponRedeemIn(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)


class ReferralClaimIn(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)


class AvatarUrlIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=500)


class WebhookRegisterIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=500)


class VerifyCreditFixedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference: str = Field(..., min_length=3, max_length=64)
