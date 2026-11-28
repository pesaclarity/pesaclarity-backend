"""Request and response bodies for the auth API."""

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

DeviceName = Field(min_length=1, max_length=64, examples=["Tecno Spark 20"])


class EmailStartRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254, examples=["wanjiku@example.com"])


class EmailStartResponse(BaseModel):
    challenge_id: uuid.UUID
    expires_in: int


class EmailVerifyRequest(BaseModel):
    challenge_id: uuid.UUID
    code: str = Field(pattern=r"^\d{6,8}$")
    device_name: str = DeviceName


class GoogleSignInRequest(BaseModel):
    id_token: str = Field(min_length=1, max_length=4096)
    device_name: str = DeviceName


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=256)
    # The token the app rotates to, made on the phone: at least the 32 random bytes of ours,
    # URL-safe. Lets the app ask again when our answer never reached it.
    next_refresh_token: str | None = Field(
        default=None, min_length=43, max_length=128, pattern=r"^[A-Za-z0-9_-]+$"
    )


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    account_id: uuid.UUID
    device_id: uuid.UUID


class DeviceOut(BaseModel):
    id: uuid.UUID
    name: str
    created_at: datetime
    last_seen_at: datetime
    current: bool
