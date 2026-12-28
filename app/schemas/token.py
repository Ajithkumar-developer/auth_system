"""Token and session response schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TokenResponse(BaseModel):
    """Issued access and refresh token pair."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Access token lifetime in seconds.")
    session_id: uuid.UUID


class RefreshTokenRequest(BaseModel):
    """Refresh token rotation payload."""

    refresh_token: str = Field(..., min_length=16, max_length=512)


class LogoutRequest(BaseModel):
    """Optional refresh token payload for logout."""

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)


class SessionResponse(BaseModel):
    """Active user session metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    ip_address: str | None = None
    user_agent: str | None = None
    device_name: str
    is_active: bool
    is_current: bool = False
    last_used_at: datetime
    expires_at: datetime
    created_at: datetime
