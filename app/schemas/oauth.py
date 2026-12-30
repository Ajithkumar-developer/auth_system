"""Pydantic v2 schemas for OAuth 2.0 / OIDC endpoints."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class OAuthAccountResponse(BaseModel):
    """Public representation of a linked OAuth/OIDC identity (never exposes tokens)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    provider: str
    provider_user_id: str
    email: str | None = None
    created_at: datetime
    updated_at: datetime


class OAuthAuthorizationResponse(BaseModel):
    """Authorization redirect URL returned for SPA/API-initiated login or linking flows."""

    provider: str
    authorization_url: str
    mode: str = "login"


class OAuthLinkResultResponse(BaseModel):
    """Response after completing explicit OAuth account linking."""

    message: str
    account: OAuthAccountResponse


class OAuthUnlinkResponse(BaseModel):
    """Response after unlinking an OAuth provider from the user's account."""

    message: str
    provider: str
    provider_token_revoked: bool = False
