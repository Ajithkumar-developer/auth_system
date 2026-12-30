"""User profile and password-change schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import get_settings
from app.utils.validators import sanitize_name, validate_password_strength


class UserResponse(BaseModel):
    """Safe public/self user representation (never includes password or token hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    is_active: bool
    is_verified: bool
    has_password: bool = True
    verified_at: datetime | None = None
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    last_login_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_orm_user(cls, user) -> "UserResponse":
        return cls(
            id=user.id,
            name=user.name,
            email=user.email,
            is_active=user.is_active,
            is_verified=user.is_verified,
            has_password=bool(user.password_hash),
            verified_at=user.verified_at,
            roles=user.role_names,
            permissions=user.permission_codes,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
            updated_at=user.updated_at,
        )


class UpdateProfileRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return sanitize_name(value)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str) -> str:
        settings = get_settings()
        return validate_password_strength(
            value,
            min_length=settings.MIN_PASSWORD_LENGTH,
            max_length=settings.MAX_PASSWORD_LENGTH,
        )


class SetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str) -> str:
        settings = get_settings()
        return validate_password_strength(
            value,
            min_length=settings.MIN_PASSWORD_LENGTH,
            max_length=settings.MAX_PASSWORD_LENGTH,
        )


class DeleteAccountRequest(BaseModel):
    """Optional confirmation password for self-deletion/deactivation."""

    password: str | None = Field(default=None, min_length=1, max_length=128)
    permanent: bool = Field(
        default=False,
        description="If true and permitted, permanently delete; otherwise soft-delete/deactivate.",
    )
