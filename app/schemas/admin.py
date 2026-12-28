"""Admin management and audit log schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.rbac import RoleName
from app.utils.validators import sanitize_name


class AdminUserUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    is_active: bool | None = None
    is_verified: bool | None = None
    unlock_account: bool = False

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return sanitize_name(value)


class AdminUpdateRoleRequest(BaseModel):
    roles: list[RoleName] = Field(..., min_length=1, description="New set of roles for the user.")


class AdminUserDetailResponse(BaseModel):
    """Extended user representation for authorized administrators."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    is_active: bool
    is_verified: bool
    verified_at: datetime | None = None
    failed_login_attempts: int
    locked_until: datetime | None = None
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    last_login_at: datetime | None = None
    password_changed_at: datetime | None = None
    deleted_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_orm_user(cls, user) -> "AdminUserDetailResponse":
        return cls(
            id=user.id,
            name=user.name,
            email=user.email,
            is_active=user.is_active,
            is_verified=user.is_verified,
            verified_at=user.verified_at,
            failed_login_attempts=user.failed_login_attempts,
            locked_until=user.locked_until,
            roles=user.role_names,
            permissions=user.permission_codes,
            last_login_at=user.last_login_at,
            password_changed_at=user.password_changed_at,
            deleted_at=user.deleted_at,
            created_at=user.created_at,
            updated_at=user.updated_at,
        )


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None = None
    event_type: str
    status: str
    ip_address: str | None = None
    user_agent: str | None = None
    resource: str | None = None
    metadata_json: dict[str, Any] | None = None
    created_at: datetime
