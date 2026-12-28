"""Admin API routes protected by RBAC and PBAC dependencies."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from app.core.dependencies import (
    get_admin_service,
    require_permissions,
    require_roles,
)
from app.core.rbac import PermissionCode, RoleName
from app.models.user import User
from app.schemas.admin import (
    AdminUpdateRoleRequest,
    AdminUserDetailResponse,
    AdminUserUpdateRequest,
    AuditLogResponse,
)
from app.schemas.common import MessageResponse, PaginatedResponse
from app.services.admin_service import AdminService
from app.utils.request import get_client_ip, get_user_agent

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_roles(RoleName.SUPER_ADMIN, RoleName.ADMIN))],
)

AdminServiceDep = Annotated[AdminService, Depends(get_admin_service)]


@router.get(
    "/users",
    response_model=PaginatedResponse[AdminUserDetailResponse],
    summary="List and search user accounts",
    dependencies=[Depends(require_permissions(PermissionCode.USERS_READ))],
)
async def list_users(
    admin_service: AdminServiceDep,
    search: str | None = Query(default=None, max_length=120),
    is_active: bool | None = Query(default=None),
    is_verified: bool | None = Query(default=None),
    role: RoleName | None = Query(default=None),
    include_deleted: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> PaginatedResponse[AdminUserDetailResponse]:
    users, total, total_pages = await admin_service.list_users(
        search=search,
        is_active=is_active,
        is_verified=is_verified,
        role_name=role.value if role else None,
        include_deleted=include_deleted,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[AdminUserDetailResponse.from_orm_user(u) for u in users],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/users/{user_id}",
    response_model=AdminUserDetailResponse,
    summary="Get detailed user information",
    dependencies=[Depends(require_permissions(PermissionCode.USERS_READ))],
)
async def get_user(
    user_id: uuid.UUID,
    admin_service: AdminServiceDep,
) -> AdminUserDetailResponse:
    user = await admin_service.get_user(user_id)
    return AdminUserDetailResponse.from_orm_user(user)


@router.patch(
    "/users/{user_id}",
    response_model=AdminUserDetailResponse,
    summary="Update a user's attributes (name, active status, verification, unlock)",
)
async def update_user(
    user_id: uuid.UUID,
    payload: AdminUserUpdateRequest,
    request: Request,
    admin_service: AdminServiceDep,
    actor: Annotated[User, Depends(require_permissions(PermissionCode.USERS_UPDATE))],
) -> AdminUserDetailResponse:
    user = await admin_service.update_user(
        actor=actor,
        target_user_id=user_id,
        payload=payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return AdminUserDetailResponse.from_orm_user(user)


@router.delete(
    "/users/{user_id}",
    response_model=MessageResponse,
    summary="Deactivate or permanently delete a user account",
)
async def delete_user(
    user_id: uuid.UUID,
    request: Request,
    admin_service: AdminServiceDep,
    actor: Annotated[User, Depends(require_permissions(PermissionCode.USERS_DEACTIVATE))],
    permanent: bool = Query(default=False, description="Requires SUPER_ADMIN."),
) -> MessageResponse:
    message = await admin_service.delete_user(
        actor=actor,
        target_user_id=user_id,
        permanent=permanent,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return MessageResponse(message=message)


@router.patch(
    "/users/{user_id}/role",
    response_model=AdminUserDetailResponse,
    summary="Replace a user's assigned roles",
)
async def update_user_role(
    user_id: uuid.UUID,
    payload: AdminUpdateRoleRequest,
    request: Request,
    admin_service: AdminServiceDep,
    actor: Annotated[User, Depends(require_permissions(PermissionCode.USERS_MANAGE_ROLES))],
) -> AdminUserDetailResponse:
    user = await admin_service.update_user_roles(
        actor=actor,
        target_user_id=user_id,
        payload=payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return AdminUserDetailResponse.from_orm_user(user)


@router.get(
    "/audit-logs",
    response_model=PaginatedResponse[AuditLogResponse],
    summary="Query security and authentication audit logs",
    dependencies=[Depends(require_permissions(PermissionCode.AUDIT_READ))],
)
async def list_audit_logs(
    admin_service: AdminServiceDep,
    user_id: uuid.UUID | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=80),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> PaginatedResponse[AuditLogResponse]:
    items, total, total_pages = await admin_service.list_audit_logs(
        user_id=user_id,
        event_type=event_type,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[AuditLogResponse.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
