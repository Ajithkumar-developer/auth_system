"""User profile, password management, account lifecycle, and session routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from app.core.dependencies import (
    AuthContextDep,
    get_user_service,
    require_permissions,
)
from app.core.rbac import PermissionCode
from app.schemas.common import MessageResponse
from app.schemas.token import SessionResponse
from app.schemas.user import (
    ChangePasswordRequest,
    DeleteAccountRequest,
    SetPasswordRequest,
    UpdateProfileRequest,
    UserResponse,
)
from app.services.user_service import UserService
from app.utils.request import get_client_ip, get_user_agent

router = APIRouter(prefix="/users", tags=["Users"])

UserServiceDep = Annotated[UserService, Depends(get_user_service)]


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user profile",
    dependencies=[Depends(require_permissions(PermissionCode.PROFILE_READ))],
)
async def get_me(auth: AuthContextDep) -> UserResponse:
    return UserResponse.from_orm_user(auth.user)


@router.put(
    "/me",
    response_model=UserResponse,
    summary="Update current user profile",
    dependencies=[Depends(require_permissions(PermissionCode.PROFILE_UPDATE))],
)
async def update_me(
    payload: UpdateProfileRequest,
    request: Request,
    auth: AuthContextDep,
    user_service: UserServiceDep,
) -> UserResponse:
    updated = await user_service.update_profile(
        auth.user,
        payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return UserResponse.from_orm_user(updated)


@router.post(
    "/change-password",
    response_model=MessageResponse,
    summary="Change current user's password and revoke existing sessions",
    dependencies=[Depends(require_permissions(PermissionCode.PROFILE_UPDATE))],
)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth: AuthContextDep,
    user_service: UserServiceDep,
) -> MessageResponse:
    revoked = await user_service.change_password(
        auth.user,
        payload,
        current_session_id=auth.session_id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message=f"Password updated successfully ({revoked} session(s) revoked)."
    )


@router.post(
    "/set-password",
    response_model=MessageResponse,
    summary="Set a password for an OAuth-only account that has no password yet",
    dependencies=[Depends(require_permissions(PermissionCode.PROFILE_UPDATE))],
)
async def set_password(
    payload: SetPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth: AuthContextDep,
    user_service: UserServiceDep,
) -> MessageResponse:
    await user_service.set_password(
        auth.user,
        payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message="Password set successfully. You can now sign in with your email and password."
    )


@router.delete(
    "/me",
    response_model=MessageResponse,
    summary="Deactivate or delete current user's account",
    dependencies=[Depends(require_permissions(PermissionCode.PROFILE_DELETE))],
)
async def delete_me(
    request: Request,
    auth: AuthContextDep,
    user_service: UserServiceDep,
    payload: DeleteAccountRequest | None = None,
) -> MessageResponse:
    message = await user_service.delete_or_deactivate_account(
        auth.user,
        password=payload.password if payload else None,
        permanent=payload.permanent if payload else False,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return MessageResponse(message=message)


@router.get(
    "/me/sessions",
    response_model=list[SessionResponse],
    summary="List active sessions for the current user",
    dependencies=[Depends(require_permissions(PermissionCode.SESSIONS_MANAGE))],
)
async def list_my_sessions(
    auth: AuthContextDep,
    user_service: UserServiceDep,
) -> list[SessionResponse]:
    sessions = await user_service.list_sessions(auth.user.id)
    return [
        SessionResponse(
            id=s.id,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            device_name=s.device_name,
            is_active=s.is_active,
            is_current=(s.id == auth.session_id),
            last_used_at=s.last_used_at,
            expires_at=s.expires_at,
            created_at=s.created_at,
        )
        for s in sessions
    ]


@router.delete(
    "/me/sessions/{session_id}",
    response_model=MessageResponse,
    summary="Revoke a specific session belonging to the current user",
    dependencies=[Depends(require_permissions(PermissionCode.SESSIONS_MANAGE))],
)
async def revoke_my_session(
    session_id: uuid.UUID,
    request: Request,
    auth: AuthContextDep,
    user_service: UserServiceDep,
) -> MessageResponse:
    await user_service.revoke_session(
        user_id=auth.user.id,
        session_id=session_id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return MessageResponse(message="Session revoked successfully.")
