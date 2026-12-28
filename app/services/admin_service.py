"""Administrative user management, role assignment, and audit query service."""

import math
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AuthorizationError, BadRequestError, NotFoundError
from app.core.rbac import RoleName
from app.core.redis import RedisManager
from app.db.base import utcnow
from app.models.audit_log import AuditLog
from app.models.user import User
from app.repositories.audit_repository import AuditRepository
from app.repositories.role_repository import RoleRepository
from app.repositories.user_repository import UserRepository
from app.schemas.admin import AdminUpdateRoleRequest, AdminUserUpdateRequest
from app.services.audit_service import AuditService
from app.services.token_service import TokenService


class AdminService:
    """Business logic for authorized administrators managing users, roles, and audit trails."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        redis_manager: RedisManager,
    ) -> None:
        self.db = session
        self.settings = settings
        self.redis = redis_manager
        self.users = UserRepository(session)
        self.roles = RoleRepository(session)
        self.audits = AuditRepository(session)
        self.token_service = TokenService(session, settings, redis_manager)
        self.audit = AuditService(session)

    async def list_users(
        self,
        *,
        search: str | None = None,
        is_active: bool | None = None,
        is_verified: bool | None = None,
        role_name: str | None = None,
        include_deleted: bool = False,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[User], int, int]:
        users, total = await self.users.list_users(
            search=search,
            is_active=is_active,
            is_verified=is_verified,
            role_name=role_name,
            include_deleted=include_deleted,
            page=page,
            page_size=page_size,
        )
        total_pages = max(1, math.ceil(total / page_size)) if total else 1
        return users, total, total_pages

    async def get_user(self, user_id: uuid.UUID) -> User:
        user = await self.users.get_by_id_with_roles(user_id)
        if user is None:
            raise NotFoundError("User not found.")
        return user

    async def update_user(
        self,
        *,
        actor: User,
        target_user_id: uuid.UUID,
        payload: AdminUserUpdateRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        target = await self.get_user(target_user_id)
        self._guard_superuser_target(actor, target)

        changes: dict[str, object] = {}
        if payload.name is not None and payload.name != target.name:
            target.name = payload.name
            changes["name"] = payload.name
        if payload.is_active is not None and payload.is_active != target.is_active:
            if target.id == actor.id and not payload.is_active:
                raise BadRequestError("Administrators cannot deactivate their own account.")
            target.is_active = payload.is_active
            changes["is_active"] = payload.is_active
            if not payload.is_active:
                await self.token_service.revoke_all_user_sessions(
                    target.id,
                    reason="admin_deactivated",
                    invalidate_access_tokens=True,
                )
        if payload.is_verified is not None and payload.is_verified != target.is_verified:
            target.is_verified = payload.is_verified
            target.verified_at = utcnow() if payload.is_verified else None
            changes["is_verified"] = payload.is_verified
        if payload.unlock_account:
            target.failed_login_attempts = 0
            target.locked_until = None
            await self.redis.client.delete(self.redis.key("login_fail", str(target.id)))
            changes["unlocked"] = True

        await self.audit.log(
            event_type="ADMIN_USER_UPDATED",
            user_id=actor.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"user:{target.id}",
            metadata={"changes": changes},
        )
        await self.db.commit()
        return await self.get_user(target.id)

    async def delete_user(
        self,
        *,
        actor: User,
        target_user_id: uuid.UUID,
        permanent: bool = False,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        if actor.id == target_user_id:
            raise BadRequestError("Administrators cannot delete their own account via this endpoint.")

        target = await self.get_user(target_user_id)
        self._guard_superuser_target(actor, target)

        await self.token_service.revoke_all_user_sessions(
            target.id,
            reason="admin_deleted",
            invalidate_access_tokens=True,
        )

        if permanent:
            if not actor.has_role(RoleName.SUPER_ADMIN.value):
                raise AuthorizationError("Only SUPER_ADMIN can permanently delete accounts.")
            await self.users.delete(target)
            event_type = "ADMIN_USER_DELETED_PERMANENTLY"
            message = "User permanently deleted."
        else:
            target.is_active = False
            target.deleted_at = utcnow()
            event_type = "ADMIN_USER_DEACTIVATED"
            message = "User deactivated successfully."

        await self.audit.log(
            event_type=event_type,
            user_id=actor.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"user:{target_user_id}",
        )
        await self.db.commit()
        return message

    async def update_user_roles(
        self,
        *,
        actor: User,
        target_user_id: uuid.UUID,
        payload: AdminUpdateRoleRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        target = await self.get_user(target_user_id)
        self._guard_superuser_target(actor, target)

        requested_names = [role.value for role in payload.roles]
        if (
            RoleName.SUPER_ADMIN.value in requested_names
            and not actor.has_role(RoleName.SUPER_ADMIN.value)
        ):
            raise AuthorizationError("Only SUPER_ADMIN can assign the SUPER_ADMIN role.")

        if actor.id == target.id and RoleName.SUPER_ADMIN.value in actor.role_names:
            if RoleName.SUPER_ADMIN.value not in requested_names:
                raise BadRequestError("SUPER_ADMIN cannot remove their own SUPER_ADMIN role.")

        role_ids: list[uuid.UUID] = []
        for name in requested_names:
            role = await self.roles.get_by_name(name)
            if role is None:
                raise BadRequestError(f"Role '{name}' does not exist.")
            role_ids.append(role.id)

        old_roles = target.role_names
        await self.roles.replace_user_roles(
            user_id=target.id,
            role_ids=role_ids,
            assigned_by=actor.id,
        )
        self.db.expire(target, ["roles", "user_roles"])

        await self.audit.log(
            event_type="ADMIN_USER_ROLES_UPDATED",
            user_id=actor.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"user:{target.id}",
            metadata={"old_roles": old_roles, "new_roles": sorted(set(requested_names))},
        )
        await self.db.commit()
        return await self.get_user(target.id)

    async def list_audit_logs(
        self,
        *,
        user_id: uuid.UUID | None = None,
        event_type: str | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> tuple[list[AuditLog], int, int]:
        items, total = await self.audits.list_logs(
            user_id=user_id,
            event_type=event_type,
            page=page,
            page_size=page_size,
        )
        total_pages = max(1, math.ceil(total / page_size)) if total else 1
        return items, total, total_pages

    @staticmethod
    def _guard_superuser_target(actor: User, target: User) -> None:
        if target.has_role(RoleName.SUPER_ADMIN.value) and not actor.has_role(
            RoleName.SUPER_ADMIN.value
        ):
            raise AuthorizationError("Only SUPER_ADMIN can modify a SUPER_ADMIN account.")
