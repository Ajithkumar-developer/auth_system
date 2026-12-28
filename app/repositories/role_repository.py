"""Role and permission repository."""

import uuid

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.role import Permission, Role, UserRole
from app.repositories.base import BaseRepository


class RoleRepository(BaseRepository[Role]):
    """Async data-access operations for RBAC roles and assignments."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session, Role)

    async def get_by_name(self, name: str) -> Role | None:
        stmt = (
            select(Role)
            .where(Role.name == name.upper())
            .options(selectinload(Role.permissions))
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_all(self) -> list[Role]:
        stmt = select(Role).options(selectinload(Role.permissions)).order_by(Role.name.asc())
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def list_permissions(self) -> list[Permission]:
        stmt = select(Permission).order_by(Permission.code.asc())
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def assign_role(
        self,
        *,
        user_id: uuid.UUID,
        role_id: uuid.UUID,
        assigned_by: uuid.UUID | None = None,
    ) -> UserRole:
        stmt = select(UserRole).where(
            UserRole.user_id == user_id,
            UserRole.role_id == role_id,
        )
        existing = (await self.session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            return existing

        user_role = UserRole(user_id=user_id, role_id=role_id, assigned_by=assigned_by)
        self.session.add(user_role)
        await self.session.flush()
        return user_role

    async def replace_user_roles(
        self,
        *,
        user_id: uuid.UUID,
        role_ids: list[uuid.UUID],
        assigned_by: uuid.UUID | None = None,
    ) -> None:
        await self.session.execute(delete(UserRole).where(UserRole.user_id == user_id))
        for role_id in dict.fromkeys(role_ids):
            self.session.add(UserRole(user_id=user_id, role_id=role_id, assigned_by=assigned_by))
        await self.session.flush()
