"""User repository with eager role/permission loading and safe search/filtering."""

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.role import Role, UserRole
from app.models.user import User
from app.repositories.base import BaseRepository


class UserRepository(BaseRepository[User]):
    """Async data-access operations for User entities."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session, User)

    @staticmethod
    def _user_options():
        return (
            selectinload(User.roles).selectinload(Role.permissions),
            selectinload(User.user_roles),
        )

    async def get_by_id_with_roles(self, user_id: uuid.UUID) -> User | None:
        stmt = select(User).where(User.id == user_id).options(*self._user_options())
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_email(self, email: str, *, include_deleted: bool = False) -> User | None:
        normalized = email.strip().lower()
        stmt = select(User).where(User.email == normalized).options(*self._user_options())
        if not include_deleted:
            stmt = stmt.where(User.deleted_at.is_(None))
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def email_exists(self, email: str) -> bool:
        normalized = email.strip().lower()
        stmt = select(func.count(User.id)).where(User.email == normalized)
        result = await self.session.execute(stmt)
        return (result.scalar_one() or 0) > 0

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
    ) -> tuple[list[User], int]:
        """Paginated, filtered, SQL-injection-safe user query."""
        stmt = select(User).options(*self._user_options())
        count_stmt = select(func.count(func.distinct(User.id)))

        filters = []
        if not include_deleted:
            filters.append(User.deleted_at.is_(None))
        if is_active is not None:
            filters.append(User.is_active.is_(is_active))
        if is_verified is not None:
            filters.append(User.is_verified.is_(is_verified))
        if search:
            pattern = f"%{search.strip().lower()}%"
            filters.append(
                or_(
                    func.lower(User.email).like(pattern),
                    func.lower(User.name).like(pattern),
                )
            )

        if role_name:
            stmt = stmt.join(UserRole, User.id == UserRole.user_id).join(
                Role, Role.id == UserRole.role_id
            )
            count_stmt = count_stmt.join(UserRole, User.id == UserRole.user_id).join(
                Role, Role.id == UserRole.role_id
            )
            filters.append(Role.name == role_name.upper())

        if filters:
            stmt = stmt.where(*filters)
            count_stmt = count_stmt.where(*filters)

        total_result = await self.session.execute(count_stmt)
        total = int(total_result.scalar_one() or 0)

        offset = (page - 1) * page_size
        stmt = stmt.distinct().order_by(User.created_at.desc()).offset(offset).limit(page_size)
        rows_result = await self.session.execute(stmt)
        users = list(rows_result.scalars().unique().all())
        return users, total
