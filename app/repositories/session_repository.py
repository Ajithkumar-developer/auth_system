"""UserSession repository for active device tracking and revocation."""

import uuid
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.session import UserSession
from app.repositories.base import BaseRepository


class SessionRepository(BaseRepository[UserSession]):
    """Async data-access operations for UserSession records."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session, UserSession)

    async def get_user_session(self, session_id: uuid.UUID, user_id: uuid.UUID) -> UserSession | None:
        stmt = select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_active_sessions(self, user_id: uuid.UUID, now: datetime | None = None) -> list[UserSession]:
        current_time = now or utcnow()
        stmt = (
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.is_active.is_(True),
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > current_time,
            )
            .order_by(UserSession.last_used_at.desc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def revoke_session(self, session_id: uuid.UUID, reason: str = "logout") -> bool:
        now = utcnow()
        stmt = (
            update(UserSession)
            .where(UserSession.id == session_id, UserSession.is_active.is_(True))
            .values(is_active=False, revoked_at=now, revoke_reason=reason, updated_at=now)
        )
        result = await self.session.execute(stmt)
        await self.session.flush()
        return (result.rowcount or 0) > 0

    async def revoke_all_for_user(
        self,
        user_id: uuid.UUID,
        *,
        reason: str = "logout_all",
        exclude_session_id: uuid.UUID | None = None,
    ) -> list[uuid.UUID]:
        now = utcnow()
        find_stmt = select(UserSession.id).where(
            UserSession.user_id == user_id,
            UserSession.is_active.is_(True),
        )
        if exclude_session_id is not None:
            find_stmt = find_stmt.where(UserSession.id != exclude_session_id)
        session_ids = list((await self.session.execute(find_stmt)).scalars().all())

        if session_ids:
            upd_stmt = (
                update(UserSession)
                .where(UserSession.id.in_(session_ids))
                .values(is_active=False, revoked_at=now, revoke_reason=reason, updated_at=now)
            )
            await self.session.execute(upd_stmt)
            await self.session.flush()
        return session_ids
