"""Repository for external OAuthAccount records."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.oauth_account import OAuthAccount
from app.repositories.base import BaseRepository


class OAuthAccountRepository(BaseRepository[OAuthAccount]):
    """Async data-access operations for linked OAuth/OIDC identities."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session, OAuthAccount)

    async def get_by_provider_identity(
        self,
        provider: str,
        provider_user_id: str,
    ) -> OAuthAccount | None:
        stmt = select(OAuthAccount).where(
            OAuthAccount.provider == provider.strip().lower(),
            OAuthAccount.provider_user_id == provider_user_id,
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def get_user_provider_account(
        self,
        user_id: uuid.UUID,
        provider: str,
    ) -> OAuthAccount | None:
        stmt = select(OAuthAccount).where(
            OAuthAccount.user_id == user_id,
            OAuthAccount.provider == provider.strip().lower(),
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_for_user(self, user_id: uuid.UUID) -> list[OAuthAccount]:
        stmt = (
            select(OAuthAccount)
            .where(OAuthAccount.user_id == user_id)
            .order_by(OAuthAccount.created_at.asc())
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def count_for_user(self, user_id: uuid.UUID) -> int:
        stmt = select(func.count(OAuthAccount.id)).where(OAuthAccount.user_id == user_id)
        return int((await self.session.execute(stmt)).scalar_one() or 0)
