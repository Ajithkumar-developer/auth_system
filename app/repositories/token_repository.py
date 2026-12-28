"""Token repository for refresh, email verification, and password reset tokens."""

import uuid

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.refresh_token import RefreshToken
from app.models.verification_token import EmailVerificationToken, PasswordResetToken


class TokenRepository:
    """Async data-access operations for hashed refresh and single-use action tokens."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # --- Refresh Tokens ---

    async def create_refresh_token(self, token: RefreshToken) -> RefreshToken:
        self.session.add(token)
        await self.session.flush()
        return token

    async def get_refresh_by_hash(
        self,
        token_hash: str,
        *,
        for_update: bool = False,
    ) -> RefreshToken | None:
        stmt = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        if for_update:
            stmt = stmt.with_for_update()
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def revoke_family(self, family_id: uuid.UUID, reason: str = "reuse_detected") -> int:
        now = utcnow()
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now, revoke_reason=reason, updated_at=now)
        )
        result = await self.session.execute(stmt)
        await self.session.flush()
        return int(result.rowcount or 0)

    async def revoke_by_session(self, session_id: uuid.UUID, reason: str = "session_revoked") -> int:
        now = utcnow()
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.session_id == session_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now, revoke_reason=reason, updated_at=now)
        )
        result = await self.session.execute(stmt)
        await self.session.flush()
        return int(result.rowcount or 0)

    async def revoke_all_for_user(
        self,
        user_id: uuid.UUID,
        *,
        reason: str = "logout_all",
        exclude_session_id: uuid.UUID | None = None,
    ) -> int:
        now = utcnow()
        stmt = update(RefreshToken).where(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None),
        )
        if exclude_session_id is not None:
            stmt = stmt.where(RefreshToken.session_id != exclude_session_id)
        stmt = stmt.values(revoked_at=now, revoke_reason=reason, updated_at=now)
        result = await self.session.execute(stmt)
        await self.session.flush()
        return int(result.rowcount or 0)

    # --- Email Verification Tokens ---

    async def create_email_verification_token(
        self, token: EmailVerificationToken
    ) -> EmailVerificationToken:
        self.session.add(token)
        await self.session.flush()
        return token

    async def get_email_verification_by_hash(
        self, token_hash: str
    ) -> EmailVerificationToken | None:
        stmt = select(EmailVerificationToken).where(
            EmailVerificationToken.token_hash == token_hash
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def invalidate_user_verification_tokens(self, user_id: uuid.UUID) -> int:
        now = utcnow()
        stmt = (
            update(EmailVerificationToken)
            .where(
                EmailVerificationToken.user_id == user_id,
                EmailVerificationToken.used_at.is_(None),
            )
            .values(used_at=now, updated_at=now)
        )
        result = await self.session.execute(stmt)
        await self.session.flush()
        return int(result.rowcount or 0)

    # --- Password Reset Tokens ---

    async def create_password_reset_token(
        self, token: PasswordResetToken
    ) -> PasswordResetToken:
        self.session.add(token)
        await self.session.flush()
        return token

    async def get_password_reset_by_hash(self, token_hash: str) -> PasswordResetToken | None:
        stmt = select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def invalidate_user_password_reset_tokens(self, user_id: uuid.UUID) -> int:
        now = utcnow()
        stmt = (
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user_id,
                PasswordResetToken.used_at.is_(None),
            )
            .values(used_at=now, updated_at=now)
        )
        result = await self.session.execute(stmt)
        await self.session.flush()
        return int(result.rowcount or 0)
