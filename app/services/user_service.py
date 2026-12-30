"""Self-service user profile, password change, account deletion, and session management service."""

import uuid

from fastapi import BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, BadRequestError, NotFoundError
from app.core.redis import RedisManager
from app.core.security import PasswordService
from app.db.base import utcnow
from app.models.session import UserSession
from app.models.user import User
from app.repositories.session_repository import SessionRepository
from app.repositories.token_repository import TokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.user import ChangePasswordRequest, SetPasswordRequest, UpdateProfileRequest
from app.services.audit_service import AuditService
from app.services.email_service import EmailService
from app.services.token_service import TokenService


class UserService:
    """Business logic for authenticated user self-management."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        password_service: PasswordService,
        redis_manager: RedisManager,
        email_service: EmailService,
    ) -> None:
        self.db = session
        self.settings = settings
        self.passwords = password_service
        self.redis = redis_manager
        self.email = email_service
        self.users = UserRepository(session)
        self.sessions = SessionRepository(session)
        self.tokens = TokenRepository(session)
        self.token_service = TokenService(session, settings, redis_manager)
        self.audit = AuditService(session)

    async def update_profile(
        self,
        user: User,
        payload: UpdateProfileRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        updated_fields: list[str] = []
        if payload.name is not None and payload.name != user.name:
            user.name = payload.name
            updated_fields.append("name")

        if updated_fields:
            await self.audit.log(
                event_type="PROFILE_UPDATED",
                user_id=user.id,
                status="SUCCESS",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"fields": updated_fields},
            )
            await self.db.commit()

        return await self.users.get_by_id_with_roles(user.id) or user

    async def change_password(
        self,
        user: User,
        payload: ChangePasswordRequest,
        *,
        current_session_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> int:
        if not user.password_hash:
            raise BadRequestError(
                "Password sign-in is not configured for this account. Sign in with a linked OAuth provider."
            )

        if not self.passwords.verify(payload.current_password, user.password_hash):
            await self.audit.log(
                event_type="PASSWORD_CHANGE_FAILED",
                user_id=user.id,
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "wrong_current_password"},
            )
            await self.db.commit()
            raise AuthenticationError("Current password is incorrect.")

        if self.passwords.verify(payload.new_password, user.password_hash):
            raise BadRequestError("New password must be different from your current password.")

        now = utcnow()
        user.password_hash = self.passwords.hash(payload.new_password)
        user.password_changed_at = now

        exclude_sid = (
            None if self.settings.REVOKE_ALL_SESSIONS_ON_PASSWORD_CHANGE else current_session_id
        )
        revoked_count = await self.token_service.revoke_all_user_sessions(
            user.id,
            reason="password_changed",
            exclude_session_id=exclude_sid,
            invalidate_access_tokens=self.settings.REVOKE_ALL_SESSIONS_ON_PASSWORD_CHANGE,
        )

        await self.audit.log(
            event_type="PASSWORD_CHANGED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"revoked_sessions": revoked_count},
        )
        await self.db.commit()

        await self.email.send_password_changed_email(
            to_email=user.email,
            name=user.name,
            background_tasks=background_tasks,
        )
        return revoked_count

    async def set_password(
        self,
        user: User,
        payload: SetPasswordRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        """Allow an authenticated OAuth-only user (no password yet) to configure a password."""
        if user.password_hash is not None:
            raise BadRequestError(
                "Password sign-in is already configured. Use change-password instead.",
                error_code="password_already_set",
            )
        if not user.is_verified:
            raise BadRequestError(
                "Please verify your email address before setting a password.",
                error_code="email_not_verified",
            )

        now = utcnow()
        user.password_hash = self.passwords.hash(payload.new_password)
        user.password_changed_at = now

        await self.audit.log(
            event_type="PASSWORD_SET",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()

        await self.email.send_password_changed_email(
            to_email=user.email,
            name=user.name,
            background_tasks=background_tasks,
        )

    async def delete_or_deactivate_account(
        self,
        user: User,
        *,
        password: str | None = None,
        permanent: bool = False,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        if password is not None and (
            not user.password_hash or not self.passwords.verify(password, user.password_hash)
        ):
            raise AuthenticationError("Password confirmation failed.")

        await self.token_service.revoke_all_user_sessions(
            user.id,
            reason="account_deleted",
            invalidate_access_tokens=True,
        )

        if permanent or not self.settings.SOFT_DELETE_USERS:
            user_id = user.id
            await self.audit.log(
                event_type="ACCOUNT_DELETED_PERMANENTLY",
                user_id=user_id,
                status="SUCCESS",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            await self.users.delete(user)
            await self.db.commit()
            return "Account permanently deleted."

        await self.tokens.invalidate_user_verification_tokens(user.id)
        await self.tokens.invalidate_user_password_reset_tokens(user.id)

        user.is_active = False
        user.deleted_at = utcnow()
        await self.audit.log(
            event_type="ACCOUNT_DEACTIVATED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()
        return "Account deactivated successfully."

    async def list_sessions(self, user_id: uuid.UUID) -> list[UserSession]:
        return await self.sessions.list_active_sessions(user_id)

    async def revoke_session(
        self,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        target = await self.sessions.get_user_session(session_id, user_id)
        if target is None:
            raise NotFoundError("Session not found.")

        await self.token_service.revoke_single_session(
            user_id=user_id,
            session_id=session_id,
            reason="user_revoked_session",
        )
        await self.audit.log(
            event_type="SESSION_REVOKED",
            user_id=user_id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"session:{session_id}",
        )
        await self.db.commit()
