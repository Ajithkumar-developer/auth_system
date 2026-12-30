"""Authentication service: registration, verification, login, lockout, logout, password reset."""

import asyncio
import uuid
from datetime import timedelta

from fastapi import BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import (
    AccountInactiveError,
    AccountLockedError,
    AuthenticationError,
    BadRequestError,
    ConflictError,
    EmailNotVerifiedError,
)
from app.core.rbac import RoleName
from app.core.redis import RedisManager
from app.core.security import PasswordService, generate_opaque_token, hash_token
from app.db.base import ensure_utc, utcnow
from app.models.user import User
from app.models.verification_token import EmailVerificationToken, PasswordResetToken
from app.repositories.role_repository import RoleRepository
from app.repositories.token_repository import TokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import LoginRequest, RegisterRequest, ResetPasswordRequest
from app.schemas.token import TokenResponse
from app.services.audit_service import AuditService
from app.services.email_service import EmailService
from app.services.token_service import TokenService
from app.utils.request import parse_device_name


class AuthService:
    """Orchestrates core authentication workflows."""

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
        self.roles = RoleRepository(session)
        self.tokens = TokenRepository(session)
        self.token_service = TokenService(session, settings, redis_manager)
        self.audit = AuditService(session)

    async def register(
        self,
        payload: RegisterRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> User:
        existing_user = await self.users.get_by_email(payload.email, include_deleted=True)
        if existing_user is not None:
            await self.audit.log(
                event_type="REGISTER_DUPLICATE_EMAIL",
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"email": payload.email, "deactivated": existing_user.deleted_at is not None},
            )
            await self.db.commit()
            if existing_user.deleted_at is not None:
                raise ConflictError(
                    "This email belongs to a deactivated account. Please request account reactivation.",
                    error_code="account_deactivated",
                )
            raise ConflictError("An account with this email address already exists.")

        user = User(
            name=payload.name,
            email=payload.email,
            password_hash=self.passwords.hash(payload.password),
            is_active=True,
            is_verified=False,
        )
        await self.users.add(user)

        default_role = await self.roles.get_by_name(RoleName.USER.value)
        if default_role is None:
            raise RuntimeError("Default USER role is missing. Run database seed.")
        await self.roles.assign_role(user_id=user.id, role_id=default_role.id)

        raw_token = await self._create_email_verification_token(user.id)

        await self.audit.log(
            event_type="USER_REGISTERED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"user:{user.id}",
        )
        await self.db.commit()

        await self.email.send_verification_email(
            to_email=user.email,
            name=user.name,
            token=raw_token,
            background_tasks=background_tasks,
        )

        refreshed = await self.users.get_by_id_with_roles(user.id)
        return refreshed or user

    async def login(
        self,
        payload: LoginRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenResponse:
        now = utcnow()
        user = await self.users.get_by_email(payload.email, include_deleted=False)

        if user is None:
            # Equalize timing to mitigate user enumeration
            self.passwords.verify_dummy(payload.password)
            await self.audit.log(
                event_type="LOGIN_FAILED",
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "user_not_found"},
            )
            await self.db.commit()
            raise AuthenticationError("Invalid email or password.")

        locked_until = ensure_utc(user.locked_until)
        if locked_until is not None and locked_until > now:
            remaining = int((locked_until - now).total_seconds())
            await self.audit.log(
                event_type="LOGIN_BLOCKED_LOCKED",
                user_id=user.id,
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"remaining_seconds": remaining},
            )
            await self.db.commit()
            raise AccountLockedError(
                "Account is temporarily locked due to repeated failed login attempts. Please try again later.",
                details={"retry_after_seconds": remaining},
            )

        if not user.password_hash or not self.passwords.verify(payload.password, user.password_hash):
            if not user.password_hash:
                self.passwords.verify_dummy(payload.password)
            await self._handle_failed_login(user, ip_address=ip_address, user_agent=user_agent)
            if self.settings.PROGRESSIVE_DELAY_ENABLED and self.settings.PROGRESSIVE_DELAY_BASE_SECONDS > 0:
                delay = min(
                    self.settings.PROGRESSIVE_DELAY_BASE_SECONDS * (2 ** max(0, user.failed_login_attempts - 1)),
                    self.settings.PROGRESSIVE_DELAY_MAX_SECONDS,
                )
                await asyncio.sleep(delay)
            raise AuthenticationError("Invalid email or password.")

        if not user.is_active:
            await self.audit.log(
                event_type="LOGIN_BLOCKED_INACTIVE",
                user_id=user.id,
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            await self.db.commit()
            raise AccountInactiveError()

        if self.settings.REQUIRE_EMAIL_VERIFICATION and not user.is_verified:
            await self.audit.log(
                event_type="LOGIN_BLOCKED_UNVERIFIED",
                user_id=user.id,
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            await self.db.commit()
            raise EmailNotVerifiedError()

        # Successful login: reset lockout counters and upgrade password hash if parameters changed
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        if self.passwords.needs_rehash(user.password_hash):
            user.password_hash = self.passwords.hash(payload.password)
        await self.redis.client.delete(self.redis.key("login_fail", str(user.id)))

        device_name = parse_device_name(user_agent)
        token_response, user_session = await self.token_service.issue_token_pair(
            user,
            ip_address=ip_address,
            user_agent=user_agent,
            device_name=device_name,
        )

        await self.audit.log(
            event_type="LOGIN_SUCCESS",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"session:{user_session.id}",
        )
        await self.db.commit()
        return token_response

    async def logout(
        self,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        access_jti: str,
        access_exp: int,
        raw_refresh_token: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        now = utcnow()
        remaining_ttl = max(1, access_exp - int(now.timestamp()))
        await self.redis.blacklist_token(access_jti, remaining_ttl)
        await self.redis.revoke_session_cache(str(session_id), remaining_ttl)

        await self.token_service.revoke_single_session(
            user_id=user_id,
            session_id=session_id,
            reason="logout",
            access_jti=access_jti,
        )
        if raw_refresh_token:
            stored = await self.tokens.get_refresh_by_hash(hash_token(raw_refresh_token))
            if stored is not None and stored.user_id == user_id:
                await self.tokens.revoke_family(stored.family_id, reason="logout")

        await self.audit.log(
            event_type="LOGOUT",
            user_id=user_id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"session:{session_id}",
        )
        await self.db.commit()

    async def logout_all(
        self,
        *,
        user_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> int:
        count = await self.token_service.revoke_all_user_sessions(
            user_id,
            reason="logout_all",
            invalidate_access_tokens=True,
        )
        await self.audit.log(
            event_type="LOGOUT_ALL",
            user_id=user_id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"revoked_sessions": count},
        )
        await self.db.commit()
        return count

    async def verify_email(
        self,
        raw_token: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        record = await self.tokens.get_email_verification_by_hash(hash_token(raw_token))
        now = utcnow()
        if record is None or record.used_at is not None:
            raise BadRequestError("Invalid or already used verification token.")

        expires_at = ensure_utc(record.expires_at)
        if expires_at is None or expires_at <= now:
            raise BadRequestError("Verification token has expired.")

        user = await self.users.get_by_id_with_roles(record.user_id)
        if user is None or user.deleted_at is not None:
            raise BadRequestError("Associated account could not be found.")

        record.used_at = now
        user.is_verified = True
        user.verified_at = now
        await self.tokens.invalidate_user_verification_tokens(user.id)

        await self.audit.log(
            event_type="EMAIL_VERIFIED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()
        return user

    async def resend_verification(
        self,
        email: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        user = await self.users.get_by_email(email, include_deleted=False)
        if user is None or user.is_verified or not user.is_active:
            # Always succeed generically to prevent email enumeration
            return

        await self.tokens.invalidate_user_verification_tokens(user.id)
        raw_token = await self._create_email_verification_token(user.id)

        await self.audit.log(
            event_type="VERIFICATION_EMAIL_RESENT",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()

        await self.email.send_verification_email(
            to_email=user.email,
            name=user.name,
            token=raw_token,
            background_tasks=background_tasks,
        )

    async def forgot_password(
        self,
        email: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        user = await self.users.get_by_email(email, include_deleted=False)
        if user is None or not user.is_active:
            # Prevent email enumeration
            return

        await self.tokens.invalidate_user_password_reset_tokens(user.id)
        raw_token = generate_opaque_token()
        expires_at = utcnow() + timedelta(minutes=self.settings.PASSWORD_RESET_EXPIRE_MINUTES)
        await self.tokens.create_password_reset_token(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=expires_at,
                requested_ip=ip_address,
            )
        )
        await self.audit.log(
            event_type="PASSWORD_RESET_REQUESTED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()

        await self.email.send_password_reset_email(
            to_email=user.email,
            name=user.name,
            token=raw_token,
            background_tasks=background_tasks,
        )

    async def reset_password(
        self,
        payload: ResetPasswordRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        now = utcnow()
        record = await self.tokens.get_password_reset_by_hash(hash_token(payload.token))
        if record is None or record.used_at is not None:
            raise BadRequestError("Invalid or already used password reset token.")

        expires_at = ensure_utc(record.expires_at)
        if expires_at is None or expires_at <= now:
            raise BadRequestError("Password reset token has expired.")

        user = await self.users.get_by_id_with_roles(record.user_id)
        if user is None or not user.is_active or user.deleted_at is not None:
            raise BadRequestError("Account is not available for password reset.")

        user.password_hash = self.passwords.hash(payload.new_password)
        user.password_changed_at = now
        user.failed_login_attempts = 0
        user.locked_until = None
        record.used_at = now
        await self.tokens.invalidate_user_password_reset_tokens(user.id)

        revoked_count = await self.token_service.revoke_all_user_sessions(
            user.id,
            reason="password_reset",
            invalidate_access_tokens=True,
        )

        await self.audit.log(
            event_type="PASSWORD_RESET_COMPLETED",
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

    async def request_reactivation(
        self,
        email: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        user = await self.users.get_by_email(email, include_deleted=True)
        # Only self-deactivated/soft-deleted accounts (deleted_at is set) may self-reactivate.
        # Active accounts and admin-suspended accounts (is_active=False, deleted_at=None) are ignored.
        if user is None or user.deleted_at is None:
            return

        await self.tokens.invalidate_user_verification_tokens(user.id)
        raw_token = await self._create_email_verification_token(user.id)

        await self.audit.log(
            event_type="REACTIVATION_REQUESTED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()

        await self.email.send_reactivation_email(
            to_email=user.email,
            name=user.name,
            token=raw_token,
            background_tasks=background_tasks,
        )

    async def confirm_reactivation(
        self,
        raw_token: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        record = await self.tokens.get_email_verification_by_hash(hash_token(raw_token))
        now = utcnow()
        if record is None or record.used_at is not None:
            raise BadRequestError("Invalid or already used reactivation token.")

        expires_at = ensure_utc(record.expires_at)
        if expires_at is None or expires_at <= now:
            raise BadRequestError("Reactivation token has expired.")

        user = await self.users.get_by_id_with_roles(record.user_id)
        if user is None or user.deleted_at is None:
            raise BadRequestError("Account is not eligible for reactivation.")

        record.used_at = now
        user.is_active = True
        user.deleted_at = None
        user.is_verified = True
        user.verified_at = user.verified_at or now
        user.failed_login_attempts = 0
        user.locked_until = None
        await self.tokens.invalidate_user_verification_tokens(user.id)

        await self.audit.log(
            event_type="ACCOUNT_REACTIVATED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self.db.commit()
        return user

    async def _create_email_verification_token(self, user_id: uuid.UUID) -> str:
        raw_token = generate_opaque_token()
        expires_at = utcnow() + timedelta(hours=self.settings.EMAIL_VERIFICATION_EXPIRE_HOURS)
        await self.tokens.create_email_verification_token(
            EmailVerificationToken(
                user_id=user_id,
                token_hash=hash_token(raw_token),
                expires_at=expires_at,
            )
        )
        return raw_token

    async def _handle_failed_login(
        self,
        user: User,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        now = utcnow()
        user.failed_login_attempts += 1
        fail_key = self.redis.key("login_fail", str(user.id))
        await self.redis.client.incr(fail_key)
        await self.redis.client.expire(fail_key, self.settings.LOCKOUT_DURATION_MINUTES * 60)

        locked = False
        if user.failed_login_attempts >= self.settings.MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=self.settings.LOCKOUT_DURATION_MINUTES)
            locked = True

        await self.audit.log(
            event_type="ACCOUNT_LOCKED" if locked else "LOGIN_FAILED",
            user_id=user.id,
            status="FAILURE",
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"attempts": user.failed_login_attempts},
        )
        await self.db.commit()
