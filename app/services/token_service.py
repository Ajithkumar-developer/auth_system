"""Token and session lifecycle service with refresh token rotation and reuse detection."""

import uuid
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import InvalidTokenError, TokenExpiredError, TokenReuseError
from app.core.redis import RedisManager
from app.core.security import create_access_token, generate_opaque_token, hash_token
from app.db.base import ensure_utc, utcnow
from app.models.refresh_token import RefreshToken
from app.models.session import UserSession
from app.models.user import User
from app.repositories.session_repository import SessionRepository
from app.repositories.token_repository import TokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.token import TokenResponse
from app.services.audit_service import AuditService


class TokenService:
    """Handles JWT access token minting, opaque refresh token rotation, and reuse detection."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        redis_manager: RedisManager,
    ) -> None:
        self.db = session
        self.settings = settings
        self.redis = redis_manager
        self.tokens = TokenRepository(session)
        self.sessions = SessionRepository(session)
        self.users = UserRepository(session)
        self.audit = AuditService(session)

    async def issue_token_pair(
        self,
        user: User,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_name: str = "Unknown Device",
    ) -> tuple[TokenResponse, UserSession]:
        """Create a new authenticated session, refresh token family, and JWT pair."""
        now = utcnow()
        refresh_expires = now + timedelta(days=self.settings.REFRESH_TOKEN_EXPIRE_DAYS)

        user_session = UserSession(
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            device_name=device_name,
            is_active=True,
            last_used_at=now,
            expires_at=refresh_expires,
        )
        await self.sessions.add(user_session)

        raw_refresh = generate_opaque_token()
        family_id = uuid.uuid4()
        refresh_record = RefreshToken(
            user_id=user.id,
            session_id=user_session.id,
            family_id=family_id,
            token_hash=hash_token(raw_refresh),
            expires_at=refresh_expires,
        )
        await self.tokens.create_refresh_token(refresh_record)

        access_token, _ = create_access_token(
            user_id=user.id,
            email=user.email,
            session_id=user_session.id,
            roles=user.role_names,
            permissions=user.permission_codes,
            settings=self.settings,
        )

        token_response = TokenResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            session_id=user_session.id,
        )
        return token_response, user_session

    async def rotate_refresh_token(
        self,
        raw_refresh_token: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenResponse:
        """Rotate a refresh token; detect reuse and revoke the entire family immediately."""
        token_hash = hash_token(raw_refresh_token)
        stored = await self.tokens.get_refresh_by_hash(token_hash, for_update=True)
        if stored is None:
            raise InvalidTokenError("Invalid refresh token.")

        now = utcnow()
        access_ttl = self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60

        # REUSE DETECTION: token was already revoked or rotated previously
        if stored.revoked_at is not None or stored.replaced_by_id is not None:
            await self.tokens.revoke_family(stored.family_id, reason="reuse_detected")
            await self.sessions.revoke_session(stored.session_id, reason="reuse_detected")
            await self.redis.revoke_session_cache(str(stored.session_id), access_ttl)
            await self.audit.log(
                event_type="REFRESH_TOKEN_REUSE_DETECTED",
                user_id=stored.user_id,
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                resource=f"session:{stored.session_id}",
                metadata={"family_id": str(stored.family_id)},
            )
            await self.db.commit()
            raise TokenReuseError()

        expires_at = ensure_utc(stored.expires_at)
        if expires_at is None or expires_at <= now:
            stored.revoked_at = now
            stored.revoke_reason = "expired"
            await self.sessions.revoke_session(stored.session_id, reason="expired")
            await self.db.commit()
            raise TokenExpiredError("Refresh token has expired.")

        user_session = await self.sessions.get_by_id(stored.session_id)
        if user_session is None or not user_session.is_active or user_session.revoked_at is not None:
            await self.tokens.revoke_family(stored.family_id, reason="session_inactive")
            await self.db.commit()
            raise InvalidTokenError("Session is no longer active.")

        user = await self.users.get_by_id_with_roles(stored.user_id)
        if user is None or not user.is_active or user.deleted_at is not None:
            await self.tokens.revoke_family(stored.family_id, reason="user_inactive")
            await self.sessions.revoke_session(stored.session_id, reason="user_inactive")
            await self.redis.revoke_session_cache(str(stored.session_id), access_ttl)
            await self.db.commit()
            raise InvalidTokenError("User account is inactive.")

        # Mint replacement refresh token within the same family
        new_raw_refresh = generate_opaque_token()
        new_expires = now + timedelta(days=self.settings.REFRESH_TOKEN_EXPIRE_DAYS)
        new_record = RefreshToken(
            user_id=user.id,
            session_id=user_session.id,
            family_id=stored.family_id,
            token_hash=hash_token(new_raw_refresh),
            expires_at=new_expires,
        )
        await self.tokens.create_refresh_token(new_record)

        stored.revoked_at = now
        stored.revoke_reason = "rotated"
        stored.replaced_by_id = new_record.id

        user_session.last_used_at = now
        user_session.expires_at = new_expires
        if ip_address:
            user_session.ip_address = ip_address
        if user_agent:
            user_session.user_agent = user_agent

        access_token, _ = create_access_token(
            user_id=user.id,
            email=user.email,
            session_id=user_session.id,
            roles=user.role_names,
            permissions=user.permission_codes,
            settings=self.settings,
        )

        await self.audit.log(
            event_type="TOKEN_REFRESHED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"session:{user_session.id}",
        )
        await self.db.commit()

        return TokenResponse(
            access_token=access_token,
            refresh_token=new_raw_refresh,
            expires_in=access_ttl,
            session_id=user_session.id,
        )

    async def revoke_all_user_sessions(
        self,
        user_id: uuid.UUID,
        *,
        reason: str = "logout_all",
        exclude_session_id: uuid.UUID | None = None,
        invalidate_access_tokens: bool = True,
    ) -> int:
        """Revoke sessions & refresh tokens and mark Redis revocation markers."""
        access_ttl = self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60 + 60
        session_ids = await self.sessions.revoke_all_for_user(
            user_id,
            reason=reason,
            exclude_session_id=exclude_session_id,
        )
        await self.tokens.revoke_all_for_user(
            user_id,
            reason=reason,
            exclude_session_id=exclude_session_id,
        )
        for sid in session_ids:
            await self.redis.revoke_session_cache(str(sid), access_ttl)

        if invalidate_access_tokens and exclude_session_id is None:
            now_ts = int(utcnow().timestamp())
            await self.redis.set_user_tokens_revoked_after(str(user_id), now_ts, access_ttl)

        return len(session_ids)

    async def revoke_single_session(
        self,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        reason: str = "session_revoked",
        access_jti: str | None = None,
    ) -> bool:
        """Revoke a specific session belonging to user_id."""
        access_ttl = self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60 + 60
        revoked = await self.sessions.revoke_session(session_id, reason=reason)
        await self.tokens.revoke_by_session(session_id, reason=reason)
        if revoked:
            await self.redis.revoke_session_cache(str(session_id), access_ttl)
        if access_jti:
            await self.redis.blacklist_token(access_jti, access_ttl)
        return revoked
