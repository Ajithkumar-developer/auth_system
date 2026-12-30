"""FastAPI dependency injection for DB sessions, services, AuthN, RBAC, and PBAC."""

import uuid
from collections.abc import AsyncGenerator, Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import (
    AccountInactiveError,
    AuthenticationError,
    AuthorizationError,
    InvalidTokenError,
)
from app.core.rbac import PermissionCode, RoleName
from app.core.redis import RedisManager
from app.core.security import PasswordService, decode_access_token
from app.models.user import User
from app.oauth.registry import OAuthProviderRegistry
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.services.admin_service import AdminService
from app.services.auth_service import AuthService
from app.services.email_service import EmailService
from app.services.oauth_service import OAuthService
from app.services.token_service import TokenService
from app.services.user_service import UserService

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified authentication context attached to protected requests."""

    user: User
    session_id: uuid.UUID
    token_jti: str
    token_exp: int
    claims: dict[str, Any]


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_redis_manager(request: Request) -> RedisManager:
    return request.app.state.redis_manager


def get_password_service(request: Request) -> PasswordService:
    return request.app.state.password_service


def get_email_service(request: Request) -> EmailService:
    return request.app.state.email_service


def get_oauth_registry(request: Request) -> OAuthProviderRegistry:
    return request.app.state.oauth_registry


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
RedisDep = Annotated[RedisManager, Depends(get_redis_manager)]
PasswordServiceDep = Annotated[PasswordService, Depends(get_password_service)]
EmailServiceDep = Annotated[EmailService, Depends(get_email_service)]
OAuthRegistryDep = Annotated[OAuthProviderRegistry, Depends(get_oauth_registry)]
DBSessionDep = Annotated[AsyncSession, Depends(get_db)]


def get_auth_service(
    db: DBSessionDep,
    settings: SettingsDep,
    password_service: PasswordServiceDep,
    redis_manager: RedisDep,
    email_service: EmailServiceDep,
) -> AuthService:
    return AuthService(db, settings, password_service, redis_manager, email_service)


def get_token_service(
    db: DBSessionDep,
    settings: SettingsDep,
    redis_manager: RedisDep,
) -> TokenService:
    return TokenService(db, settings, redis_manager)


def get_user_service(
    db: DBSessionDep,
    settings: SettingsDep,
    password_service: PasswordServiceDep,
    redis_manager: RedisDep,
    email_service: EmailServiceDep,
) -> UserService:
    return UserService(db, settings, password_service, redis_manager, email_service)


def get_admin_service(
    db: DBSessionDep,
    settings: SettingsDep,
    redis_manager: RedisDep,
) -> AdminService:
    return AdminService(db, settings, redis_manager)


def get_oauth_service(
    db: DBSessionDep,
    settings: SettingsDep,
    redis_manager: RedisDep,
    registry: OAuthRegistryDep,
) -> OAuthService:
    return OAuthService(db, settings, redis_manager, registry)


async def get_auth_context(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: DBSessionDep,
    settings: SettingsDep,
    redis_manager: RedisDep,
) -> AuthContext:
    """Validate Bearer JWT, revocation cache, active DB session, and active user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing or invalid Authorization header.")

    claims = decode_access_token(credentials.credentials, settings)

    try:
        user_id = uuid.UUID(claims["sub"])
        session_id = uuid.UUID(claims["sid"])
    except (ValueError, KeyError) as exc:
        raise InvalidTokenError("Malformed token identifiers.") from exc

    jti = str(claims["jti"])
    exp = int(claims["exp"])

    # Fast Redis revocation checks keyed by unique token/session IDs
    if await redis_manager.is_token_blacklisted(jti):
        raise InvalidTokenError("Token has been revoked.")
    if await redis_manager.is_session_revoked(str(session_id)):
        raise InvalidTokenError("Session has been revoked.")

    # Verify session is still active in DB
    session_repo = SessionRepository(db)
    user_session = await session_repo.get_user_session(session_id, user_id)
    if user_session is None or not user_session.is_active or user_session.revoked_at is not None:
        raise InvalidTokenError("Session is no longer active.")

    # Verify user exists and is active
    user_repo = UserRepository(db)
    user = await user_repo.get_by_id_with_roles(user_id)
    if user is None or user.deleted_at is not None:
        raise AuthenticationError("User account not found.")
    if not user.is_active:
        raise AccountInactiveError()

    return AuthContext(
        user=user,
        session_id=session_id,
        token_jti=jti,
        token_exp=exp,
        claims=claims,
    )


AuthContextDep = Annotated[AuthContext, Depends(get_auth_context)]


async def get_current_user(auth: AuthContextDep) -> User:
    return auth.user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


def require_roles(*allowed_roles: RoleName | str) -> Callable[..., User]:
    """Reusable RBAC dependency requiring the user to hold at least one listed role."""
    allowed = {r.value if isinstance(r, RoleName) else r.upper() for r in allowed_roles}

    async def _checker(user: CurrentUserDep) -> User:
        user_roles = set(user.role_names)
        if not (user_roles & allowed):
            raise AuthorizationError("Insufficient role privileges for this resource.")
        return user

    return _checker


def require_permissions(*required_permissions: PermissionCode | str) -> Callable[..., User]:
    """Reusable PBAC dependency requiring the user to hold all listed permissions."""
    required = {
        p.value if isinstance(p, PermissionCode) else p for p in required_permissions
    }

    async def _checker(user: CurrentUserDep) -> User:
        # SUPER_ADMIN bypasses individual permission checks
        if user.has_role(RoleName.SUPER_ADMIN.value):
            return user
        user_perms = set(user.permission_codes)
        missing = required - user_perms
        if missing:
            raise AuthorizationError("You lack the required permissions for this action.")
        return user

    return _checker
