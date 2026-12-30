"""Centralized OAuth 2.0 / OIDC identity management service."""

import base64
import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlencode, urlparse

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import (
    AccountInactiveError,
    AuthenticationError,
    BadRequestError,
    ConflictError,
    NotFoundError,
)
from app.core.rbac import RoleName
from app.core.redis import RedisManager
from app.core.security import generate_opaque_token, hash_token
from app.db.base import utcnow
from app.models.oauth_account import OAuthAccount
from app.models.user import User
from app.oauth.base import (
    OAuthIdentity,
    OAuthProvider,
    compute_code_challenge,
    generate_code_verifier,
)
from app.oauth.registry import OAuthProviderRegistry
from app.repositories.oauth_repository import OAuthAccountRepository
from app.repositories.role_repository import RoleRepository
from app.repositories.user_repository import UserRepository
from app.schemas.token import TokenResponse
from app.services.audit_service import AuditService
from app.services.token_service import TokenService
from app.utils.request import parse_device_name

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class OAuthCallbackResult:
    """Result returned by handle_callback for either login or explicit account linking."""

    mode: Literal["login", "link"]
    provider: str
    frontend_redirect_url: str | None
    token_response: TokenResponse | None = None
    linked_account: OAuthAccount | None = None


class OAuthService:
    """Orchestrates state, PKCE, nonce, OIDC validation, identity linking, and app sessions."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        redis_manager: RedisManager,
        registry: OAuthProviderRegistry,
    ) -> None:
        self.db = session
        self.settings = settings
        self.redis = redis_manager
        self.registry = registry
        self.users = UserRepository(session)
        self.roles = RoleRepository(session)
        self.oauth_accounts = OAuthAccountRepository(session)
        self.token_service = TokenService(session, settings, redis_manager)
        self.audit = AuditService(session)

    # --- Token encryption helper for optional revocation storage ---

    def _fernet(self) -> Fernet:
        key_material = hashlib.sha256(
            f"oauth-revocation:{self.settings.jwt_signing_key}".encode()
        ).digest()
        return Fernet(base64.urlsafe_b64encode(key_material))

    async def _store_revocation_token(
        self,
        *,
        user_id: uuid.UUID,
        provider: str,
        token: str | None,
        expires_in: int | None,
    ) -> None:
        if not self.settings.OAUTH_STORE_REVOCATION_TOKENS or not token:
            return
        ttl = int(expires_in) if expires_in and expires_in > 0 else 86400
        encrypted = self._fernet().encrypt(token.encode("utf-8")).decode("ascii")
        await self.redis.client.set(
            self.redis.key("oauth_revoke", str(user_id), provider),
            encrypted,
            ex=ttl,
        )

    async def _pop_revocation_token(self, *, user_id: uuid.UUID, provider: str) -> str | None:
        key = self.redis.key("oauth_revoke", str(user_id), provider)
        encrypted = await self.redis.client.get(key)
        await self.redis.client.delete(key)
        if not encrypted:
            return None
        try:
            return self._fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
        except InvalidToken:
            return None

    # --- Open-redirect validation ---

    def _allowed_origins(self) -> set[tuple[str, str]]:
        candidates = [
            self.settings.FRONTEND_URL,
            *self.settings.CORS_ORIGINS,
            *self.settings.OAUTH_ALLOWED_REDIRECT_ORIGINS,
        ]
        origins: set[tuple[str, str]] = set()
        for url in candidates:
            if not url or url == "*":
                continue
            parsed = urlparse(url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                origins.add((parsed.scheme.lower(), parsed.netloc.lower()))
        return origins

    def validate_frontend_redirect(self, redirect_uri: str | None) -> str | None:
        if not redirect_uri:
            return None
        parsed = urlparse(redirect_uri)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise BadRequestError("Invalid redirect_uri.", error_code="invalid_redirect_uri")
        origin = (parsed.scheme.lower(), parsed.netloc.lower())
        if origin not in self._allowed_origins():
            raise BadRequestError(
                "Redirect URI origin is not allowed.",
                error_code="invalid_redirect_uri",
            )
        return redirect_uri

    # --- State / PKCE / Nonce ---

    async def _create_authorization_request(
        self,
        provider: OAuthProvider,
        *,
        mode: Literal["login", "link"],
        link_user_id: uuid.UUID | None = None,
        redirect_uri: str | None = None,
    ) -> str:
        safe_redirect = self.validate_frontend_redirect(redirect_uri)
        state = generate_opaque_token(32)
        code_verifier = generate_code_verifier() if provider.supports_pkce else None
        code_challenge = compute_code_challenge(code_verifier) if code_verifier else None
        nonce = generate_opaque_token(24) if provider.supports_oidc else None

        state_payload = {
            "provider": provider.name,
            "mode": mode,
            "link_user_id": str(link_user_id) if link_user_id else None,
            "code_verifier": code_verifier,
            "nonce": nonce,
            "redirect_uri": safe_redirect,
        }
        state_key = self.redis.key("oauth_state", hash_token(state))
        await self.redis.client.set(
            state_key,
            json.dumps(state_payload),
            ex=self.settings.OAUTH_STATE_EXPIRE_SECONDS,
        )

        return await provider.build_authorization_url(
            state=state,
            code_challenge=code_challenge,
            nonce=nonce,
        )

    async def _consume_state(self, provider_name: str, state: str | None) -> dict:
        if not state:
            raise BadRequestError("Missing OAuth state parameter.", error_code="invalid_oauth_state")
        state_key = self.redis.key("oauth_state", hash_token(state))
        raw = await self.redis.client.get(state_key)
        # Delete immediately so state can never be replayed
        await self.redis.client.delete(state_key)
        if not raw:
            raise BadRequestError(
                "Invalid or expired OAuth state parameter.",
                error_code="invalid_oauth_state",
            )
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise BadRequestError(
                "Corrupted OAuth state parameter.",
                error_code="invalid_oauth_state",
            ) from exc

        if payload.get("provider") != provider_name.strip().lower():
            raise BadRequestError(
                "OAuth state does not match the requested provider.",
                error_code="invalid_oauth_state",
            )
        return payload

    # --- Public operations ---

    async def start_login(self, provider_name: str, *, redirect_uri: str | None = None) -> str:
        provider = self.registry.get(provider_name)
        return await self._create_authorization_request(
            provider,
            mode="login",
            redirect_uri=redirect_uri,
        )

    async def start_link(
        self,
        provider_name: str,
        *,
        user: User,
        redirect_uri: str | None = None,
    ) -> str:
        provider = self.registry.get(provider_name)
        existing = await self.oauth_accounts.get_user_provider_account(user.id, provider.name)
        if existing is not None:
            raise ConflictError(
                f"A '{provider.name}' account is already linked to your profile.",
                error_code="oauth_provider_already_linked",
            )
        return await self._create_authorization_request(
            provider,
            mode="link",
            link_user_id=user.id,
            redirect_uri=redirect_uri,
        )

    async def handle_callback(
        self,
        *,
        provider_name: str,
        code: str | None,
        state: str | None,
        error: str | None,
        error_description: str | None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> OAuthCallbackResult:
        provider = self.registry.get(provider_name)

        # Always validate & consume state first (even when provider returned an error)
        state_data = await self._consume_state(provider.name, state)
        mode: Literal["login", "link"] = state_data["mode"]
        redirect_uri: str | None = state_data.get("redirect_uri")

        if error:
            await self.audit.log(
                event_type="OAUTH_AUTHORIZATION_FAILED",
                status="FAILURE",
                ip_address=ip_address,
                user_agent=user_agent,
                resource=f"oauth:{provider.name}",
                metadata={"error": error, "mode": mode},
            )
            await self.db.commit()
            safe_reason = (
                "Authorization was cancelled."
                if error == "access_denied"
                else "Authorization with provider failed."
            )
            raise AuthenticationError(
                safe_reason,
                error_code="oauth_access_denied" if error == "access_denied" else "oauth_error",
                details={"provider": provider.name, "error": error},
            )

        if not code:
            raise BadRequestError(
                "Missing authorization code.",
                error_code="oauth_missing_code",
            )

        tokens = await provider.exchange_code(
            code=code,
            code_verifier=state_data.get("code_verifier"),
        )
        identity = await provider.fetch_identity(
            tokens=tokens,
            expected_nonce=state_data.get("nonce"),
        )

        if mode == "link":
            link_user_id = uuid.UUID(state_data["link_user_id"])
            account = await self._complete_link(
                user_id=link_user_id,
                identity=identity,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            await self._store_revocation_token(
                user_id=link_user_id,
                provider=provider.name,
                token=tokens.refresh_token or tokens.access_token,
                expires_in=tokens.expires_in,
            )
            return OAuthCallbackResult(
                mode="link",
                provider=provider.name,
                frontend_redirect_url=redirect_uri,
                linked_account=account,
            )

        user, token_response = await self._complete_login(
            identity=identity,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self._store_revocation_token(
            user_id=user.id,
            provider=provider.name,
            token=tokens.refresh_token or tokens.access_token,
            expires_in=tokens.expires_in,
        )
        return OAuthCallbackResult(
            mode="login",
            provider=provider.name,
            frontend_redirect_url=redirect_uri,
            token_response=token_response,
        )

    async def _complete_link(
        self,
        *,
        user_id: uuid.UUID,
        identity: OAuthIdentity,
        ip_address: str | None,
        user_agent: str | None,
    ) -> OAuthAccount:
        user = await self.users.get_by_id_with_roles(user_id)
        if user is None or user.deleted_at is not None or not user.is_active:
            raise AuthenticationError("User account is not active.")

        existing_identity = await self.oauth_accounts.get_by_provider_identity(
            identity.provider,
            identity.provider_user_id,
        )
        if existing_identity is not None:
            raise ConflictError(
                "This external identity is already linked to an account.",
                error_code="oauth_identity_already_linked",
            )

        existing_provider = await self.oauth_accounts.get_user_provider_account(
            user.id,
            identity.provider,
        )
        if existing_provider is not None:
            raise ConflictError(
                f"A '{identity.provider}' account is already linked to your profile.",
                error_code="oauth_provider_already_linked",
            )

        account = OAuthAccount(
            user_id=user.id,
            provider=identity.provider,
            provider_user_id=identity.provider_user_id,
            email=identity.email,
        )
        await self.oauth_accounts.add(account)

        await self.audit.log(
            event_type="OAUTH_ACCOUNT_LINKED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"oauth:{identity.provider}",
        )
        await self.db.commit()
        return account

    async def _complete_login(
        self,
        *,
        identity: OAuthIdentity,
        ip_address: str | None,
        user_agent: str | None,
    ) -> tuple[User, TokenResponse]:
        now = utcnow()
        oauth_account = await self.oauth_accounts.get_by_provider_identity(
            identity.provider,
            identity.provider_user_id,
        )

        is_new_user = False
        if oauth_account is not None:
            user = await self.users.get_by_id_with_roles(oauth_account.user_id)
            if user is None or user.deleted_at is not None:
                raise AuthenticationError("Associated account could not be found.")
            if not user.is_active:
                await self.audit.log(
                    event_type="OAUTH_LOGIN_BLOCKED_INACTIVE",
                    user_id=user.id,
                    status="FAILURE",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    resource=f"oauth:{identity.provider}",
                )
                await self.db.commit()
                raise AccountInactiveError()

            if identity.email and identity.email != oauth_account.email:
                oauth_account.email = identity.email
        else:
            if not identity.email:
                raise BadRequestError(
                    "Identity provider did not return an email address.",
                    error_code="oauth_email_required",
                )
            if not identity.email_verified:
                raise AuthenticationError(
                    "Email address from the identity provider must be verified.",
                    error_code="oauth_email_not_verified",
                )

            # SECURITY: Do NOT automatically merge accounts by matching email address.
            existing_user = await self.users.get_by_email(identity.email, include_deleted=True)
            if existing_user is not None:
                await self.audit.log(
                    event_type="OAUTH_AUTO_MERGE_BLOCKED",
                    user_id=existing_user.id,
                    status="FAILURE",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    resource=f"oauth:{identity.provider}",
                )
                await self.db.commit()
                raise ConflictError(
                    "An account with this email already exists. Sign in with your existing method "
                    "and explicitly link this provider in your account settings.",
                    error_code="oauth_account_link_required",
                )

            # Create new OAuth-only user with default RBAC role
            user = User(
                name=identity.name,
                email=identity.email,
                password_hash=None,
                is_active=True,
                is_verified=True,
                verified_at=now,
            )
            await self.users.add(user)

            default_role = await self.roles.get_by_name(RoleName.USER.value)
            if default_role is None:
                raise RuntimeError("Default USER role is missing. Run database seed.")
            await self.roles.assign_role(user_id=user.id, role_id=default_role.id)

            oauth_account = OAuthAccount(
                user_id=user.id,
                provider=identity.provider,
                provider_user_id=identity.provider_user_id,
                email=identity.email,
            )
            await self.oauth_accounts.add(oauth_account)
            user = await self.users.get_by_id_with_roles(user.id) or user
            is_new_user = True

        user.last_login_at = now
        token_response, user_session = await self.token_service.issue_token_pair(
            user,
            ip_address=ip_address,
            user_agent=user_agent,
            device_name=parse_device_name(user_agent),
        )

        await self.audit.log(
            event_type="OAUTH_USER_REGISTERED" if is_new_user else "OAUTH_LOGIN_SUCCESS",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"session:{user_session.id}",
            metadata={"provider": identity.provider},
        )
        await self.db.commit()
        return user, token_response

    async def list_linked_accounts(self, user_id: uuid.UUID) -> list[OAuthAccount]:
        return await self.oauth_accounts.list_for_user(user_id)

    async def unlink_account(
        self,
        *,
        user: User,
        provider_name: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[str, bool]:
        normalized = provider_name.strip().lower()
        account = await self.oauth_accounts.get_user_provider_account(user.id, normalized)
        if account is None:
            raise NotFoundError(
                f"No '{normalized}' account is linked to your profile.",
                error_code="oauth_account_not_found",
            )

        linked_count = await self.oauth_accounts.count_for_user(user.id)
        if user.password_hash is None and linked_count <= 1:
            raise BadRequestError(
                "Cannot unlink the only sign-in method for this account.",
                error_code="cannot_unlink_only_auth_method",
            )

        # Attempt provider token revocation if a short-lived encrypted token was stored
        revoked = False
        stored_token = await self._pop_revocation_token(user_id=user.id, provider=normalized)
        if stored_token:
            try:
                provider = self.registry.get(normalized)
                revoked = await provider.revoke_token(stored_token)
            except NotFoundError:
                revoked = False

        await self.oauth_accounts.delete(account)

        await self.audit.log(
            event_type="OAUTH_ACCOUNT_UNLINKED",
            user_id=user.id,
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent,
            resource=f"oauth:{normalized}",
            metadata={"provider_token_revoked": revoked},
        )
        await self.db.commit()
        return normalized, revoked

    @staticmethod
    def build_login_redirect_url(base_url: str, tokens: TokenResponse) -> str:
        """Redirect tokens in URL fragment (#...) so they are never sent in HTTP requests/logs."""
        fragment = urlencode(
            {
                "access_token": tokens.access_token,
                "refresh_token": tokens.refresh_token,
                "token_type": tokens.token_type,
                "expires_in": tokens.expires_in,
                "session_id": str(tokens.session_id),
            }
        )
        return f"{base_url}#{fragment}"

    @staticmethod
    def build_link_redirect_url(base_url: str, provider: str) -> str:
        query = urlencode({"linked": "true", "provider": provider})
        sep = "&" if "?" in base_url else "?"
        return f"{base_url}{sep}{query}"
