"""Provider registry allowing new OAuth/OIDC providers without modifying core auth logic."""

from app.core.config import Settings
from app.core.exceptions import NotFoundError
from app.oauth.base import OAuthProvider
from app.oauth.generic_oidc import GenericOIDCProvider
from app.oauth.github import GitHubOAuthProvider
from app.oauth.google import GoogleOAuthProvider
from app.oauth.microsoft import MicrosoftOAuthProvider


class OAuthProviderRegistry:
    """Thread-safe dictionary-backed registry of configured OAuthProvider instances."""

    def __init__(self) -> None:
        self._providers: dict[str, OAuthProvider] = {}

    def register(self, provider: OAuthProvider) -> None:
        self._providers[provider.name.strip().lower()] = provider

    def get(self, name: str) -> OAuthProvider:
        provider = self._providers.get(name.strip().lower())
        if provider is None:
            raise NotFoundError(
                f"OAuth provider '{name}' is not configured or supported.",
                error_code="oauth_provider_not_found",
            )
        return provider

    def list_names(self) -> list[str]:
        return sorted(self._providers.keys())


def _resolve_redirect_uri(
    explicit_uri: str | None,
    settings: Settings,
    provider_name: str,
) -> str:
    if explicit_uri:
        return explicit_uri
    base = (settings.OAUTH_CALLBACK_BASE_URL or "http://localhost:8000").rstrip("/")
    return f"{base}{settings.API_V1_PREFIX}/auth/oauth/{provider_name}/callback"


def build_default_registry(settings: Settings) -> OAuthProviderRegistry:
    """Instantiate all enabled OAuth/OIDC providers from application settings."""
    registry = OAuthProviderRegistry()

    if settings.OAUTH_GOOGLE_CLIENT_ID and settings.OAUTH_GOOGLE_CLIENT_SECRET:
        registry.register(
            GoogleOAuthProvider(
                client_id=settings.OAUTH_GOOGLE_CLIENT_ID,
                client_secret=settings.OAUTH_GOOGLE_CLIENT_SECRET,
                redirect_uri=_resolve_redirect_uri(
                    settings.OAUTH_GOOGLE_REDIRECT_URI, settings, "google"
                ),
                timeout_seconds=settings.OAUTH_HTTP_TIMEOUT_SECONDS,
            )
        )

    if settings.OAUTH_GITHUB_CLIENT_ID and settings.OAUTH_GITHUB_CLIENT_SECRET:
        registry.register(
            GitHubOAuthProvider(
                client_id=settings.OAUTH_GITHUB_CLIENT_ID,
                client_secret=settings.OAUTH_GITHUB_CLIENT_SECRET,
                redirect_uri=_resolve_redirect_uri(
                    settings.OAUTH_GITHUB_REDIRECT_URI, settings, "github"
                ),
                timeout_seconds=settings.OAUTH_HTTP_TIMEOUT_SECONDS,
            )
        )

    if settings.OAUTH_MICROSOFT_CLIENT_ID and settings.OAUTH_MICROSOFT_CLIENT_SECRET:
        registry.register(
            MicrosoftOAuthProvider(
                client_id=settings.OAUTH_MICROSOFT_CLIENT_ID,
                client_secret=settings.OAUTH_MICROSOFT_CLIENT_SECRET,
                tenant_id=settings.OAUTH_MICROSOFT_TENANT_ID,
                redirect_uri=_resolve_redirect_uri(
                    settings.OAUTH_MICROSOFT_REDIRECT_URI, settings, "microsoft"
                ),
                timeout_seconds=settings.OAUTH_HTTP_TIMEOUT_SECONDS,
            )
        )

    if (
        settings.OAUTH_OIDC_CLIENT_ID
        and settings.OAUTH_OIDC_CLIENT_SECRET
        and settings.OAUTH_OIDC_ISSUER_URL
    ):
        provider_name = settings.OAUTH_OIDC_PROVIDER_NAME.strip().lower()
        scopes = tuple(s for s in settings.OAUTH_OIDC_SCOPES.split() if s)
        registry.register(
            GenericOIDCProvider(
                provider_name=provider_name,
                issuer_url=settings.OAUTH_OIDC_ISSUER_URL,
                client_id=settings.OAUTH_OIDC_CLIENT_ID,
                client_secret=settings.OAUTH_OIDC_CLIENT_SECRET,
                redirect_uri=_resolve_redirect_uri(
                    settings.OAUTH_OIDC_REDIRECT_URI, settings, provider_name
                ),
                scopes=scopes or ("openid", "email", "profile"),
                use_pkce=settings.OAUTH_OIDC_USE_PKCE,
                timeout_seconds=settings.OAUTH_HTTP_TIMEOUT_SECONDS,
            )
        )

    return registry
