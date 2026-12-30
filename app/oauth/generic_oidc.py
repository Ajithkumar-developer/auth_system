"""Generic OpenID Connect provider adapter configured purely via issuer URL."""

import httpx

from app.oauth.base import OIDCProviderBase


class GenericOIDCProvider(OIDCProviderBase):
    """Plug-and-play adapter for any standards-compliant OIDC provider (Keycloak, Auth0, Okta, etc.)."""

    def __init__(
        self,
        *,
        provider_name: str,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: tuple[str, ...] = ("openid", "email", "profile"),
        use_pkce: bool = True,
        timeout_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.name = provider_name.strip().lower()
        super().__init__(
            issuer_url=issuer_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=scopes,
            use_pkce=use_pkce,
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )
