"""Google OpenID Connect provider adapter."""

import httpx

from app.oauth.base import OIDCProviderBase


class GoogleOAuthProvider(OIDCProviderBase):
    """Google OAuth 2.0 / OIDC adapter using Google discovery metadata and JWKS."""

    name = "google"
    GOOGLE_ISSUER = "https://accounts.google.com"

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        timeout_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(
            issuer_url=self.GOOGLE_ISSUER,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=("openid", "email", "profile"),
            use_pkce=True,
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )

    def _expected_issuer_matches(self, token_issuer: str, discovery_issuer: str) -> bool:
        allowed = {"https://accounts.google.com", "accounts.google.com", discovery_issuer.rstrip("/")}
        return token_issuer.rstrip("/") in allowed
