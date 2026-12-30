"""Microsoft Entra ID (Azure AD) OpenID Connect provider adapter."""

import httpx

from app.oauth.base import OAuthIdentity, OAuthTokenResult, OIDCProviderBase


class MicrosoftOAuthProvider(OIDCProviderBase):
    """Microsoft identity platform v2.0 OIDC adapter with multi-tenant issuer validation."""

    name = "microsoft"

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        tenant_id: str = "common",
        timeout_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.tenant_id = tenant_id
        issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        super().__init__(
            issuer_url=issuer,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=("openid", "email", "profile"),
            use_pkce=True,
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )

    def _expected_issuer_matches(self, token_issuer: str, discovery_issuer: str) -> bool:
        token_iss = token_issuer.rstrip("/")
        disc_iss = discovery_issuer.rstrip("/")
        if token_iss == disc_iss:
            return True
        # Multi-tenant endpoints advertise https://login.microsoftonline.com/{tenantid}/v2.0
        if "{tenantid}" in disc_iss:
            prefix, suffix = disc_iss.split("{tenantid}", 1)
            if token_iss.startswith(prefix) and token_iss.endswith(suffix):
                tid = token_iss[len(prefix) : len(token_iss) - len(suffix) if suffix else None]
                return bool(tid) and "/" not in tid
        return False

    async def fetch_identity(
        self,
        *,
        tokens: OAuthTokenResult,
        expected_nonce: str | None = None,
    ) -> OAuthIdentity:
        identity = await super().fetch_identity(tokens=tokens, expected_nonce=expected_nonce)
        claims = identity.raw_claims
        # Microsoft v2.0 tokens may use preferred_username when email claim is omitted
        email = identity.email or (
            str(claims["preferred_username"]).strip().lower()
            if claims.get("preferred_username")
            else None
        )
        # Microsoft does not always send email_verified; trust email when issuer & aud verified
        email_verified = identity.email_verified or bool(email)
        return OAuthIdentity(
            provider=identity.provider,
            provider_user_id=identity.provider_user_id,
            email=email,
            email_verified=email_verified,
            name=identity.name,
            raw_claims=claims,
        )
