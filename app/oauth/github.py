"""GitHub OAuth 2.0 provider adapter (non-OIDC, with PKCE and verified primary email lookup)."""

import logging
from typing import Any

import httpx

from app.core.exceptions import AuthenticationError, BadRequestError
from app.oauth.base import OAuthIdentity, OAuthProvider, OAuthTokenResult

logger = logging.getLogger(__name__)


class GitHubOAuthProvider(OAuthProvider):
    """GitHub OAuth 2.0 adapter supporting PKCE and /user/emails verification lookup."""

    name = "github"
    supports_oidc = False
    supports_pkce = True

    AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
    TOKEN_URL = "https://github.com/login/oauth/access_token"
    USER_URL = "https://api.github.com/user"
    USER_EMAILS_URL = "https://api.github.com/user/emails"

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
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=("read:user", "user:email"),
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )

    async def build_authorization_url(
        self,
        *,
        state: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        params: dict[str, str | None] = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.scopes),
            "state": state,
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        return self._format_query_url(self.AUTHORIZE_URL, params)

    async def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str | None = None,
    ) -> OAuthTokenResult:
        data: dict[str, str] = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": code,
            "redirect_uri": self.redirect_uri,
        }
        if code_verifier:
            data["code_verifier"] = code_verifier

        client, should_close = self._get_client()
        try:
            resp = await client.post(
                self.TOKEN_URL,
                data=data,
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            logger.warning("GitHub token exchange network failure")
            raise AuthenticationError(
                "Failed to communicate with provider 'github'.",
                error_code="oauth_provider_error",
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        if resp.status_code >= 400:
            raise BadRequestError(
                "Authorization code exchange failed.",
                error_code="oauth_token_exchange_failed",
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise AuthenticationError(
                "Provider 'github' returned malformed token response.",
                error_code="oauth_provider_error",
            ) from exc

        if payload.get("error"):
            err = payload.get("error")
            msg = (
                "Authorization code is invalid or expired."
                if err in {"bad_verification_code", "invalid_grant"}
                else "GitHub authorization failed."
            )
            raise BadRequestError(msg, error_code="oauth_token_exchange_failed")

        access_token = payload.get("access_token")
        if not access_token:
            raise AuthenticationError(
                "Provider 'github' response missing access token.",
                error_code="oauth_provider_error",
            )

        return OAuthTokenResult(
            access_token=access_token,
            token_type=str(payload.get("token_type", "bearer")),
            scope=payload.get("scope"),
            raw=payload,
        )

    async def fetch_identity(
        self,
        *,
        tokens: OAuthTokenResult,
        expected_nonce: str | None = None,
    ) -> OAuthIdentity:
        headers = {
            "Authorization": f"Bearer {tokens.access_token}",
            "Accept": "application/vnd.github+json",
        }
        client, should_close = self._get_client()
        try:
            user_resp = await client.get(self.USER_URL, headers=headers)
            if user_resp.status_code >= 400:
                raise AuthenticationError(
                    "Failed to retrieve user profile from GitHub.",
                    error_code="oauth_provider_error",
                )
            profile: dict[str, Any] = user_resp.json()

            email: str | None = None
            email_verified = False

            emails_resp = await client.get(self.USER_EMAILS_URL, headers=headers)
            if emails_resp.status_code == 200:
                emails_data = emails_resp.json()
                if isinstance(emails_data, list):
                    primary_verified = next(
                        (e for e in emails_data if e.get("primary") and e.get("verified")),
                        None,
                    )
                    any_verified = next((e for e in emails_data if e.get("verified")), None)
                    chosen = primary_verified or any_verified
                    if chosen and chosen.get("email"):
                        email = str(chosen["email"]).strip().lower()
                        email_verified = True
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("GitHub profile fetch failed")
            raise AuthenticationError(
                "Failed to retrieve user profile from GitHub.",
                error_code="oauth_provider_error",
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        provider_user_id = profile.get("id")
        if provider_user_id is None:
            raise AuthenticationError(
                "GitHub profile is missing user identifier.",
                error_code="oauth_provider_error",
            )

        if not email and profile.get("email"):
            email = str(profile["email"]).strip().lower()
            email_verified = False

        name = (profile.get("name") or profile.get("login") or "GitHub User").strip()[:120]
        return OAuthIdentity(
            provider=self.name,
            provider_user_id=str(provider_user_id),
            email=email,
            email_verified=email_verified,
            name=name,
            raw_claims=profile,
        )

    async def revoke_token(self, token: str) -> bool:
        """Revoke GitHub OAuth grant using basic auth (client_id:client_secret)."""
        revoke_url = f"https://api.github.com/applications/{self.client_id}/grant"
        client, should_close = self._get_client()
        try:
            resp = await client.request(
                "DELETE",
                revoke_url,
                auth=(self.client_id, self.client_secret),
                json={"access_token": token},
                headers={"Accept": "application/vnd.github+json"},
            )
            return resp.status_code in (200, 204)
        except httpx.HTTPError:
            logger.warning("GitHub token revocation failed")
            return False
        finally:
            if should_close:
                await client.aclose()
