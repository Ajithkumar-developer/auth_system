"""Abstract OAuth 2.0 / OIDC provider interface, PKCE helpers, and JWKS ID token validator."""

import base64
import hashlib
import json
import logging
import secrets
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from jwt.exceptions import InvalidTokenError as PyJWTInvalidTokenError

from app.core.exceptions import AuthenticationError, BadRequestError

logger = logging.getLogger(__name__)


def generate_code_verifier(nbytes: int = 64) -> str:
    """Generate an RFC 7636 PKCE code_verifier (43-128 URL-safe characters)."""
    return secrets.token_urlsafe(nbytes)[:96]


def compute_code_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 PKCE code_challenge from code_verifier."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True)
class OAuthTokenResult:
    """Normalized token exchange response returned by a provider adapter."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class OAuthIdentity:
    """Verified normalized identity returned from an external provider."""

    provider: str
    provider_user_id: str
    email: str | None
    email_verified: bool
    name: str
    raw_claims: dict[str, Any] = field(default_factory=dict, repr=False)


class OAuthProvider(ABC):
    """Reusable contract implemented by every OAuth 2.0 / OIDC provider adapter."""

    name: str
    supports_oidc: bool = False
    supports_pkce: bool = True

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: tuple[str, ...],
        timeout_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes
        self.timeout_seconds = timeout_seconds
        self._http_client = http_client

    def _get_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._http_client is not None:
            return self._http_client, False
        return httpx.AsyncClient(timeout=self.timeout_seconds), True

    @abstractmethod
    async def build_authorization_url(
        self,
        *,
        state: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """Build the provider's authorization endpoint URL."""

    @abstractmethod
    async def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str | None = None,
    ) -> OAuthTokenResult:
        """Exchange authorization code (and PKCE verifier) for provider tokens."""

    @abstractmethod
    async def fetch_identity(
        self,
        *,
        tokens: OAuthTokenResult,
        expected_nonce: str | None = None,
    ) -> OAuthIdentity:
        """Validate tokens/claims and return the normalized verified OAuthIdentity."""

    async def revoke_token(self, token: str) -> bool:
        """Revoke a provider access/refresh token if supported by the provider."""
        return False

    def _format_query_url(self, base_url: str, params: dict[str, str | None]) -> str:
        clean = {k: v for k, v in params.items() if v is not None}
        return f"{base_url}?{urlencode(clean)}"


class OIDCProviderBase(OAuthProvider):
    """Base implementation for OpenID Connect providers using discovery metadata and JWKS."""

    supports_oidc: bool = True
    supports_pkce: bool = True
    _DISCOVERY_TTL_SECONDS: int = 3600
    _JWKS_TTL_SECONDS: int = 3600

    def __init__(
        self,
        *,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: tuple[str, ...] = ("openid", "email", "profile"),
        use_pkce: bool = True,
        timeout_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=scopes,
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )
        self.issuer_url = issuer_url.rstrip("/")
        self.supports_pkce = use_pkce
        self._discovery_cache: dict[str, Any] | None = None
        self._discovery_expires_at: float = 0.0
        self._jwks_cache: dict[str, Any] | None = None
        self._jwks_expires_at: float = 0.0

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer_url}/.well-known/openid-configuration"

    async def get_discovery_document(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._discovery_cache is not None and now < self._discovery_expires_at:
            return self._discovery_cache

        client, should_close = self._get_client()
        try:
            resp = await client.get(self.discovery_url)
            resp.raise_for_status()
            doc = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("OIDC discovery fetch failed for provider=%s", self.name)
            raise AuthenticationError(
                f"Unable to reach identity provider '{self.name}'.",
                error_code="oauth_provider_error",
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        for required in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
            if required not in doc:
                raise AuthenticationError(
                    f"Identity provider '{self.name}' returned invalid discovery metadata.",
                    error_code="oauth_provider_error",
                )

        self._discovery_cache = doc
        self._discovery_expires_at = now + self._DISCOVERY_TTL_SECONDS
        return doc

    async def get_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not force_refresh and self._jwks_cache is not None and now < self._jwks_expires_at:
            return self._jwks_cache

        client, should_close = self._get_client()
        try:
            resp = await client.get(jwks_uri)
            resp.raise_for_status()
            jwks = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("JWKS fetch failed for provider=%s", self.name)
            raise AuthenticationError(
                f"Unable to retrieve signing keys for provider '{self.name}'.",
                error_code="oauth_provider_error",
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        if "keys" not in jwks or not isinstance(jwks["keys"], list):
            raise AuthenticationError(
                f"Invalid JWKS document from provider '{self.name}'.",
                error_code="oauth_provider_error",
            )

        self._jwks_cache = jwks
        self._jwks_expires_at = now + self._JWKS_TTL_SECONDS
        return jwks

    def _build_signing_key(self, jwk_dict: dict[str, Any]) -> Any:
        kty = str(jwk_dict.get("kty", "")).upper()
        jwk_json = json.dumps(jwk_dict)
        if kty == "RSA":
            return RSAAlgorithm.from_jwk(jwk_json)
        if kty == "EC":
            return ECAlgorithm.from_jwk(jwk_json)
        raise AuthenticationError(
            "Unsupported OIDC signing key type.",
            error_code="invalid_id_token",
        )

    def _expected_issuer_matches(self, token_issuer: str, discovery_issuer: str) -> bool:
        return token_issuer.rstrip("/") == discovery_issuer.rstrip("/")

    async def validate_id_token(
        self,
        id_token: str,
        *,
        expected_nonce: str | None = None,
    ) -> dict[str, Any]:
        """Validate OIDC ID token signature via JWKS plus issuer, audience, expiry, and nonce."""
        discovery = await self.get_discovery_document()
        try:
            header = jwt.get_unverified_header(id_token)
        except PyJWTInvalidTokenError as exc:
            raise AuthenticationError(
                "Malformed OIDC ID token header.",
                error_code="invalid_id_token",
            ) from exc

        alg = header.get("alg")
        if not alg or alg == "none":
            raise AuthenticationError(
                "Invalid OIDC ID token signing algorithm.",
                error_code="invalid_id_token",
            )
        kid = header.get("kid")

        jwks = await self.get_jwks(discovery["jwks_uri"])
        jwk = self._find_jwk(jwks, kid)
        if jwk is None:
            # Refresh once in case the provider rotated keys
            jwks = await self.get_jwks(discovery["jwks_uri"], force_refresh=True)
            jwk = self._find_jwk(jwks, kid)
        if jwk is None:
            raise AuthenticationError(
                "No matching signing key found for OIDC ID token.",
                error_code="invalid_id_token",
            )

        signing_key = self._build_signing_key(jwk)
        try:
            claims = jwt.decode(
                id_token,
                signing_key,
                algorithms=[alg],
                audience=self.client_id,
                options={
                    "verify_iss": False,  # Verified explicitly below to support template issuers
                    "require": ["sub", "iss", "aud", "exp", "iat"],
                },
            )
        except PyJWTInvalidTokenError as exc:
            raise AuthenticationError(
                "OIDC ID token verification failed.",
                error_code="invalid_id_token",
            ) from exc

        token_iss = str(claims.get("iss", ""))
        if not self._expected_issuer_matches(token_iss, str(discovery["issuer"])):
            raise AuthenticationError(
                "OIDC ID token issuer mismatch.",
                error_code="invalid_id_token",
            )

        if expected_nonce is not None:
            token_nonce = claims.get("nonce")
            if not token_nonce or not secrets.compare_digest(
                str(token_nonce), str(expected_nonce)
            ):
                raise AuthenticationError(
                    "Invalid OIDC nonce.",
                    error_code="invalid_nonce",
                )

        # If token has multiple audiences, OIDC Core requires azp == client_id
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.client_id:
            raise AuthenticationError(
                "OIDC authorized party (azp) mismatch.",
                error_code="invalid_id_token",
            )

        return claims

    @staticmethod
    def _find_jwk(jwks: dict[str, Any], kid: str | None) -> dict[str, Any] | None:
        keys = jwks.get("keys", [])
        if kid is None:
            return keys[0] if len(keys) == 1 else None
        for key in keys:
            if key.get("kid") == kid:
                return key
        return None

    async def build_authorization_url(
        self,
        *,
        state: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        discovery = await self.get_discovery_document()
        params: dict[str, str | None] = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes),
            "state": state,
            "nonce": nonce,
        }
        if self.supports_pkce and code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        return self._format_query_url(discovery["authorization_endpoint"], params)

    async def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str | None = None,
    ) -> OAuthTokenResult:
        discovery = await self.get_discovery_document()
        data: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }
        if self.supports_pkce and code_verifier:
            data["code_verifier"] = code_verifier

        client, should_close = self._get_client()
        try:
            resp = await client.post(
                discovery["token_endpoint"],
                data=data,
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            logger.warning("Token exchange network failure for provider=%s", self.name)
            raise AuthenticationError(
                f"Failed to communicate with provider '{self.name}'.",
                error_code="oauth_provider_error",
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        if resp.status_code >= 400:
            error_desc = "Authorization code exchange failed."
            try:
                err_body = resp.json()
                if err_body.get("error") == "invalid_grant":
                    error_desc = "Authorization code is invalid or expired."
            except ValueError:
                pass
            raise BadRequestError(error_desc, error_code="oauth_token_exchange_failed")

        try:
            payload = resp.json()
        except ValueError as exc:
            raise AuthenticationError(
                f"Provider '{self.name}' returned malformed token response.",
                error_code="oauth_provider_error",
            ) from exc

        access_token = payload.get("access_token")
        if not access_token:
            raise AuthenticationError(
                f"Provider '{self.name}' response missing access token.",
                error_code="oauth_provider_error",
            )

        return OAuthTokenResult(
            access_token=access_token,
            token_type=str(payload.get("token_type", "bearer")),
            expires_in=payload.get("expires_in"),
            refresh_token=payload.get("refresh_token"),
            id_token=payload.get("id_token"),
            scope=payload.get("scope"),
            raw=payload,
        )

    async def fetch_identity(
        self,
        *,
        tokens: OAuthTokenResult,
        expected_nonce: str | None = None,
    ) -> OAuthIdentity:
        if not tokens.id_token:
            raise AuthenticationError(
                f"Provider '{self.name}' did not return an ID token.",
                error_code="invalid_id_token",
            )

        claims = await self.validate_id_token(tokens.id_token, expected_nonce=expected_nonce)

        # Optionally enrich profile from userinfo endpoint when email/name are absent
        email = claims.get("email")
        name = claims.get("name")
        email_verified = bool(claims.get("email_verified", False))
        if (not email or not name) and tokens.access_token:
            userinfo = await self._fetch_userinfo(tokens.access_token)
            if userinfo:
                email = email or userinfo.get("email")
                name = name or userinfo.get("name")
                if "email_verified" in userinfo:
                    email_verified = email_verified or bool(userinfo.get("email_verified"))

        normalized_email = str(email).strip().lower() if email else None
        display_name = str(name).strip() if name else (normalized_email or f"{self.name} User")

        return OAuthIdentity(
            provider=self.name,
            provider_user_id=str(claims["sub"]),
            email=normalized_email,
            email_verified=email_verified,
            name=display_name[:120],
            raw_claims=claims,
        )

    async def _fetch_userinfo(self, access_token: str) -> dict[str, Any] | None:
        discovery = await self.get_discovery_document()
        endpoint = discovery.get("userinfo_endpoint")
        if not endpoint:
            return None

        client, should_close = self._get_client()
        try:
            resp = await client.get(
                endpoint,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json",
                },
            )
            if resp.status_code >= 400:
                return None
            return resp.json()
        except (httpx.HTTPError, ValueError):
            return None
        finally:
            if should_close:
                await client.aclose()

    async def revoke_token(self, token: str) -> bool:
        """Attempt RFC 7009 token revocation if advertised in discovery metadata."""
        try:
            discovery = await self.get_discovery_document()
        except AuthenticationError:
            return False

        endpoint = discovery.get("revocation_endpoint")
        if not endpoint:
            return False

        client, should_close = self._get_client()
        try:
            resp = await client.post(
                endpoint,
                data={
                    "token": token,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            return resp.status_code in (200, 204)
        except httpx.HTTPError:
            logger.warning("Token revocation failed for provider=%s", self.name)
            return False
        finally:
            if should_close:
                await client.aclose()
