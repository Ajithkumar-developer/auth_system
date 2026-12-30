"""Comprehensive OAuth 2.0 and OpenID Connect tests using RSA JWKS and httpx.MockTransport."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.main import create_app
from app.oauth.base import compute_code_challenge
from app.oauth.generic_oidc import GenericOIDCProvider
from app.oauth.github import GitHubOAuthProvider
from app.oauth.google import GoogleOAuthProvider
from app.oauth.microsoft import MicrosoftOAuthProvider
from app.oauth.registry import OAuthProviderRegistry
from tests.conftest import STRONG_PASSWORD, AppHarness, make_test_settings


@dataclass
class MockProviderState:
    """Mutable knobs controlling mocked OAuth/OIDC provider responses per test."""

    private_key: object
    wrong_private_key: object
    kid: str = "test-key-1"
    expected_code_challenges: dict[str, str] = field(default_factory=dict)
    revoked_tokens: list[str] = field(default_factory=list)
    fail_token_exchange: str | None = None  # "invalid_grant" | "server_error" | "network"
    fail_userinfo: bool = False
    override_nonce: str | None = None
    override_iss: str | None = None
    override_aud: str | None = None
    override_exp: int | None = None
    use_wrong_signature: bool = False
    sub: str = "google-sub-12345"
    email: str = "oauth.user@example.com"
    email_verified: bool = True
    name: str = "OAuth User"
    github_id: int = 987654
    github_email: str = "gh.user@example.com"
    github_verified: bool = True
    microsoft_tid: str = "11111111-2222-3333-4444-555555555555"
    last_nonce: str | None = None

    def jwks_payload(self) -> dict:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.private_key.public_key()))
        jwk["kid"] = self.kid
        jwk["use"] = "sig"
        jwk["alg"] = "RS256"
        return {"keys": [jwk]}

    def sign_id_token(self, *, iss: str, aud: str, nonce: str | None) -> str:
        now = int(time.time())
        claims = {
            "iss": self.override_iss or iss,
            "aud": self.override_aud or aud,
            "sub": self.sub,
            "email": self.email,
            "email_verified": self.email_verified,
            "name": self.name,
            "preferred_username": self.email,
            "iat": now,
            "exp": self.override_exp if self.override_exp is not None else now + 600,
        }
        chosen_nonce = self.override_nonce if self.override_nonce is not None else nonce
        if chosen_nonce is not None:
            claims["nonce"] = chosen_nonce
        key = self.wrong_private_key if self.use_wrong_signature else self.private_key
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": self.kid})


def _build_mock_transport(state: MockProviderState) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        # Discovery documents
        if url == "https://accounts.google.com/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://accounts.google.com",
                    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                    "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
                },
            )
        if url == "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
                    "authorization_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                    "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                    "jwks_uri": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
                },
            )
        if url == "https://idp.example.com/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://idp.example.com",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "userinfo_endpoint": "https://idp.example.com/userinfo",
                    "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
                    "revocation_endpoint": "https://idp.example.com/revoke",
                },
            )

        # JWKS endpoints
        if url in {
            "https://www.googleapis.com/oauth2/v3/certs",
            "https://login.microsoftonline.com/common/discovery/v2.0/keys",
            "https://idp.example.com/.well-known/jwks.json",
        }:
            return httpx.Response(200, json=state.jwks_payload())

        # Token revocation endpoints
        if url in {"https://oauth2.googleapis.com/revoke", "https://idp.example.com/revoke"}:
            form = parse_qs(request.content.decode())
            if "token" in form:
                state.revoked_tokens.append(form["token"][0])
            return httpx.Response(200, json={})
        if "api.github.com/applications/" in url and request.method == "DELETE":
            body = json.loads(request.content.decode())
            if "access_token" in body:
                state.revoked_tokens.append(body["access_token"])
            return httpx.Response(204)

        # Token endpoints
        if url in {
            "https://oauth2.googleapis.com/token",
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "https://idp.example.com/token",
            "https://github.com/login/oauth/access_token",
        }:
            if state.fail_token_exchange == "network":
                raise httpx.ConnectError("Provider unreachable", request=request)
            if state.fail_token_exchange == "server_error":
                return httpx.Response(502, json={"error": "server_error"})
            if state.fail_token_exchange == "invalid_grant":
                return httpx.Response(400, json={"error": "invalid_grant"})

            form = parse_qs(request.content.decode())
            code = form.get("code", [""])[0]
            verifier = form.get("code_verifier", [None])[0]
            expected_challenge = state.expected_code_challenges.get(code)
            if expected_challenge is not None:
                if not verifier or compute_code_challenge(verifier) != expected_challenge:
                    return httpx.Response(400, json={"error": "invalid_grant"})

            if "github.com" in url:
                return httpx.Response(
                    200,
                    json={"access_token": "gho_secret_provider_token", "token_type": "bearer"},
                )

            if "googleapis.com" in url:
                id_token = state.sign_id_token(
                    iss="https://accounts.google.com",
                    aud="google-client-id",
                    nonce=state.last_nonce,
                )
            elif "microsoftonline.com" in url:
                id_token = state.sign_id_token(
                    iss=f"https://login.microsoftonline.com/{state.microsoft_tid}/v2.0",
                    aud="ms-client-id",
                    nonce=state.last_nonce,
                )
            else:
                id_token = state.sign_id_token(
                    iss="https://idp.example.com",
                    aud="oidc-client-id",
                    nonce=state.last_nonce,
                )
            return httpx.Response(
                200,
                json={
                    "access_token": "provider_access_token_xyz",
                    "refresh_token": "provider_refresh_token_xyz",
                    "token_type": "bearer",
                    "expires_in": 3600,
                    "id_token": id_token,
                },
            )

        # GitHub profile & emails endpoints
        if url == "https://api.github.com/user":
            if state.fail_userinfo:
                return httpx.Response(500, json={"message": "GitHub error"})
            return httpx.Response(
                200,
                json={"id": state.github_id, "login": "octocat", "name": "Octo Cat"},
            )
        if url == "https://api.github.com/user/emails":
            return httpx.Response(
                200,
                json=[
                    {"email": "unverified@example.com", "primary": False, "verified": False},
                    {
                        "email": state.github_email,
                        "primary": True,
                        "verified": state.github_verified,
                    },
                ],
            )

        return httpx.Response(404, json={"error": f"unmocked url: {url}"})

    return httpx.MockTransport(handler)


@pytest_asyncio.fixture
async def oauth_env():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mock_state = MockProviderState(private_key=priv, wrong_private_key=wrong_priv)
    mock_client = httpx.AsyncClient(transport=_build_mock_transport(mock_state))

    settings = make_test_settings(
        FRONTEND_URL="http://localhost:3000",
        OAUTH_ALLOWED_REDIRECT_ORIGINS=["http://localhost:3000"],
        OAUTH_STORE_REVOCATION_TOKENS=True,
    )
    app = create_app(settings, auto_create_tables=True)
    async with app.router.lifespan_context(app):
        registry = OAuthProviderRegistry()
        registry.register(
            GoogleOAuthProvider(
                client_id="google-client-id",
                client_secret="google-super-secret",
                redirect_uri="http://testserver/api/v1/auth/oauth/google/callback",
                http_client=mock_client,
            )
        )
        registry.register(
            GitHubOAuthProvider(
                client_id="github-client-id",
                client_secret="github-super-secret",
                redirect_uri="http://testserver/api/v1/auth/oauth/github/callback",
                http_client=mock_client,
            )
        )
        registry.register(
            MicrosoftOAuthProvider(
                client_id="ms-client-id",
                client_secret="ms-super-secret",
                tenant_id="common",
                redirect_uri="http://testserver/api/v1/auth/oauth/microsoft/callback",
                http_client=mock_client,
            )
        )
        registry.register(
            GenericOIDCProvider(
                provider_name="okta",
                issuer_url="https://idp.example.com",
                client_id="oidc-client-id",
                client_secret="oidc-super-secret",
                redirect_uri="http://testserver/api/v1/auth/oauth/okta/callback",
                http_client=mock_client,
            )
        )
        app.state.oauth_registry = registry

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            yield AppHarness(app=app, client=client, settings=settings), mock_state

    await mock_client.aclose()


def _extract_auth_params(auth_url: str, mock_state: MockProviderState, code: str = "valid-code") -> str:
    params = parse_qs(urlparse(auth_url).query)
    state = params["state"][0]
    if "nonce" in params:
        mock_state.last_nonce = params["nonce"][0]
    if "code_challenge" in params:
        mock_state.expected_code_challenges[code] = params["code_challenge"][0]
    return state


async def _start_and_callback(
    harness: AppHarness,
    mock_state: MockProviderState,
    provider: str,
    *,
    code: str = "valid-code",
    redirect_uri: str | None = None,
    redirect_callback: bool = False,
):
    params = {"redirect": "false"}
    if redirect_uri:
        params["redirect_uri"] = redirect_uri
    start = await harness.client.get(f"/api/v1/auth/oauth/{provider}/login", params=params)
    assert start.status_code == 200, start.text
    auth_url = start.json()["authorization_url"]
    state = _extract_auth_params(auth_url, mock_state, code=code)
    cb_params = {"code": code, "state": state, "redirect": str(redirect_callback).lower()}
    cb = await harness.client.get(
        f"/api/v1/auth/oauth/{provider}/callback",
        params=cb_params,
        follow_redirects=False,
    )
    return cb, state


@pytest.mark.asyncio
async def test_google_oidc_login_register_and_refresh_rotation(oauth_env, auth_headers) -> None:
    harness, mock_state = oauth_env

    # Initial login registers a new user & issues tokens
    cb, _ = await _start_and_callback(harness, mock_state, "google")
    assert cb.status_code == 200, cb.text
    tokens = cb.json()
    assert "access_token" in tokens and "refresh_token" in tokens
    # Provider secrets & tokens must NEVER be exposed to the frontend
    assert "google-super-secret" not in cb.text
    assert "provider_access_token_xyz" not in cb.text

    # Access protected endpoint using issued app JWT (RBAC USER role assigned)
    me = await harness.client.get("/api/v1/users/me", headers=auth_headers(tokens["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "oauth.user@example.com"
    assert me.json()["roles"] == ["USER"]
    assert me.json()["is_verified"] is True

    # Refresh token rotation works seamlessly after OAuth login
    rot = await harness.client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert rot.status_code == 200
    assert rot.json()["refresh_token"] != tokens["refresh_token"]

    # Second OAuth login finds the existing linked account instead of creating a duplicate
    cb2, _ = await _start_and_callback(harness, mock_state, "google", code="code-2")
    assert cb2.status_code == 200
    me2 = await harness.client.get(
        "/api/v1/users/me", headers=auth_headers(cb2.json()["access_token"])
    )
    assert me2.json()["id"] == me.json()["id"]


@pytest.mark.asyncio
async def test_oauth_login_frontend_redirect_uses_fragment(oauth_env) -> None:
    harness, mock_state = oauth_env
    cb, _ = await _start_and_callback(
        harness,
        mock_state,
        "google",
        redirect_uri="http://localhost:3000/auth/callback",
        redirect_callback=True,
    )
    assert cb.status_code == 302
    location = urlparse(cb.headers["location"])
    assert location.scheme == "http" and location.netloc == "localhost:3000"
    assert location.query == ""  # Tokens must NOT appear in query string
    fragment_params = parse_qs(location.fragment)
    assert "access_token" in fragment_params and "refresh_token" in fragment_params


@pytest.mark.asyncio
async def test_oauth_open_redirect_rejected(oauth_env) -> None:
    harness, _ = oauth_env
    resp = await harness.client.get(
        "/api/v1/auth/oauth/google/login",
        params={"redirect_uri": "https://evil.example.com/steal", "redirect": "false"},
    )
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "invalid_redirect_uri"


@pytest.mark.asyncio
async def test_github_microsoft_and_generic_oidc_logins(oauth_env, auth_headers) -> None:
    harness, mock_state = oauth_env

    # GitHub (non-OIDC, verified primary email)
    gh_cb, _ = await _start_and_callback(harness, mock_state, "github", code="gh-code")
    assert gh_cb.status_code == 200, gh_cb.text
    gh_me = await harness.client.get(
        "/api/v1/users/me", headers=auth_headers(gh_cb.json()["access_token"])
    )
    assert gh_me.json()["email"] == "gh.user@example.com"

    # Microsoft Entra ID (template {tenantid} issuer validation)
    mock_state.sub = "ms-sub-456"
    mock_state.email = "ms.user@example.com"
    ms_cb, _ = await _start_and_callback(harness, mock_state, "microsoft", code="ms-code")
    assert ms_cb.status_code == 200, ms_cb.text
    ms_me = await harness.client.get(
        "/api/v1/users/me", headers=auth_headers(ms_cb.json()["access_token"])
    )
    assert ms_me.json()["email"] == "ms.user@example.com"

    # Generic OIDC (registered as "okta")
    mock_state.sub = "okta-sub-789"
    mock_state.email = "okta.user@example.com"
    oidc_cb, _ = await _start_and_callback(harness, mock_state, "okta", code="okta-code")
    assert oidc_cb.status_code == 200, oidc_cb.text
    oidc_me = await harness.client.get(
        "/api/v1/users/me", headers=auth_headers(oidc_cb.json()["access_token"])
    )
    assert oidc_me.json()["email"] == "okta.user@example.com"


@pytest.mark.asyncio
async def test_invalid_and_reused_state_rejected(oauth_env) -> None:
    harness, mock_state = oauth_env

    bad = await harness.client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "abc", "state": "forged-state"},
    )
    assert bad.status_code == 400
    assert bad.json()["error_code"] == "invalid_oauth_state"

    # Replay of a consumed valid state must fail
    cb, consumed_state = await _start_and_callback(harness, mock_state, "google", code="once")
    assert cb.status_code == 200
    replay = await harness.client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "once", "state": consumed_state},
    )
    assert replay.status_code == 400
    assert replay.json()["error_code"] == "invalid_oauth_state"


@pytest.mark.asyncio
async def test_invalid_pkce_rejected(oauth_env) -> None:
    harness, mock_state = oauth_env
    start = await harness.client.get(
        "/api/v1/auth/oauth/google/login", params={"redirect": "false"}
    )
    state = _extract_auth_params(start.json()["authorization_url"], mock_state, code="pkce-code")
    # Tamper with expected challenge so verifier fails PKCE validation at the provider
    mock_state.expected_code_challenges["pkce-code"] = "tampered-challenge-value"

    cb = await harness.client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "pkce-code", "state": state},
    )
    assert cb.status_code == 400
    assert cb.json()["error_code"] == "oauth_token_exchange_failed"


@pytest.mark.asyncio
async def test_invalid_oidc_nonce_rejected(oauth_env) -> None:
    harness, mock_state = oauth_env
    mock_state.override_nonce = "wrong-nonce"
    cb, _ = await _start_and_callback(harness, mock_state, "google")
    assert cb.status_code == 401
    assert cb.json()["error_code"] == "invalid_nonce"


@pytest.mark.asyncio
async def test_expired_code_and_provider_failures(oauth_env) -> None:
    harness, mock_state = oauth_env

    # Expired authorization code (invalid_grant)
    mock_state.fail_token_exchange = "invalid_grant"
    exp, _ = await _start_and_callback(harness, mock_state, "google")
    assert exp.status_code == 400
    assert "expired" in exp.json()["message"].lower()

    # Provider 5xx failure
    mock_state.fail_token_exchange = "server_error"
    err, _ = await _start_and_callback(harness, mock_state, "google")
    assert err.status_code == 400

    # Provider network failure
    mock_state.fail_token_exchange = "network"
    net, _ = await _start_and_callback(harness, mock_state, "google")
    assert net.status_code == 401
    assert net.json()["error_code"] == "oauth_provider_error"

    # Provider cancellation (access_denied)
    mock_state.fail_token_exchange = None
    start = await harness.client.get(
        "/api/v1/auth/oauth/google/login", params={"redirect": "false"}
    )
    state = _extract_auth_params(start.json()["authorization_url"], mock_state)
    cancelled = await harness.client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"error": "access_denied", "state": state},
    )
    assert cancelled.status_code == 401
    assert cancelled.json()["error_code"] == "oauth_access_denied"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutator",
    [
        lambda s: setattr(s, "use_wrong_signature", True),
        lambda s: setattr(s, "override_aud", "wrong-audience"),
        lambda s: setattr(s, "override_iss", "https://evil-issuer.example.com"),
        lambda s: setattr(s, "override_exp", int(time.time()) - 60),
    ],
)
async def test_invalid_id_token_variants_rejected(oauth_env, mutator: Callable) -> None:
    harness, mock_state = oauth_env
    mutator(mock_state)
    cb, _ = await _start_and_callback(harness, mock_state, "google")
    assert cb.status_code == 401
    assert cb.json()["error_code"] == "invalid_id_token"


@pytest.mark.asyncio
async def test_no_auto_merge_then_explicit_link_multiple_providers_and_unlink(
    oauth_env, auth_headers
) -> None:
    harness, mock_state = oauth_env

    # Create a standard password-based local account
    await harness.register_and_verify(
        name="Local User", email="shared@example.com", password=STRONG_PASSWORD
    )
    local_tokens = await harness.login(email="shared@example.com", password=STRONG_PASSWORD)
    headers = auth_headers(local_tokens["access_token"])

    # Attempting OAuth login with matching email must NOT auto-merge
    mock_state.email = "shared@example.com"
    mock_state.sub = "google-shared-1"
    auto, _ = await _start_and_callback(harness, mock_state, "google")
    assert auto.status_code == 409
    assert auto.json()["error_code"] == "oauth_account_link_required"

    # Explicitly link Google account
    link_g = await harness.client.post("/api/v1/auth/oauth/google/link", headers=headers)
    assert link_g.status_code == 200
    g_state = _extract_auth_params(link_g.json()["authorization_url"], mock_state, code="link-g")
    cb_g = await harness.client.get(
        "/api/v1/auth/oauth/google/callback", params={"code": "link-g", "state": g_state}
    )
    assert cb_g.status_code == 200
    assert cb_g.json()["account"]["provider"] == "google"

    # Link a second provider (GitHub) to the same internal user
    link_gh = await harness.client.post("/api/v1/auth/oauth/github/link", headers=headers)
    assert link_gh.status_code == 200
    gh_state = _extract_auth_params(
        link_gh.json()["authorization_url"], mock_state, code="link-gh"
    )
    cb_gh = await harness.client.get(
        "/api/v1/auth/oauth/github/callback", params={"code": "link-gh", "state": gh_state}
    )
    assert cb_gh.status_code == 200

    # List linked accounts shows both
    accounts = await harness.client.get("/api/v1/auth/oauth/accounts", headers=headers)
    assert accounts.status_code == 200
    assert sorted(a["provider"] for a in accounts.json()) == ["github", "google"]

    # Another user trying to link the SAME Google identity must be rejected (409)
    await harness.register_and_verify(
        name="Other User", email="other@example.com", password=STRONG_PASSWORD
    )
    other_tokens = await harness.login(email="other@example.com", password=STRONG_PASSWORD)
    link_dup = await harness.client.post(
        "/api/v1/auth/oauth/google/link", headers=auth_headers(other_tokens["access_token"])
    )
    dup_state = _extract_auth_params(
        link_dup.json()["authorization_url"], mock_state, code="link-dup"
    )
    cb_dup = await harness.client.get(
        "/api/v1/auth/oauth/google/callback", params={"code": "link-dup", "state": dup_state}
    )
    assert cb_dup.status_code == 409
    assert cb_dup.json()["error_code"] == "oauth_identity_already_linked"

    # Unlinking Google succeeds and revokes the stored provider token
    unlink = await harness.client.delete("/api/v1/auth/oauth/google/unlink", headers=headers)
    assert unlink.status_code == 200
    assert unlink.json()["provider_token_revoked"] is True
    assert len(mock_state.revoked_tokens) == 1

    # Unlinking GitHub also succeeds because user still has password login
    unlink_gh = await harness.client.delete("/api/v1/auth/oauth/github/unlink", headers=headers)
    assert unlink_gh.status_code == 200


@pytest.mark.asyncio
async def test_cannot_unlink_only_auth_method_for_oauth_only_user(oauth_env, auth_headers) -> None:
    harness, mock_state = oauth_env
    cb, _ = await _start_and_callback(harness, mock_state, "google")
    assert cb.status_code == 200
    headers = auth_headers(cb.json()["access_token"])

    unlink = await harness.client.delete("/api/v1/auth/oauth/google/unlink", headers=headers)
    assert unlink.status_code == 400
    assert unlink.json()["error_code"] == "cannot_unlink_only_auth_method"


@pytest.mark.asyncio
async def test_oauth_only_user_can_set_password_and_login_with_email(
    oauth_env, auth_headers
) -> None:
    harness, mock_state = oauth_env
    cb, _ = await _start_and_callback(harness, mock_state, "google")
    assert cb.status_code == 200
    headers = auth_headers(cb.json()["access_token"])

    # Initially has_password is False and password login fails
    me_before = await harness.client.get("/api/v1/users/me", headers=headers)
    assert me_before.status_code == 200
    assert me_before.json()["has_password"] is False

    no_pw_login = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "oauth.user@example.com", "password": STRONG_PASSWORD},
    )
    assert no_pw_login.status_code == 401

    # Set password directly while authenticated via OAuth
    set_pw = await harness.client.post(
        "/api/v1/users/set-password",
        headers=headers,
        json={"new_password": STRONG_PASSWORD},
    )
    assert set_pw.status_code == 200

    # Calling set-password a second time is blocked (must use change-password)
    set_again = await harness.client.post(
        "/api/v1/users/set-password",
        headers=headers,
        json={"new_password": "AnotherPassword!2027"},
    )
    assert set_again.status_code == 400
    assert set_again.json()["error_code"] == "password_already_set"

    # has_password is now True, email/password login works, and OAuth can be safely unlinked
    me_after = await harness.client.get("/api/v1/users/me", headers=headers)
    assert me_after.json()["has_password"] is True

    pw_login = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "oauth.user@example.com", "password": STRONG_PASSWORD},
    )
    assert pw_login.status_code == 200

    unlink = await harness.client.delete("/api/v1/auth/oauth/google/unlink", headers=headers)
    assert unlink.status_code == 200
