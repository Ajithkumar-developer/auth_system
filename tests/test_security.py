"""Security tests: JWT validation/expiration, RS256, rate limiting, headers, log redaction."""

import logging
from datetime import timedelta

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient

from app.core.logging import SensitiveDataFilter
from app.core.security import create_access_token, decode_access_token
from app.main import create_app
from tests.conftest import STRONG_PASSWORD, AppHarness, make_test_settings


@pytest.mark.asyncio
async def test_unauthorized_and_malformed_jwt(harness: AppHarness) -> None:
    assert (await harness.client.get("/api/v1/users/me")).status_code == 401
    assert (
        await harness.client.get(
            "/api/v1/users/me", headers={"Authorization": "Bearer not.a.valid.jwt"}
        )
    ).status_code == 401

    # Tampered / wrong-key signed JWT
    forged = jwt.encode(
        {
            "sub": "00000000-0000-0000-0000-000000000001",
            "sid": "00000000-0000-0000-0000-000000000002",
            "jti": "fake-jti",
            "type": "access",
            "iss": harness.settings.JWT_ISSUER,
            "aud": harness.settings.JWT_AUDIENCE,
            "iat": 1700000000,
            "exp": 4000000000,
        },
        "completely-wrong-signing-key-value-32chars!",
        algorithm="HS256",
    )
    resp = await harness.client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {forged}"}
    )
    assert resp.status_code == 401
    assert resp.json()["error_code"] == "invalid_token"


@pytest.mark.asyncio
async def test_access_token_expiration(harness: AppHarness, auth_headers) -> None:
    user = await harness.register_and_verify(email="expjwt@example.com")
    tokens = await harness.login(email="expjwt@example.com")

    expired_jwt, _ = create_access_token(
        user_id=user["id"],
        email=user["email"],
        session_id=tokens["session_id"],
        roles=["USER"],
        permissions=["profile:read"],
        settings=harness.settings,
        expires_delta=timedelta(seconds=-5),
    )
    resp = await harness.client.get("/api/v1/users/me", headers=auth_headers(expired_jwt))
    assert resp.status_code == 401
    assert resp.json()["error_code"] == "token_expired"


def test_rs256_jwt_roundtrip() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()

    rs_settings = make_test_settings(
        JWT_ALGORITHM="RS256",
        JWT_PRIVATE_KEY=priv_pem,
        JWT_PUBLIC_KEY=pub_pem,
    )
    token, _ = create_access_token(
        user_id="00000000-0000-0000-0000-000000000001",
        email="rs@example.com",
        session_id="00000000-0000-0000-0000-000000000002",
        roles=["USER"],
        permissions=["profile:read"],
        settings=rs_settings,
    )
    decoded = decode_access_token(token, rs_settings)
    assert decoded["email"] == "rs@example.com"
    assert decoded["type"] == "access"


@pytest.mark.asyncio
async def test_security_headers_and_request_id(harness: AppHarness) -> None:
    resp = await harness.client.get("/api/v1/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert resp.headers["Cache-Control"] == "no-store"
    assert "Content-Security-Policy" in resp.headers
    assert "X-Request-ID" in resp.headers


@pytest.mark.asyncio
async def test_rate_limiting_login_and_password_reset() -> None:
    settings = make_test_settings(
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_LOGIN_REQUESTS=3,
        RATE_LIMIT_LOGIN_WINDOW_SECONDS=60,
        RATE_LIMIT_PASSWORD_RESET_REQUESTS=2,
        RATE_LIMIT_PASSWORD_RESET_WINDOW_SECONDS=60,
    )
    app = create_app(settings, auto_create_tables=True)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            for _ in range(3):
                r = await client.post(
                    "/api/v1/auth/login",
                    json={"email": "rl@example.com", "password": STRONG_PASSWORD},
                )
                assert r.status_code == 401
            blocked = await client.post(
                "/api/v1/auth/login",
                json={"email": "rl@example.com", "password": STRONG_PASSWORD},
            )
            assert blocked.status_code == 429
            assert "Retry-After" in blocked.headers

            for _ in range(2):
                r = await client.post(
                    "/api/v1/auth/forgot-password",
                    json={"email": "rl@example.com"},
                )
                assert r.status_code == 202
            blocked_reset = await client.post(
                "/api/v1/auth/forgot-password",
                json={"email": "rl@example.com"},
            )
            assert blocked_reset.status_code == 429


def test_logging_redacts_bearer_and_jwt() -> None:
    filt = SensitiveDataFilter()
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=f"Authorization: Bearer {fake_jwt}",
        args=(),
        exc_info=None,
    )
    assert filt.filter(record) is True
    assert fake_jwt not in record.msg
    assert "[REDACTED]" in record.msg
