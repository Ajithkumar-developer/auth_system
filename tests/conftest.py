"""Shared pytest fixtures spinning up an isolated async app, DB, and in-memory Redis/email."""

import re
from collections.abc import AsyncGenerator
from dataclasses import dataclass

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.rbac import RoleName
from app.db.base import utcnow
from app.main import create_app
from app.models.role import Role, UserRole
from app.models.user import User

STRONG_PASSWORD = "StrongPassword!2026"
NEW_STRONG_PASSWORD = "NewerStrongPass@2027"
SUPERADMIN_EMAIL = "superadmin@example.com"
SUPERADMIN_PASSWORD = "SuperAdminPass!2026"


def extract_token_from_email(text_body: str) -> str:
    """Extract raw verification/reset token from captured email body."""
    match = re.search(r"token=([A-Za-z0-9\-_]+)", text_body)
    assert match is not None, f"Could not find token in email body: {text_body!r}"
    return match.group(1)


def make_test_settings(**overrides) -> Settings:
    defaults = dict(
        ENVIRONMENT="testing",
        DEBUG=False,
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        REDIS_ENABLED=False,
        EMAIL_BACKEND="memory",
        JWT_ALGORITHM="HS256",
        JWT_SECRET_KEY="test-secret-key-that-is-well-over-32-characters-long!",
        ACCESS_TOKEN_EXPIRE_MINUTES=15,
        REFRESH_TOKEN_EXPIRE_DAYS=7,
        ARGON2_TIME_COST=1,
        ARGON2_MEMORY_COST=16384,  # Fast for tests while still real Argon2id
        ARGON2_PARALLELISM=1,
        REQUIRE_EMAIL_VERIFICATION=True,
        MAX_FAILED_LOGIN_ATTEMPTS=5,
        LOCKOUT_DURATION_MINUTES=15,
        PROGRESSIVE_DELAY_ENABLED=False,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_DEFAULT_REQUESTS=500,
        RATE_LIMIT_LOGIN_REQUESTS=100,
        RATE_LIMIT_REGISTER_REQUESTS=100,
        RATE_LIMIT_PASSWORD_RESET_REQUESTS=100,
        RATE_LIMIT_RESEND_VERIFICATION_REQUESTS=100,
        SEED_DEFAULT_ROLES=True,
        FIRST_SUPERUSER_EMAIL=SUPERADMIN_EMAIL,
        FIRST_SUPERUSER_PASSWORD=SUPERADMIN_PASSWORD,
        FIRST_SUPERUSER_NAME="Test Super Admin",
        LOG_FORMAT="text",
    )
    defaults.update(overrides)
    return Settings(**defaults)


@dataclass
class AppHarness:
    app: FastAPI
    client: AsyncClient
    settings: Settings

    @property
    def outbox(self):
        return self.app.state.email_service.outbox

    async def db_session(self) -> AsyncSession:
        return self.app.state.session_factory()

    async def register_and_verify(
        self,
        *,
        name: str = "Jane Doe",
        email: str = "jane@example.com",
        password: str = STRONG_PASSWORD,
    ) -> dict:
        self.app.state.email_service.clear_outbox()
        reg = await self.client.post(
            "/api/v1/auth/register",
            json={"name": name, "email": email, "password": password},
        )
        assert reg.status_code == 201, reg.text
        token = extract_token_from_email(self.outbox[-1].text_body)
        ver = await self.client.post("/api/v1/auth/verify-email", json={"token": token})
        assert ver.status_code == 200, ver.text
        return reg.json()

    async def login(
        self,
        *,
        email: str = "jane@example.com",
        password: str = STRONG_PASSWORD,
        user_agent: str = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0",
    ) -> dict:
        resp = await self.client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
            headers={"User-Agent": user_agent},
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    async def create_user_with_role(
        self,
        *,
        name: str,
        email: str,
        role: RoleName,
        password: str = STRONG_PASSWORD,
    ) -> tuple[dict, dict]:
        user_data = await self.register_and_verify(name=name, email=email, password=password)
        async with self.app.state.session_factory() as session:
            user = (await session.execute(select(User).where(User.email == email.lower()))).scalar_one()
            target_role = (await session.execute(select(Role).where(Role.name == role.value))).scalar_one()
            session.add(UserRole(user_id=user.id, role_id=target_role.id))
            user.verified_at = utcnow()
            await session.commit()
        tokens = await self.login(email=email, password=password)
        return user_data, tokens


@pytest_asyncio.fixture
async def harness() -> AsyncGenerator[AppHarness, None]:
    settings = make_test_settings()
    app = create_app(settings, auto_create_tables=True)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield AppHarness(app=app, client=client, settings=settings)


@pytest.fixture
def auth_headers():
    def _headers(access_token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {access_token}"}

    return _headers
