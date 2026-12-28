"""Comprehensive tests for registration, email verification, login, lockout, rotation, reuse, and password reset."""

from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.security import hash_token
from app.db.base import utcnow
from app.models.audit_log import AuditLog
from app.models.user import User
from app.models.verification_token import EmailVerificationToken, PasswordResetToken
from tests.conftest import (
    NEW_STRONG_PASSWORD,
    STRONG_PASSWORD,
    AppHarness,
    extract_token_from_email,
)


@pytest.mark.asyncio
async def test_health_endpoint(harness: AppHarness) -> None:
    resp = await harness.client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["checks"]["database"] == "up"
    assert body["checks"]["cache"] == "up"


@pytest.mark.asyncio
async def test_register_success_and_no_secret_leak(harness: AppHarness) -> None:
    resp = await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Alice Smith", "email": "  ALICE@Example.COM  ", "password": STRONG_PASSWORD},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "alice@example.com"
    assert data["name"] == "Alice Smith"
    assert data["is_active"] is True
    assert data["is_verified"] is False
    assert data["roles"] == ["USER"]
    assert "password" not in data
    assert "password_hash" not in data
    assert len(harness.outbox) == 1

    # Verify DB never stores plaintext password or raw verification token
    raw_token = extract_token_from_email(harness.outbox[0].text_body)
    async with harness.app.state.session_factory() as session:
        user = (await session.execute(select(User).where(User.email == "alice@example.com"))).scalar_one()
        assert user.password_hash.startswith("$argon2id$")
        assert STRONG_PASSWORD not in user.password_hash
        vt = (await session.execute(select(EmailVerificationToken))).scalar_one()
        assert vt.token_hash == hash_token(raw_token)
        assert vt.token_hash != raw_token


@pytest.mark.asyncio
async def test_register_duplicate_email_conflict(harness: AppHarness) -> None:
    await harness.register_and_verify(email="dup@example.com")
    resp = await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Dup Two", "email": "DUP@example.com", "password": STRONG_PASSWORD},
    )
    assert resp.status_code == 409
    assert resp.json()["error_code"] == "conflict"


@pytest.mark.asyncio
async def test_register_validation_weak_password_and_bad_email(harness: AppHarness) -> None:
    bad_pw = await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Weak User", "email": "weak@example.com", "password": "short"},
    )
    assert bad_pw.status_code == 422
    # Ensure raw password is never echoed back in validation errors
    assert "short" not in bad_pw.text or '"input"' not in bad_pw.text

    bad_email = await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Bad Email", "email": "not-an-email", "password": STRONG_PASSWORD},
    )
    assert bad_email.status_code == 422


@pytest.mark.asyncio
async def test_login_blocked_until_email_verified_and_token_single_use(harness: AppHarness) -> None:
    reg = await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Verify Me", "email": "verify@example.com", "password": STRONG_PASSWORD},
    )
    assert reg.status_code == 201

    unverified = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "verify@example.com", "password": STRONG_PASSWORD},
    )
    assert unverified.status_code == 403
    assert unverified.json()["error_code"] == "email_not_verified"

    raw_token = extract_token_from_email(harness.outbox[-1].text_body)
    ok = await harness.client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert ok.status_code == 200

    # Reusing the same verification token must fail
    reused = await harness.client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert reused.status_code == 400

    # Now login succeeds
    tokens = await harness.login(email="verify@example.com")
    assert "access_token" in tokens and "refresh_token" in tokens


@pytest.mark.asyncio
async def test_verify_email_expired_and_resend(harness: AppHarness) -> None:
    await harness.client.post(
        "/api/v1/auth/register",
        json={"name": "Late User", "email": "late@example.com", "password": STRONG_PASSWORD},
    )
    old_token = extract_token_from_email(harness.outbox[-1].text_body)

    async with harness.app.state.session_factory() as session:
        vt = (await session.execute(select(EmailVerificationToken))).scalar_one()
        vt.expires_at = utcnow() - timedelta(minutes=5)
        await session.commit()

    expired = await harness.client.post("/api/v1/auth/verify-email", json={"token": old_token})
    assert expired.status_code == 400

    # Resend returns 202 for both real and nonexistent emails (anti-enumeration)
    resend_unknown = await harness.client.post(
        "/api/v1/auth/resend-verification", json={"email": "nobody@example.com"}
    )
    assert resend_unknown.status_code == 202

    resend_real = await harness.client.post(
        "/api/v1/auth/resend-verification", json={"email": "late@example.com"}
    )
    assert resend_real.status_code == 202
    new_token = extract_token_from_email(harness.outbox[-1].text_body)
    assert new_token != old_token

    verified = await harness.client.post("/api/v1/auth/verify-email", json={"token": new_token})
    assert verified.status_code == 200


@pytest.mark.asyncio
async def test_login_invalid_credentials_and_account_lockout(harness: AppHarness) -> None:
    await harness.register_and_verify(email="lock@example.com")

    # Non-existent user returns generic 401
    missing = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "ghost@example.com", "password": STRONG_PASSWORD},
    )
    assert missing.status_code == 401

    # 5 failed attempts trigger lockout
    for _ in range(harness.settings.MAX_FAILED_LOGIN_ATTEMPTS):
        fail = await harness.client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": "WrongPassword!999"},
        )
        assert fail.status_code == 401

    # Even the CORRECT password must be rejected while locked
    locked = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "lock@example.com", "password": STRONG_PASSWORD},
    )
    assert locked.status_code == 423
    assert locked.json()["error_code"] == "account_locked"


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_reuse_detection(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="rotate@example.com")
    pair1 = await harness.login(email="rotate@example.com")

    # Rotate once: succeeds and issues new pair
    rot = await harness.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair1["refresh_token"]},
    )
    assert rot.status_code == 200
    pair2 = rot.json()
    assert pair2["refresh_token"] != pair1["refresh_token"]
    assert pair2["session_id"] == pair1["session_id"]

    # New access token works
    me_ok = await harness.client.get("/api/v1/users/me", headers=auth_headers(pair2["access_token"]))
    assert me_ok.status_code == 200

    # ATTACK: reuse old refresh token pair1["refresh_token"]
    reuse = await harness.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair1["refresh_token"]},
    )
    assert reuse.status_code == 401
    assert reuse.json()["error_code"] == "token_reuse_detected"

    # ENTIRE family (including pair2!) and session must now be revoked
    after_reuse_refresh = await harness.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair2["refresh_token"]},
    )
    assert after_reuse_refresh.status_code == 401

    after_reuse_me = await harness.client.get(
        "/api/v1/users/me", headers=auth_headers(pair2["access_token"])
    )
    assert after_reuse_me.status_code == 401

    # Confirm security audit log recorded the reuse detection
    async with harness.app.state.session_factory() as session:
        evts = (
            await session.execute(
                select(AuditLog).where(AuditLog.event_type == "REFRESH_TOKEN_REUSE_DETECTED")
            )
        ).scalars().all()
        assert len(evts) >= 1


@pytest.mark.asyncio
async def test_logout_and_logout_all(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="sessions@example.com")
    pair1 = await harness.login(email="sessions@example.com", user_agent="Chrome on Windows")
    pair2 = await harness.login(email="sessions@example.com", user_agent="Firefox on Linux")

    # Logout session 1
    out = await harness.client.post(
        "/api/v1/auth/logout",
        headers=auth_headers(pair1["access_token"]),
        json={"refresh_token": pair1["refresh_token"]},
    )
    assert out.status_code == 200

    # Session 1 access & refresh tokens are immediately rejected
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair1["access_token"]))
    ).status_code == 401
    assert (
        await harness.client.post(
            "/api/v1/auth/refresh", json={"refresh_token": pair1["refresh_token"]}
        )
    ).status_code == 401

    # Session 2 still works
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair2["access_token"]))
    ).status_code == 200

    # Open session 3 and call logout-all
    pair3 = await harness.login(email="sessions@example.com", user_agent="Safari on iPhone")
    out_all = await harness.client.post(
        "/api/v1/auth/logout-all", headers=auth_headers(pair2["access_token"])
    )
    assert out_all.status_code == 200

    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair2["access_token"]))
    ).status_code == 401
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair3["access_token"]))
    ).status_code == 401


@pytest.mark.asyncio
async def test_forgot_and_reset_password_revokes_sessions(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="reset@example.com")
    pair = await harness.login(email="reset@example.com")
    harness.app.state.email_service.clear_outbox()

    # Non-existent email returns generic 202 and sends no email
    ghost = await harness.client.post(
        "/api/v1/auth/forgot-password", json={"email": "missing@example.com"}
    )
    assert ghost.status_code == 202
    assert len(harness.outbox) == 0

    # Real user receives single-use reset token (stored hashed)
    req = await harness.client.post(
        "/api/v1/auth/forgot-password", json={"email": "reset@example.com"}
    )
    assert req.status_code == 202
    assert len(harness.outbox) == 1
    raw_reset = extract_token_from_email(harness.outbox[0].text_body)

    async with harness.app.state.session_factory() as session:
        prt = (await session.execute(select(PasswordResetToken))).scalar_one()
        assert prt.token_hash == hash_token(raw_reset)
        assert prt.token_hash != raw_reset

    # Reset password succeeds
    done = await harness.client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_reset, "new_password": NEW_STRONG_PASSWORD},
    )
    assert done.status_code == 200

    # Token is single-use
    again = await harness.client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_reset, "new_password": "AnotherPassword!2028"},
    )
    assert again.status_code == 400

    # Previous session invalidated
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair["access_token"]))
    ).status_code == 401

    # Old password fails, new password succeeds immediately
    old_login = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "reset@example.com", "password": STRONG_PASSWORD},
    )
    assert old_login.status_code == 401

    new_tokens = await harness.login(email="reset@example.com", password=NEW_STRONG_PASSWORD)
    assert (
        await harness.client.get(
            "/api/v1/users/me", headers=auth_headers(new_tokens["access_token"])
        )
    ).status_code == 200


@pytest.mark.asyncio
async def test_reset_password_expired_token(harness: AppHarness) -> None:
    await harness.register_and_verify(email="expreset@example.com")
    harness.app.state.email_service.clear_outbox()
    await harness.client.post(
        "/api/v1/auth/forgot-password", json={"email": "expreset@example.com"}
    )
    raw_reset = extract_token_from_email(harness.outbox[0].text_body)

    async with harness.app.state.session_factory() as session:
        prt = (await session.execute(select(PasswordResetToken))).scalar_one()
        prt.expires_at = utcnow() - timedelta(minutes=1)
        await session.commit()

    resp = await harness.client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_reset, "new_password": NEW_STRONG_PASSWORD},
    )
    assert resp.status_code == 400
