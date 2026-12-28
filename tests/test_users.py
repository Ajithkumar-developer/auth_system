"""Tests for user profile, password change, session management, and account deactivation."""

import pytest

from tests.conftest import NEW_STRONG_PASSWORD, STRONG_PASSWORD, AppHarness


@pytest.mark.asyncio
async def test_profile_get_and_update(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(name="Original Name", email="profile@example.com")
    tokens = await harness.login(email="profile@example.com")

    me = await harness.client.get("/api/v1/users/me", headers=auth_headers(tokens["access_token"]))
    assert me.status_code == 200
    assert me.json()["name"] == "Original Name"
    assert "profile:read" in me.json()["permissions"]

    upd = await harness.client.put(
        "/api/v1/users/me",
        headers=auth_headers(tokens["access_token"]),
        json={"name": "  Updated   Name  "},
    )
    assert upd.status_code == 200
    assert upd.json()["name"] == "Updated Name"


@pytest.mark.asyncio
async def test_change_password_revokes_existing_sessions(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="chpw@example.com")
    pair1 = await harness.login(email="chpw@example.com")
    pair2 = await harness.login(email="chpw@example.com")

    # Wrong current password rejected
    wrong = await harness.client.post(
        "/api/v1/users/change-password",
        headers=auth_headers(pair1["access_token"]),
        json={"current_password": "WrongPassword!1", "new_password": NEW_STRONG_PASSWORD},
    )
    assert wrong.status_code == 401

    # Same password rejected
    same = await harness.client.post(
        "/api/v1/users/change-password",
        headers=auth_headers(pair1["access_token"]),
        json={"current_password": STRONG_PASSWORD, "new_password": STRONG_PASSWORD},
    )
    assert same.status_code == 400

    # Valid change succeeds and revokes all sessions
    ok = await harness.client.post(
        "/api/v1/users/change-password",
        headers=auth_headers(pair1["access_token"]),
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_STRONG_PASSWORD},
    )
    assert ok.status_code == 200

    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair1["access_token"]))
    ).status_code == 401
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair2["access_token"]))
    ).status_code == 401

    # Can immediately login with new password
    pair3 = await harness.login(email="chpw@example.com", password=NEW_STRONG_PASSWORD)
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair3["access_token"]))
    ).status_code == 200


@pytest.mark.asyncio
async def test_list_and_revoke_individual_session(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="mysess@example.com")
    pair1 = await harness.login(
        email="mysess@example.com",
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/605.1",
    )
    pair2 = await harness.login(
        email="mysess@example.com",
        user_agent="Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
    )

    resp = await harness.client.get(
        "/api/v1/users/me/sessions", headers=auth_headers(pair2["access_token"])
    )
    assert resp.status_code == 200
    sessions = resp.json()
    assert len(sessions) == 2
    current_flags = {s["id"]: s["is_current"] for s in sessions}
    assert current_flags[pair2["session_id"]] is True
    assert current_flags[pair1["session_id"]] is False

    # Revoke pair1 remotely from pair2
    rev = await harness.client.delete(
        f"/api/v1/users/me/sessions/{pair1['session_id']}",
        headers=auth_headers(pair2["access_token"]),
    )
    assert rev.status_code == 200

    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair1["access_token"]))
    ).status_code == 401
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(pair2["access_token"]))
    ).status_code == 200


@pytest.mark.asyncio
async def test_deactivate_own_account(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="bye@example.com")
    tokens = await harness.login(email="bye@example.com")

    resp = await harness.client.delete(
        "/api/v1/users/me", headers=auth_headers(tokens["access_token"])
    )
    assert resp.status_code == 200

    # Token invalid & login rejected (generic 401 prevents leaking deleted account state)
    assert (
        await harness.client.get("/api/v1/users/me", headers=auth_headers(tokens["access_token"]))
    ).status_code == 401
    login_resp = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "bye@example.com", "password": STRONG_PASSWORD},
    )
    assert login_resp.status_code == 401
