"""Tests for RBAC/PBAC authorization and administrative endpoints."""

import pytest

from app.core.rbac import RoleName
from tests.conftest import SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD, AppHarness


@pytest.mark.asyncio
async def test_rbac_blocks_non_admins(harness: AppHarness, auth_headers) -> None:
    await harness.register_and_verify(email="regular@example.com")
    user_tokens = await harness.login(email="regular@example.com")

    _, mod_tokens = await harness.create_user_with_role(
        name="Mod User", email="mod@example.com", role=RoleName.MODERATOR
    )

    for tokens in (user_tokens, mod_tokens):
        resp = await harness.client.get(
            "/api/v1/admin/users", headers=auth_headers(tokens["access_token"])
        )
        assert resp.status_code == 403


@pytest.mark.asyncio
async def test_admin_user_search_update_role_and_deactivate(harness: AppHarness, auth_headers) -> None:
    target = await harness.register_and_verify(name="Target Bob", email="bob@example.com")
    _, admin_tokens = await harness.create_user_with_role(
        name="Admin User", email="admin@example.com", role=RoleName.ADMIN
    )
    headers = auth_headers(admin_tokens["access_token"])

    # Search users
    listing = await harness.client.get("/api/v1/admin/users?search=bob", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert body["items"][0]["email"] == "bob@example.com"

    # Get single user
    detail = await harness.client.get(f"/api/v1/admin/users/{target['id']}", headers=headers)
    assert detail.status_code == 200

    # Update role to MODERATOR
    role_upd = await harness.client.patch(
        f"/api/v1/admin/users/{target['id']}/role",
        headers=headers,
        json={"roles": ["MODERATOR"]},
    )
    assert role_upd.status_code == 200
    assert role_upd.json()["roles"] == ["MODERATOR"]

    # ADMIN cannot promote to SUPER_ADMIN
    escalate = await harness.client.patch(
        f"/api/v1/admin/users/{target['id']}/role",
        headers=headers,
        json={"roles": ["SUPER_ADMIN"]},
    )
    assert escalate.status_code == 403

    # Update attributes
    patch = await harness.client.patch(
        f"/api/v1/admin/users/{target['id']}",
        headers=headers,
        json={"name": "Robert Bob", "unlock_account": True},
    )
    assert patch.status_code == 200
    assert patch.json()["name"] == "Robert Bob"

    # Disable user (is_active=False) blocks login with 403 account_inactive
    disable = await harness.client.patch(
        f"/api/v1/admin/users/{target['id']}",
        headers=headers,
        json={"is_active": False},
    )
    assert disable.status_code == 200
    from tests.conftest import STRONG_PASSWORD

    disabled_login = await harness.client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": STRONG_PASSWORD},
    )
    assert disabled_login.status_code == 403
    assert disabled_login.json()["error_code"] == "account_inactive"

    # Soft delete (deactivate) allowed for ADMIN
    deact = await harness.client.delete(f"/api/v1/admin/users/{target['id']}", headers=headers)
    assert deact.status_code == 200

    # Permanent delete blocked for regular ADMIN
    perm = await harness.client.delete(
        f"/api/v1/admin/users/{target['id']}?permanent=true", headers=headers
    )
    assert perm.status_code == 403

    # Audit logs accessible to ADMIN
    audits = await harness.client.get("/api/v1/admin/audit-logs", headers=headers)
    assert audits.status_code == 200
    assert audits.json()["total"] >= 1


@pytest.mark.asyncio
async def test_super_admin_privileges(harness: AppHarness, auth_headers) -> None:
    target = await harness.register_and_verify(name="To Delete", email="delme@example.com")
    sa_tokens = await harness.login(email=SUPERADMIN_EMAIL, password=SUPERADMIN_PASSWORD)
    headers = auth_headers(sa_tokens["access_token"])

    promote = await harness.client.patch(
        f"/api/v1/admin/users/{target['id']}/role",
        headers=headers,
        json={"roles": ["ADMIN"]},
    )
    assert promote.status_code == 200
    assert promote.json()["roles"] == ["ADMIN"]

    # SUPER_ADMIN can permanently delete
    delete = await harness.client.delete(
        f"/api/v1/admin/users/{target['id']}?permanent=true", headers=headers
    )
    assert delete.status_code == 200

    gone = await harness.client.get(f"/api/v1/admin/users/{target['id']}", headers=headers)
    assert gone.status_code == 404
