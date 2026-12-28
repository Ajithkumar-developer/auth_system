"""Idempotent database seeding for RBAC roles, permissions, and optional bootstrap super admin."""

import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.rbac import (
    PERMISSION_DESCRIPTIONS,
    ROLE_DESCRIPTIONS,
    ROLE_PERMISSIONS_MATRIX,
    PermissionCode,
    RoleName,
)
from app.db.base import utcnow
from app.models.role import Permission, Role, RolePermission, UserRole
from app.models.user import User

logger = logging.getLogger(__name__)


async def seed_roles_and_permissions(session: AsyncSession) -> dict[str, Role]:
    """Ensure all system roles, permissions, and their mappings exist (idempotent)."""
    # 1. Permissions
    existing_perms_result = await session.execute(select(Permission))
    perms_by_code: dict[str, Permission] = {p.code: p for p in existing_perms_result.scalars().all()}

    for perm_code in PermissionCode:
        resource, action, description = PERMISSION_DESCRIPTIONS[perm_code]
        if perm_code.value not in perms_by_code:
            perm = Permission(
                code=perm_code.value,
                resource=resource,
                action=action,
                description=description,
            )
            session.add(perm)
            perms_by_code[perm_code.value] = perm
    await session.flush()

    # 2. Roles
    existing_roles_result = await session.execute(select(Role))
    roles_by_name: dict[str, Role] = {r.name: r for r in existing_roles_result.scalars().all()}

    for role_name in RoleName:
        if role_name.value not in roles_by_name:
            role = Role(
                name=role_name.value,
                description=ROLE_DESCRIPTIONS[role_name],
                is_system=True,
            )
            session.add(role)
            roles_by_name[role_name.value] = role
    await session.flush()

    # 3. Role-Permission mappings
    existing_rp_result = await session.execute(select(RolePermission))
    existing_pairs = {(rp.role_id, rp.permission_id) for rp in existing_rp_result.scalars().all()}

    for role_name, perm_codes in ROLE_PERMISSIONS_MATRIX.items():
        role = roles_by_name[role_name.value]
        for perm_code in perm_codes:
            perm = perms_by_code[perm_code.value]
            pair = (role.id, perm.id)
            if pair not in existing_pairs:
                session.add(RolePermission(role_id=role.id, permission_id=perm.id))
                existing_pairs.add(pair)

    await session.flush()
    return roles_by_name


async def seed_bootstrap_superuser(
    session: AsyncSession,
    settings: Settings,
    roles_by_name: dict[str, Role],
    hash_password_fn,
) -> User | None:
    """Create initial SUPER_ADMIN account from env vars if configured and missing."""
    if not settings.FIRST_SUPERUSER_EMAIL or not settings.FIRST_SUPERUSER_PASSWORD:
        return None

    email = settings.FIRST_SUPERUSER_EMAIL.strip().lower()
    result = await session.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    if user is not None:
        return user

    user = User(
        name=settings.FIRST_SUPERUSER_NAME,
        email=email,
        password_hash=hash_password_fn(settings.FIRST_SUPERUSER_PASSWORD),
        is_active=True,
        is_verified=True,
        verified_at=utcnow(),
    )
    session.add(user)
    await session.flush()

    super_role = roles_by_name[RoleName.SUPER_ADMIN.value]
    session.add(UserRole(user_id=user.id, role_id=super_role.id, assigned_by=user.id))
    await session.flush()
    logger.info("Bootstrap SUPER_ADMIN account created for %s.", email)
    return user
