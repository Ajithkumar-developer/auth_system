"""RBAC roles, permissions, and default role-to-permission matrix."""

from enum import StrEnum


class RoleName(StrEnum):
    """System-defined RBAC roles."""

    SUPER_ADMIN = "SUPER_ADMIN"
    ADMIN = "ADMIN"
    MODERATOR = "MODERATOR"
    USER = "USER"


class PermissionCode(StrEnum):
    """Fine-grained permission codes for PBAC checks."""

    # Profile & own sessions
    PROFILE_READ = "profile:read"
    PROFILE_UPDATE = "profile:update"
    PROFILE_DELETE = "profile:delete"
    SESSIONS_MANAGE = "sessions:manage"

    # User administration
    USERS_READ = "users:read"
    USERS_UPDATE = "users:update"
    USERS_DEACTIVATE = "users:deactivate"
    USERS_DELETE = "users:delete"
    USERS_MANAGE_ROLES = "users:manage_roles"

    # System administration & observability
    ROLES_MANAGE = "roles:manage"
    AUDIT_READ = "audit:read"

    # Moderation
    MODERATION_READ = "moderation:read"
    MODERATION_WRITE = "moderation:write"


ROLE_DESCRIPTIONS: dict[RoleName, str] = {
    RoleName.SUPER_ADMIN: "Unrestricted system administrator with full access.",
    RoleName.ADMIN: "Administrative user capable of managing users and roles.",
    RoleName.MODERATOR: "Content and community moderator with limited user read access.",
    RoleName.USER: "Standard authenticated user with self-service access.",
}

PERMISSION_DESCRIPTIONS: dict[PermissionCode, tuple[str, str, str]] = {
    # code: (resource, action, description)
    PermissionCode.PROFILE_READ: ("profile", "read", "View own user profile."),
    PermissionCode.PROFILE_UPDATE: ("profile", "update", "Update own user profile and password."),
    PermissionCode.PROFILE_DELETE: ("profile", "delete", "Deactivate or delete own account."),
    PermissionCode.SESSIONS_MANAGE: ("sessions", "manage", "View and revoke own sessions."),
    PermissionCode.USERS_READ: ("users", "read", "List and view user accounts."),
    PermissionCode.USERS_UPDATE: ("users", "update", "Update other user accounts."),
    PermissionCode.USERS_DEACTIVATE: ("users", "deactivate", "Deactivate or reactivate user accounts."),
    PermissionCode.USERS_DELETE: ("users", "delete", "Permanently delete user accounts."),
    PermissionCode.USERS_MANAGE_ROLES: ("users", "manage_roles", "Assign or revoke roles on user accounts."),
    PermissionCode.ROLES_MANAGE: ("roles", "manage", "Manage role and permission definitions."),
    PermissionCode.AUDIT_READ: ("audit", "read", "Read security and authentication audit logs."),
    PermissionCode.MODERATION_READ: ("moderation", "read", "View moderation queues and reports."),
    PermissionCode.MODERATION_WRITE: ("moderation", "write", "Perform moderation actions."),
}

ROLE_PERMISSIONS_MATRIX: dict[RoleName, frozenset[PermissionCode]] = {
    RoleName.SUPER_ADMIN: frozenset(PermissionCode),
    RoleName.ADMIN: frozenset(
        {
            PermissionCode.PROFILE_READ,
            PermissionCode.PROFILE_UPDATE,
            PermissionCode.PROFILE_DELETE,
            PermissionCode.SESSIONS_MANAGE,
            PermissionCode.USERS_READ,
            PermissionCode.USERS_UPDATE,
            PermissionCode.USERS_DEACTIVATE,
            PermissionCode.USERS_MANAGE_ROLES,
            PermissionCode.AUDIT_READ,
            PermissionCode.MODERATION_READ,
            PermissionCode.MODERATION_WRITE,
        }
    ),
    RoleName.MODERATOR: frozenset(
        {
            PermissionCode.PROFILE_READ,
            PermissionCode.PROFILE_UPDATE,
            PermissionCode.PROFILE_DELETE,
            PermissionCode.SESSIONS_MANAGE,
            PermissionCode.USERS_READ,
            PermissionCode.MODERATION_READ,
            PermissionCode.MODERATION_WRITE,
        }
    ),
    RoleName.USER: frozenset(
        {
            PermissionCode.PROFILE_READ,
            PermissionCode.PROFILE_UPDATE,
            PermissionCode.PROFILE_DELETE,
            PermissionCode.SESSIONS_MANAGE,
        }
    ),
}
