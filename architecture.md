# FastAPI Authentication & Authorization System — Architecture & Design

## 1. High-Level Architecture

The system follows a clean, layered architecture with strict separation of concerns and async I/O throughout:

```mermaid
flowchart TD
    Client["HTTP Client / SPA / Mobile"] --> MW["Middleware Layer\n(Request ID, Security Headers, CORS, Rate Limit)"]
    MW --> API["API Layer (FastAPI Routers)\n/api/v1/auth, /users, /admin, /health"]
    API --> Deps["Dependencies\n(AuthN, RBAC/PBAC, DB Session, Redis)"]
    Deps --> Services["Service Layer\n(Auth, Token, User, Admin, Email, Audit)"]
    Services --> Repos["Repository Layer\n(User, Role, Token, Session, Audit)"]
    Repos --> PG[("PostgreSQL\n(SQLAlchemy 2.0 Async)")]
    Services --> Redis[("Redis\n(Rate Limits, Lockout, Token Blacklist)")]
    Services --> Email["Email Backend\n(SMTP / Console / Test Capture)"]
```

- **API layer (`app/api/v1/`)**: Thin route handlers handling HTTP serialization, status codes, cookies/headers, and OpenAPI metadata. Zero business logic.
- **Core layer (`app/core/`)**: Settings (`pydantic-settings`), Argon2id hashing, JWT encode/decode, opaque token generation/hashing, custom exception hierarchy, structured JSON logging, Redis lifecycle, and FastAPI dependencies.
- **Service layer (`app/services/`)**: Orchestrates business rules, transactions, refresh token rotation, reuse detection, lockout, RBAC checks, email dispatch, and audit logging.
- **Repository layer (`app/repositories/`)**: Encapsulates all SQLAlchemy 2.0 parameterized async queries (preventing SQL injection).
- **Database layer (`app/db/`)**: Async engine, session factory, declarative base, timestamp & UUID mixins.
- **Middleware layer (`app/middleware/`)**: Request ID propagation, OWASP security headers, and Redis-backed sliding-window rate limiting with safe in-memory fallback option for testing/resilience.

---

## 2. Authentication & Security Flows

### 2.1 Registration & Email Verification

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth API
    participant S as AuthService
    participant DB as PostgreSQL
    participant E as EmailService

    C->>A: POST /api/v1/auth/register (name, email, password)
    A->>S: register()
    S->>DB: Check duplicate email (case-insensitive)
    S->>S: Hash password (Argon2id)
    S->>DB: Create User + assign USER role + AuditLog
    S->>S: Generate opaque token (store SHA-256 hash only)
    S->>DB: Insert email_verification_tokens
    S->>E: Send verification email (raw token)
    A-->>C: 201 Created (UserResponse, never exposes token/hash)
```

### 2.2 Login with Lockout & Progressive Delay

1. Normalize email (`strip().lower()`).
2. Check Redis progressive-delay / account lockout counter and DB `locked_until`.
3. Look up user. If missing, perform a dummy Argon2id verification to mitigate user enumeration timing attacks.
4. Verify password against `password_hash`.
   - On failure: increment failure counter in DB & Redis; apply exponential backoff / lock account after `MAX_FAILED_LOGIN_ATTEMPTS`; write `LOGIN_FAILED` audit log; return generic `401 Unauthorized`.
5. On success: enforce `REQUIRE_EMAIL_VERIFICATION` and account `is_active` policies. Reset failure counters.
6. Create `UserSession` (IP, user agent, device name, `last_used_at`).
7. Mint JWT Access Token (with `sub`, `jti`, `sid`, `roles`, `perms`, `type=access`, `iat`, `exp`, `iss`, `aud`).
8. Mint opaque Refresh Token + JWT metadata, store SHA-256 hash in `refresh_tokens` with new `family_id`.
9. Update `last_login_at`, record `LOGIN_SUCCESS` audit log, return token pair.

### 2.3 Refresh Token Rotation & Reuse Detection

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth API
    participant T as TokenService
    participant DB as PostgreSQL
    participant R as Redis

    C->>A: POST /api/v1/auth/refresh (refresh_token)
    A->>T: rotate_refresh_token(raw_token)
    T->>T: Compute SHA-256 hash
    T->>DB: Lookup RefreshToken by token_hash (with lock)
    alt Token already revoked or replaced (REUSE!)
        T->>DB: Revoke ENTIRE token family + associated session
        T->>R: Blacklist active session jti/sid
        T->>DB: AuditLog REFRESH_TOKEN_REUSE_DETECTED
        T-->>C: 401 Unauthorized
    else Token expired or session inactive
        T-->>C: 401 Unauthorized
    else Token valid
        T->>DB: Mark old token revoked & link replaced_by_id
        T->>DB: Insert new RefreshToken in same family_id
        T->>DB: Update session.last_used_at
        T-->>C: 200 OK (new access_token + new refresh_token)
    end
```

### 2.4 Password Reset & Change Password
- **Forgot password**: Always returns `202 Accepted` with a generic message (prevents email enumeration). If the user exists and is active, invalidates previous unused reset tokens, creates a SHA-256-hashed single-use token (TTL 30 min), and sends reset email.
- **Reset password**: Validates token hash, expiration, and `used_at IS NULL`. Updates password hash (Argon2id), marks token used, **revokes all active sessions and refresh tokens**, blacklists active session IDs in Redis, unlocks account, and logs `PASSWORD_RESET`.
- **Change password**: Requires valid access token + current password verification. Prevents reusing the exact same password. Updates password hash and **revokes all other (or all) sessions** according to policy (default: revokes all existing sessions so user re-authenticates cleanly).

---

## 3. Normalized Database Schema

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : assigned_to
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : included_in
    users ||--o{ user_sessions : owns
    user_sessions ||--o{ refresh_tokens : tracks
    users ||--o{ refresh_tokens : owns
    users ||--o{ email_verification_tokens : requests
    users ||--o{ password_reset_tokens : requests
    users ||--o{ audit_logs : actor

    users {
        uuid id PK
        string name
        string email UK
        string password_hash
        bool is_active
        bool is_verified
        datetime verified_at
        int failed_login_attempts
        datetime locked_until
        datetime last_login_at
        datetime password_changed_at
        datetime deleted_at
        datetime created_at
        datetime updated_at
    }
    roles {
        uuid id PK
        string name UK
        string description
        bool is_system
        datetime created_at
        datetime updated_at
    }
    permissions {
        uuid id PK
        string code UK
        string description
        string resource
        string action
        datetime created_at
        datetime updated_at
    }
    user_roles {
        uuid user_id PK,FK
        uuid role_id PK,FK
        uuid assigned_by FK
        datetime created_at
        datetime updated_at
    }
    role_permissions {
        uuid role_id PK,FK
        uuid permission_id PK,FK
        datetime created_at
        datetime updated_at
    }
    user_sessions {
        uuid id PK
        uuid user_id FK
        string ip_address
        string user_agent
        string device_name
        bool is_active
        datetime last_used_at
        datetime expires_at
        datetime revoked_at
        string revoke_reason
        datetime created_at
        datetime updated_at
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        uuid session_id FK
        uuid family_id
        string token_hash UK
        uuid replaced_by_id FK
        datetime expires_at
        datetime revoked_at
        string revoke_reason
        datetime created_at
        datetime updated_at
    }
    email_verification_tokens {
        uuid id PK
        uuid user_id FK
        string token_hash UK
        datetime expires_at
        datetime used_at
        datetime created_at
        datetime updated_at
    }
    password_reset_tokens {
        uuid id PK
        uuid user_id FK
        string token_hash UK
        datetime expires_at
        datetime used_at
        string requested_ip
        datetime created_at
        datetime updated_at
    }
    audit_logs {
        uuid id PK
        uuid user_id FK
        string event_type
        string status
        string ip_address
        string user_agent
        string resource
        json metadata_json
        datetime created_at
        datetime updated_at
    }
```

### Default RBAC Matrix

| Role | Permissions |
|---|---|
| `SUPER_ADMIN` | All permissions (`users:*`, `roles:manage`, `audit:read`, `profile:*`, `sessions:*`, `moderation:*`) |
| `ADMIN` | `users:read`, `users:update`, `users:deactivate`, `users:manage_roles`, `audit:read`, `profile:read`, `profile:update`, `sessions:manage` |
| `MODERATOR` | `users:read`, `moderation:read`, `moderation:write`, `profile:read`, `profile:update`, `sessions:manage` |
| `USER` | `profile:read`, `profile:update`, `profile:delete`, `sessions:manage` |

---

## 4. Project Folder Structure

```text
auth_system/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── router.py
│   │       ├── health.py
│   │       ├── auth.py
│   │       ├── users.py
│   │       └── admin.py
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py
│   │   ├── security.py
│   │   ├── exceptions.py
│   │   ├── logging.py
│   │   ├── redis.py
│   │   ├── rbac.py
│   │   └── dependencies.py
│   ├── db/
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── database.py
│   │   └── seed.py
│   ├── middleware/
│   │   ├── __init__.py
│   │   ├── request_id.py
│   │   ├── security_headers.py
│   │   └── rate_limit.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── user.py
│   │   ├── role.py
│   │   ├── session.py
│   │   ├── refresh_token.py
│   │   ├── verification_token.py
│   │   └── audit_log.py
│   ├── repositories/
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── user_repository.py
│   │   ├── role_repository.py
│   │   ├── token_repository.py
│   │   ├── session_repository.py
│   │   └── audit_repository.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── common.py
│   │   ├── auth.py
│   │   ├── user.py
│   │   ├── token.py
│   │   └── admin.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── email_service.py
│   │   ├── audit_service.py
│   │   ├── token_service.py
│   │   ├── auth_service.py
│   │   ├── user_service.py
│   │   └── admin_service.py
│   └── utils/
│       ├── __init__.py
│       ├── email.py
│       ├── validators.py
│       └── request.py
├── migrations/
│   ├── env.py
│   ├── script.py.mako
│   └── versions/
│       └── 20261228_0001_initial_schema.py
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   ├── test_auth.py
│   ├── test_users.py
│   ├── test_admin.py
│   └── test_security.py
├── alembic.ini
├── pyproject.toml
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── .dockerignore
└── README.md
```
