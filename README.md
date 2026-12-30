# FastAPI Authentication & Authorization System

A production-oriented Authentication and Authorization System built with **FastAPI**, **PostgreSQL**, **SQLAlchemy 2.0 (async)**, **Alembic**, **Pydantic v2**, **Argon2id**, **JWT (HS256 / RS256)**, **Redis**, and **Pytest**.

## Key Features

- **User Registration & Verification**: Email normalization & syntax validation, OWASP-aligned strong password policy, duplicate email protection, Argon2id hashing, and single-use SHA-256-hashed email verification tokens.
- **Secure Login**: Timing-attack mitigation (dummy Argon2id check on missing accounts), failed-attempt tracking, account lockout, progressive delay, configurable email-verification enforcement, and inactive account blocking.
- **JWT + Refresh Token Rotation & Reuse Detection**: Short-lived access tokens (`jti`, `sid`, `sub`, `roles`, `perms`, `iss`, `aud`, `exp`, `nbf`, `iat`) paired with opaque CSPRNG refresh tokens stored strictly as SHA-256 hashes. Rotating a refresh token invalidates the previous token; reusing a rotated/revoked token revokes the entire token family and its session immediately.
- **Password Management**: Enumeration-safe forgot-password flow, single-use expiring reset tokens, authenticated password change, automatic revocation of existing sessions on password change/reset.
- **RBAC & PBAC**: Normalized `roles`, `permissions`, `user_roles`, and `role_permissions` tables with system roles (`SUPER_ADMIN`, `ADMIN`, `MODERATOR`, `USER`) and reusable `require_roles(...)` / `require_permissions(...)` dependencies.
- **Session Management**: Active session listing with device/IP metadata, single-session revocation, logout, and logout-all across devices.
- **Security Hardening**: Redis-backed rate limiting, OWASP HTTP security headers, optional HSTS and HttpOnly refresh cookies, CORS configuration, structured JSON logs with sensitive-field redaction, non-leaking error responses, and persistent `audit_logs`.

## Project Structure

```text
app/
├── main.py                # App factory, lifespan, middleware, exception handlers
├── api/v1/                # Thin HTTP routers (auth, users, admin, health)
├── core/                  # Config, Argon2id/JWT security, Redis, RBAC, DI, logging
├── db/                    # Declarative base, async engine/session, idempotent seeding
├── middleware/            # Request ID, security headers, rate limiting
├── models/                # 10 normalized SQLAlchemy 2.0 ORM models
├── repositories/          # Parameterized async data-access repositories
├── schemas/               # Pydantic v2 request/response schemas
├── services/              # Auth, token, user, admin, email, and audit services
└── utils/                 # Validators, request metadata, email templates
migrations/                # Async Alembic setup and initial schema migration
tests/                     # Comprehensive pytest integration & security suite
```

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` and set strong secrets:
   ```bash
   cp .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Start PostgreSQL, Redis, and the API (runs `alembic upgrade head` automatically):
   ```bash
   docker compose up --build
   ```
3. Open interactive OpenAPI docs:
   - Swagger UI: `http://localhost:8000/docs`
   - ReDoc: `http://localhost:8000/redoc`
   - Health check: `http://localhost:8000/api/v1/health`

## Local Development

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

## API Endpoints

### Authentication (`/api/v1/auth`)
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/register` | Register a new account and send verification email |
| `POST` | `/login` | Authenticate and receive access + refresh token pair |
| `POST` | `/refresh` | Rotate refresh token (with reuse detection) |
| `POST` | `/logout` | Revoke current session and blacklist access token |
| `POST` | `/logout-all` | Revoke all active sessions for the user |
| `POST` | `/verify-email` | Verify email using single-use token |
| `POST` | `/resend-verification` | Re-send verification email (enumeration-safe) |
| `POST` | `/forgot-password` | Request password reset link (enumeration-safe) |
| `POST` | `/reset-password` | Reset password and revoke all sessions |

### OAuth 2.0 / OpenID Connect (`/api/v1/auth/oauth`)
Supports **Google** (OIDC), **GitHub** (OAuth 2.0), **Microsoft Entra ID** (OIDC), and **Generic OIDC** providers with Authorization Code Flow + PKCE (`S256`), single-use Redis `state`, OIDC `nonce`, JWKS ID token verification, explicit account linking (no automatic email merging), and optional token revocation on unlink.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/{provider}/login` | Redirect (`302`) to provider authorization URL (or `?redirect=false` for JSON) |
| `GET` | `/{provider}/callback` | Validate state/PKCE/nonce/ID token, issue app tokens or complete link |
| `GET` | `/accounts` | List OAuth/OIDC identities linked to current user |
| `POST` | `/{provider}/link` | Start explicit account linking for authenticated user |
| `DELETE` | `/{provider}/unlink` | Unlink provider (attempts revocation; blocks removing sole auth method) |

Configure providers via `OAUTH_GOOGLE_*`, `OAUTH_GITHUB_*`, `OAUTH_MICROSOFT_*`, and `OAUTH_OIDC_*` variables in `.env` (see `.env.example`).

### Users (`/api/v1/users`)
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/me` | Get current user profile |
| `PUT` | `/me` | Update current user profile |
| `POST` | `/change-password` | Change password and revoke existing sessions |
| `DELETE` | `/me` | Deactivate (soft-delete) or permanently delete account |
| `GET` | `/me/sessions` | List active sessions with device/IP metadata |
| `DELETE` | `/me/sessions/{session_id}` | Revoke a specific session |

### Admin (`/api/v1/admin`)
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/users` | List, filter, and search users (paginated) |
| `GET` | `/users/{user_id}` | Get detailed user record |
| `PATCH` | `/users/{user_id}` | Update user status, verification, or unlock account |
| `DELETE` | `/users/{user_id}` | Deactivate or permanently delete user (`SUPER_ADMIN`) |
| `PATCH` | `/users/{user_id}/role` | Replace assigned roles |
| `GET` | `/audit-logs` | Query security and authentication audit logs |

## Frontend Client (`frontend/`)

A React + Vite client is included in [frontend/](frontend/) on `http://localhost:3000` (matching default `FRONTEND_URL`, `CORS_ORIGINS`, and `OAUTH_ALLOWED_REDIRECT_ORIGINS`):

```bash
cd frontend
npm install
npm run dev
```

It supports register, email verification, login (with inline resend/reactivation), forgot/reset password, Google/GitHub/Microsoft OAuth login & explicit account linking, single-flight silent refresh token rotation, active session management, and an Admin console (`users` + `audit-logs`).

## Running Tests

```bash
pytest -v
```

## Production Checklist

- Set `ENVIRONMENT=production`, `DEBUG=false`, and `ENABLE_HSTS=true`.
- Replace `JWT_SECRET_KEY` with a high-entropy secret (or configure `RS256` with `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY`).
- Terminate TLS/HTTPS at your reverse proxy (Nginx, Traefik, Caddy, ALB) and forward `X-Forwarded-For` / `X-Forwarded-Proto`.
- Restrict `CORS_ORIGINS` to exact trusted frontend origins.
- Set `REDIS_ENABLED=true` with authentication and TLS (`rediss://`).
- Configure `EMAIL_BACKEND=smtp` with valid SMTP credentials.
- Set `FIRST_SUPERUSER_EMAIL` and `FIRST_SUPERUSER_PASSWORD` only for initial bootstrap, then remove the password from runtime env.
