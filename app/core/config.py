"""Application configuration backed by environment variables using Pydantic v2."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized, validated application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "FastAPI Auth System"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: Literal["development", "testing", "staging", "production"] = "development"
    DEBUG: bool = False
    ENABLE_DOCS: bool | None = None  # Defaults to False in production, True otherwise
    API_V1_PREFIX: str = "/api/v1"
    FRONTEND_URL: str = "http://localhost:3000"
    ALLOWED_HOSTS: list[str] = Field(default_factory=lambda: ["*"])

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/auth_db"
    DB_ECHO: bool = False
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_POOL_PRE_PING: bool = True

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_ENABLED: bool = True
    REDIS_KEY_PREFIX: str = "auth_sys"

    # JWT
    JWT_ALGORITHM: Literal["HS256", "HS384", "HS512", "RS256", "RS384", "RS512"] = "HS256"
    JWT_SECRET_KEY: str = "dev-insecure-change-me-use-at-least-32-random-bytes-secret"
    JWT_PRIVATE_KEY: str | None = None
    JWT_PUBLIC_KEY: str | None = None
    JWT_ISSUER: str = "fastapi-auth-system"
    JWT_AUDIENCE: str = "fastapi-auth-clients"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Refresh token cookie (optional dual support alongside JSON body/header)
    REFRESH_COOKIE_ENABLED: bool = False
    REFRESH_COOKIE_NAME: str = "refresh_token"
    REFRESH_COOKIE_SECURE: bool = True
    REFRESH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    REFRESH_COOKIE_DOMAIN: str | None = None

    # Password Hashing (Argon2id OWASP defaults)
    ARGON2_TIME_COST: int = 2
    ARGON2_MEMORY_COST: int = 65536  # 64 MiB
    ARGON2_PARALLELISM: int = 2
    MIN_PASSWORD_LENGTH: int = 12
    MAX_PASSWORD_LENGTH: int = 128

    # Authentication Policies
    REQUIRE_EMAIL_VERIFICATION: bool = True
    EMAIL_VERIFICATION_EXPIRE_HOURS: int = 24
    PASSWORD_RESET_EXPIRE_MINUTES: int = 30
    REVOKE_ALL_SESSIONS_ON_PASSWORD_CHANGE: bool = True
    SOFT_DELETE_USERS: bool = True

    # Account Lockout / Progressive Delay
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_DURATION_MINUTES: int = 15
    PROGRESSIVE_DELAY_ENABLED: bool = True
    PROGRESSIVE_DELAY_BASE_SECONDS: float = 0.0
    PROGRESSIVE_DELAY_MAX_SECONDS: float = 5.0

    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_DEFAULT_REQUESTS: int = 120
    RATE_LIMIT_DEFAULT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_LOGIN_REQUESTS: int = 10
    RATE_LIMIT_LOGIN_WINDOW_SECONDS: int = 60
    RATE_LIMIT_REGISTER_REQUESTS: int = 10
    RATE_LIMIT_REGISTER_WINDOW_SECONDS: int = 300
    RATE_LIMIT_PASSWORD_RESET_REQUESTS: int = 5
    RATE_LIMIT_PASSWORD_RESET_WINDOW_SECONDS: int = 300
    RATE_LIMIT_RESEND_VERIFICATION_REQUESTS: int = 5
    RATE_LIMIT_RESEND_VERIFICATION_WINDOW_SECONDS: int = 300

    # CORS
    CORS_ORIGINS: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:8000"]
    )
    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: list[str] = Field(default_factory=lambda: ["*"])
    CORS_ALLOW_HEADERS: list[str] = Field(default_factory=lambda: ["*"])

    # Security Headers
    SECURITY_HEADERS_ENABLED: bool = True
    ENABLE_HSTS: bool = False  # Enable when served over HTTPS in production

    # Email / SMTP
    EMAIL_BACKEND: Literal["console", "smtp", "memory"] = "console"
    EMAIL_FROM_ADDRESS: str = "noreply@example.com"
    EMAIL_FROM_NAME: str = "FastAPI Auth System"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 587
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_USE_TLS: bool = True
    SMTP_USE_SSL: bool = False
    SMTP_TIMEOUT_SECONDS: int = 10

    # Bootstrap Super Admin (optional, used by seed script/startup)
    SEED_DEFAULT_ROLES: bool = True
    FIRST_SUPERUSER_EMAIL: str | None = None
    FIRST_SUPERUSER_PASSWORD: str | None = None
    FIRST_SUPERUSER_NAME: str = "System Administrator"

    # Logging
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    LOG_FORMAT: Literal["json", "text"] = "json"

    # ============================================================
    # OAuth 2.0 / OpenID Connect Settings
    # ============================================================
    OAUTH_STATE_EXPIRE_SECONDS: int = 600
    OAUTH_HTTP_TIMEOUT_SECONDS: float = 10.0
    OAUTH_ALLOWED_REDIRECT_ORIGINS: list[str] = Field(default_factory=list)
    OAUTH_DEFAULT_REDIRECT_PATH: str = "/oauth/callback"
    OAUTH_STORE_REVOCATION_TOKENS: bool = True
    OAUTH_CALLBACK_BASE_URL: str | None = None

    # Google (OIDC)
    OAUTH_GOOGLE_CLIENT_ID: str | None = None
    OAUTH_GOOGLE_CLIENT_SECRET: str | None = None
    OAUTH_GOOGLE_REDIRECT_URI: str | None = None

    # GitHub (OAuth 2.0)
    OAUTH_GITHUB_CLIENT_ID: str | None = None
    OAUTH_GITHUB_CLIENT_SECRET: str | None = None
    OAUTH_GITHUB_REDIRECT_URI: str | None = None

    # Microsoft Entra ID (OIDC)
    OAUTH_MICROSOFT_CLIENT_ID: str | None = None
    OAUTH_MICROSOFT_CLIENT_SECRET: str | None = None
    OAUTH_MICROSOFT_TENANT_ID: str = "common"
    OAUTH_MICROSOFT_REDIRECT_URI: str | None = None

    # Generic OpenID Connect Provider
    OAUTH_OIDC_PROVIDER_NAME: str = "oidc"
    OAUTH_OIDC_CLIENT_ID: str | None = None
    OAUTH_OIDC_CLIENT_SECRET: str | None = None
    OAUTH_OIDC_ISSUER_URL: str | None = None
    OAUTH_OIDC_REDIRECT_URI: str | None = None
    OAUTH_OIDC_SCOPES: str = "openid email profile"
    OAUTH_OIDC_USE_PKCE: bool = True

    @field_validator(
        "CORS_ORIGINS",
        "ALLOWED_HOSTS",
        "CORS_ALLOW_METHODS",
        "CORS_ALLOW_HEADERS",
        "OAUTH_ALLOWED_REDIRECT_ORIGINS",
        mode="before",
    )
    @classmethod
    def parse_str_list(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                import json

                return list(json.loads(stripped))
            return [item.strip() for item in stripped.split(",") if item.strip()]
        return value

    @field_validator("DATABASE_URL")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        if not value:
            raise ValueError("DATABASE_URL must not be empty.")
        # Railway/Render/Heroku supply postgres:// or postgresql:// without async driver
        if value.startswith("postgres://"):
            return value.replace("postgres://", "postgresql+asyncpg://", 1)
        if value.startswith("postgresql://"):
            return value.replace("postgresql://", "postgresql+asyncpg://", 1)
        return value

    @model_validator(mode="after")
    def validate_security_configuration(self) -> "Settings":
        if self.JWT_ALGORITHM.startswith("RS"):
            if not self.JWT_PRIVATE_KEY or not self.JWT_PUBLIC_KEY:
                if self.ENVIRONMENT in {"production", "staging"}:
                    raise ValueError(
                        "JWT_PRIVATE_KEY and JWT_PUBLIC_KEY are required when using RS* algorithms."
                    )
        else:
            if len(self.JWT_SECRET_KEY) < 32:
                raise ValueError("JWT_SECRET_KEY must be at least 32 characters long.")
            if self.ENVIRONMENT == "production" and "dev-insecure" in self.JWT_SECRET_KEY:
                raise ValueError("JWT_SECRET_KEY must be changed from the default value in production.")

        if self.ENVIRONMENT == "production":
            if self.DEBUG:
                raise ValueError("DEBUG must be False in production.")
            if "*" in self.CORS_ORIGINS and self.CORS_ALLOW_CREDENTIALS:
                raise ValueError("CORS_ORIGINS cannot contain '*' when CORS_ALLOW_CREDENTIALS is True.")

        if self.MIN_PASSWORD_LENGTH < 8:
            raise ValueError("MIN_PASSWORD_LENGTH must be at least 8.")
        if self.MAX_PASSWORD_LENGTH < self.MIN_PASSWORD_LENGTH:
            raise ValueError("MAX_PASSWORD_LENGTH must be >= MIN_PASSWORD_LENGTH.")

        return self

    @property
    def jwt_signing_key(self) -> str:
        if self.JWT_ALGORITHM.startswith("RS"):
            if not self.JWT_PRIVATE_KEY:
                raise ValueError("JWT_PRIVATE_KEY is not configured.")
            return self.JWT_PRIVATE_KEY.replace("\\n", "\n")
        return self.JWT_SECRET_KEY

    @property
    def jwt_verifying_key(self) -> str:
        if self.JWT_ALGORITHM.startswith("RS"):
            if not self.JWT_PUBLIC_KEY:
                raise ValueError("JWT_PUBLIC_KEY is not configured.")
            return self.JWT_PUBLIC_KEY.replace("\\n", "\n")
        return self.JWT_SECRET_KEY

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def docs_enabled(self) -> bool:
        if self.ENABLE_DOCS is not None:
            return self.ENABLE_DOCS
        return self.ENVIRONMENT != "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
