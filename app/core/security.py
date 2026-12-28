"""Cryptographic utilities: Argon2id password hashing, JWT encode/decode, and opaque tokens."""

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from jwt.exceptions import ExpiredSignatureError
from jwt.exceptions import InvalidTokenError as PyJWTInvalidTokenError

from app.core.config import Settings, get_settings
from app.core.exceptions import InvalidTokenError, TokenExpiredError


class PasswordService:
    """OWASP-compliant Argon2id password hashing and verification."""

    def __init__(self, settings: Settings) -> None:
        self._hasher = PasswordHasher(
            time_cost=settings.ARGON2_TIME_COST,
            memory_cost=settings.ARGON2_MEMORY_COST,
            parallelism=settings.ARGON2_PARALLELISM,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        # Precomputed hash used to equalize timing when account lookup misses
        self._dummy_hash: str = self._hasher.hash("DummyTimingMitigation!9x")

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password: str, password_hash: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def verify_dummy(self, password: str) -> None:
        """Perform a real Argon2id verification against a dummy hash to prevent timing attacks."""
        self.verify(password, self._dummy_hash)

    def needs_rehash(self, password_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except InvalidHashError:
            return True


def generate_opaque_token(nbytes: int = 48) -> str:
    """Generate a cryptographically strong URL-safe opaque token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a high-entropy opaque token for DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def create_access_token(
    *,
    user_id: uuid.UUID | str,
    email: str,
    session_id: uuid.UUID | str,
    roles: list[str],
    permissions: list[str],
    settings: Settings | None = None,
    expires_delta: timedelta | None = None,
) -> tuple[str, dict[str, Any]]:
    """Create a signed JWT access token and return (encoded_jwt, claims)."""
    cfg = settings or get_settings()
    now = datetime.now(UTC)
    expire = now + (expires_delta or timedelta(minutes=cfg.ACCESS_TOKEN_EXPIRE_MINUTES))
    jti = str(uuid.uuid4())

    claims: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "sid": str(session_id),
        "jti": jti,
        "type": "access",
        "roles": roles,
        "perms": permissions,
        "iss": cfg.JWT_ISSUER,
        "aud": cfg.JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    encoded = jwt.encode(claims, cfg.jwt_signing_key, algorithm=cfg.JWT_ALGORITHM)
    return encoded, claims


def decode_access_token(
    token: str,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Validate signature, algorithm, issuer, audience, expiry, and token type."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(
            token,
            cfg.jwt_verifying_key,
            algorithms=[cfg.JWT_ALGORITHM],
            issuer=cfg.JWT_ISSUER,
            audience=cfg.JWT_AUDIENCE,
            options={
                "require": ["sub", "jti", "sid", "exp", "iat", "iss", "aud", "type"],
            },
        )
    except ExpiredSignatureError as exc:
        raise TokenExpiredError("Access token has expired.") from exc
    except PyJWTInvalidTokenError as exc:
        raise InvalidTokenError("Invalid access token.") from exc

    if payload.get("type") != "access":
        raise InvalidTokenError("Invalid token type.")

    return payload


def create_password_service(settings: Settings | None = None) -> PasswordService:
    """Factory helper creating a PasswordService configured from settings."""
    return PasswordService(settings or get_settings())
