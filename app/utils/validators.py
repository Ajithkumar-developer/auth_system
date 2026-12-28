"""Input validation and normalization helpers."""

import re

from email_validator import EmailNotValidError
from email_validator import validate_email as _validate_email

_SPECIAL_CHARS_RE = re.compile(r"[!@#$%^&*()_\-+=\[\]{};:'\",.<>?/\\|`~]")
_COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password123!",
        "password1234!",
        "admin123456!",
        "qwerty123456!",
        "welcome12345!",
        "letmein12345!",
        "changeme123!",
        "iloveyou123!",
        "123456789012",
        "aaaaaaaaaaaa",
    }
)


def normalize_and_validate_email(email: str) -> str:
    """Validate email syntax and return normalized lowercase form."""
    cleaned = email.strip()
    try:
        info = _validate_email(cleaned, check_deliverability=False)
    except EmailNotValidError as exc:
        raise ValueError(f"Invalid email address: {exc}") from exc
    return info.normalized.lower()


def validate_password_strength(
    password: str,
    *,
    min_length: int = 12,
    max_length: int = 128,
) -> str:
    """Enforce OWASP-aligned password strength requirements."""
    if len(password) < min_length:
        raise ValueError(f"Password must be at least {min_length} characters long.")
    if len(password) > max_length:
        raise ValueError(f"Password must not exceed {max_length} characters.")
    if password.strip() != password:
        raise ValueError("Password must not start or end with whitespace.")
    if password.lower() in _COMMON_WEAK_PASSWORDS:
        raise ValueError("Password is too common. Please choose a stronger password.")

    errors: list[str] = []
    if not any(ch.isupper() for ch in password):
        errors.append("one uppercase letter")
    if not any(ch.islower() for ch in password):
        errors.append("one lowercase letter")
    if not any(ch.isdigit() for ch in password):
        errors.append("one digit")
    if not _SPECIAL_CHARS_RE.search(password):
        errors.append("one special character")

    if errors:
        raise ValueError(f"Password must contain at least: {', '.join(errors)}.")

    return password


def sanitize_name(name: str) -> str:
    """Normalize display name and strip control characters."""
    cleaned = " ".join(name.strip().split())
    if len(cleaned) < 2:
        raise ValueError("Name must be at least 2 characters long.")
    if len(cleaned) > 120:
        raise ValueError("Name must not exceed 120 characters.")
    return cleaned
