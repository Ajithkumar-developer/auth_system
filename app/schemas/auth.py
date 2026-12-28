"""Authentication request schemas with strict email and password validation."""

from pydantic import BaseModel, Field, field_validator

from app.core.config import get_settings
from app.utils.validators import (
    normalize_and_validate_email,
    sanitize_name,
    validate_password_strength,
)


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120, examples=["Jane Doe"])
    email: str = Field(..., max_length=255, examples=["jane.doe@example.com"])
    password: str = Field(..., min_length=8, max_length=128, examples=["StrongPass!2026"])

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        return sanitize_name(value)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return normalize_and_validate_email(value)

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        settings = get_settings()
        return validate_password_strength(
            value,
            min_length=settings.MIN_PASSWORD_LENGTH,
            max_length=settings.MAX_PASSWORD_LENGTH,
        )


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=255, examples=["jane.doe@example.com"])
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return normalize_and_validate_email(value)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=512)


class ResendVerificationRequest(BaseModel):
    email: str = Field(..., max_length=255)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return normalize_and_validate_email(value)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., max_length=255)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return normalize_and_validate_email(value)


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=512)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password(cls, value: str) -> str:
        settings = get_settings()
        return validate_password_strength(
            value,
            min_length=settings.MIN_PASSWORD_LENGTH,
            max_length=settings.MAX_PASSWORD_LENGTH,
        )


class ReactivateRequest(BaseModel):
    email: str = Field(..., max_length=255)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return normalize_and_validate_email(value)


class ReactivateConfirmRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=512)
