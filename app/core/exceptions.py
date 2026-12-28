"""Application exception hierarchy with safe, non-leaking HTTP mappings."""

from typing import Any


class AppException(Exception):
    """Base exception for all controlled domain/application errors."""

    status_code: int = 500
    error_code: str = "internal_error"
    default_message: str = "An unexpected error occurred."

    def __init__(
        self,
        message: str | None = None,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.message = message or self.default_message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code
        self.details = details or {}
        self.headers = headers or {}
        super().__init__(self.message)


class BadRequestError(AppException):
    status_code = 400
    error_code = "bad_request"
    default_message = "Invalid request."


class AuthenticationError(AppException):
    status_code = 401
    error_code = "authentication_failed"
    default_message = "Invalid authentication credentials."

    def __init__(
        self,
        message: str | None = None,
        *,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            details=details,
            headers={"WWW-Authenticate": "Bearer"},
        )


class TokenExpiredError(AuthenticationError):
    error_code = "token_expired"
    default_message = "Authentication token has expired."


class InvalidTokenError(AuthenticationError):
    error_code = "invalid_token"
    default_message = "Authentication token is invalid."


class TokenReuseError(AuthenticationError):
    error_code = "token_reuse_detected"
    default_message = "Invalid refresh token. All sessions in this family have been revoked."


class AuthorizationError(AppException):
    status_code = 403
    error_code = "forbidden"
    default_message = "You do not have permission to perform this action."


class EmailNotVerifiedError(AuthorizationError):
    error_code = "email_not_verified"
    default_message = "Please verify your email address before signing in."


class AccountInactiveError(AuthorizationError):
    error_code = "account_inactive"
    default_message = "This account has been deactivated."


class AccountLockedError(AppException):
    status_code = 423
    error_code = "account_locked"
    default_message = "Account is temporarily locked due to repeated failed login attempts."


class NotFoundError(AppException):
    status_code = 404
    error_code = "not_found"
    default_message = "Requested resource was not found."


class ConflictError(AppException):
    status_code = 409
    error_code = "conflict"
    default_message = "Resource already exists."


class RateLimitExceededError(AppException):
    status_code = 429
    error_code = "rate_limit_exceeded"
    default_message = "Too many requests. Please try again later."

    def __init__(
        self,
        message: str | None = None,
        *,
        retry_after: int = 60,
    ) -> None:
        super().__init__(
            message,
            details={"retry_after": retry_after},
            headers={"Retry-After": str(retry_after)},
        )


class ValidationError(AppException):
    status_code = 422
    error_code = "validation_error"
    default_message = "Input validation failed."
