"""Authentication API routes: register, login, refresh, logout, verification, password reset."""

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response, status

from app.core.dependencies import (
    AuthContextDep,
    SettingsDep,
    get_auth_service,
    get_token_service,
)
from app.middleware.rate_limit import rate_limit_dependency
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    ReactivateConfirmRequest,
    ReactivateRequest,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    VerifyEmailRequest,
)
from app.schemas.common import MessageResponse
from app.schemas.token import LogoutRequest, RefreshTokenRequest, TokenResponse
from app.schemas.user import UserResponse
from app.services.auth_service import AuthService
from app.services.token_service import TokenService
from app.utils.request import get_client_ip, get_user_agent

router = APIRouter(prefix="/auth", tags=["Authentication"])

AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
TokenServiceDep = Annotated[TokenService, Depends(get_token_service)]

login_rate_limit = rate_limit_dependency(
    bucket="login",
    max_requests_attr="RATE_LIMIT_LOGIN_REQUESTS",
    window_seconds_attr="RATE_LIMIT_LOGIN_WINDOW_SECONDS",
)
register_rate_limit = rate_limit_dependency(
    bucket="register",
    max_requests_attr="RATE_LIMIT_REGISTER_REQUESTS",
    window_seconds_attr="RATE_LIMIT_REGISTER_WINDOW_SECONDS",
)
reset_rate_limit = rate_limit_dependency(
    bucket="password_reset",
    max_requests_attr="RATE_LIMIT_PASSWORD_RESET_REQUESTS",
    window_seconds_attr="RATE_LIMIT_PASSWORD_RESET_WINDOW_SECONDS",
)
resend_rate_limit = rate_limit_dependency(
    bucket="resend_verification",
    max_requests_attr="RATE_LIMIT_RESEND_VERIFICATION_REQUESTS",
    window_seconds_attr="RATE_LIMIT_RESEND_VERIFICATION_WINDOW_SECONDS",
)


def _set_refresh_cookie(response: Response, settings, refresh_token: str) -> None:
    if not settings.REFRESH_COOKIE_ENABLED:
        return
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
        domain=settings.REFRESH_COOKIE_DOMAIN,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path=f"{settings.API_V1_PREFIX}/auth",
    )


def _clear_refresh_cookie(response: Response, settings) -> None:
    if not settings.REFRESH_COOKIE_ENABLED:
        return
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        domain=settings.REFRESH_COOKIE_DOMAIN,
        path=f"{settings.API_V1_PREFIX}/auth",
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
    dependencies=[Depends(register_rate_limit)],
)
async def register(
    payload: RegisterRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth_service: AuthServiceDep,
) -> UserResponse:
    user = await auth_service.register(
        payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return UserResponse.from_orm_user(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate user and issue JWT + refresh token pair",
    dependencies=[Depends(login_rate_limit)],
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    auth_service: AuthServiceDep,
    settings: SettingsDep,
) -> TokenResponse:
    token_pair = await auth_service.login(
        payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    _set_refresh_cookie(response, settings, token_pair.refresh_token)
    return token_pair


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token and issue a new token pair",
)
async def refresh_tokens(
    request: Request,
    response: Response,
    token_service: TokenServiceDep,
    settings: SettingsDep,
    payload: RefreshTokenRequest | None = None,
) -> TokenResponse:
    raw_token = payload.refresh_token if payload is not None else None
    if not raw_token and settings.REFRESH_COOKIE_ENABLED:
        raw_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw_token:
        from app.core.exceptions import InvalidTokenError

        raise InvalidTokenError("Refresh token is required.")

    token_pair = await token_service.rotate_refresh_token(
        raw_token,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    _set_refresh_cookie(response, settings, token_pair.refresh_token)
    return token_pair


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Logout current session and revoke its tokens",
)
async def logout(
    request: Request,
    response: Response,
    auth: AuthContextDep,
    auth_service: AuthServiceDep,
    settings: SettingsDep,
    payload: LogoutRequest | None = None,
) -> MessageResponse:
    raw_refresh = payload.refresh_token if payload is not None else None
    if not raw_refresh and settings.REFRESH_COOKIE_ENABLED:
        raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)

    await auth_service.logout(
        user_id=auth.user.id,
        session_id=auth.session_id,
        access_jti=auth.token_jti,
        access_exp=auth.token_exp,
        raw_refresh_token=raw_refresh,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    _clear_refresh_cookie(response, settings)
    return MessageResponse(message="Logged out successfully.")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    summary="Logout from all devices and revoke all active sessions",
)
async def logout_all(
    request: Request,
    response: Response,
    auth: AuthContextDep,
    auth_service: AuthServiceDep,
    settings: SettingsDep,
) -> MessageResponse:
    count = await auth_service.logout_all(
        user_id=auth.user.id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    _clear_refresh_cookie(response, settings)
    return MessageResponse(message=f"Logged out from all devices ({count} session(s) revoked).")


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    summary="Verify a user's email address with a single-use token",
)
async def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.verify_email(
        payload.token,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return MessageResponse(message="Email address verified successfully.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Resend email verification link",
    dependencies=[Depends(resend_rate_limit)],
)
async def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.resend_verification(
        payload.email,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message="If the account exists and is unverified, a verification email has been sent."
    )


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a single-use password reset link",
    dependencies=[Depends(reset_rate_limit)],
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.forgot_password(
        payload.email,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message="If an account matches that email, a password reset link has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    summary="Reset password using a valid single-use reset token",
    dependencies=[Depends(reset_rate_limit)],
)
async def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.reset_password(
        payload,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(message="Password has been reset successfully. Please sign in again.")


@router.post(
    "/reactivate/request",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request an email link to reactivate a deactivated account",
    dependencies=[Depends(reset_rate_limit)],
)
async def request_reactivation(
    payload: ReactivateRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.request_reactivation(
        payload.email,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message="If a deactivated account matches that email, a reactivation link has been sent."
    )


@router.post(
    "/reactivate/confirm",
    response_model=MessageResponse,
    summary="Reactivate a deactivated account using a single-use email token",
    dependencies=[Depends(reset_rate_limit)],
)
async def confirm_reactivation(
    payload: ReactivateConfirmRequest,
    request: Request,
    auth_service: AuthServiceDep,
) -> MessageResponse:
    await auth_service.confirm_reactivation(
        payload.token,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return MessageResponse(message="Account reactivated successfully. You can now sign in.")
