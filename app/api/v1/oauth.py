"""OAuth 2.0 and OpenID Connect API routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse

from app.api.v1.auth import _set_refresh_cookie
from app.core.dependencies import (
    CurrentUserDep,
    SettingsDep,
    get_oauth_service,
)
from app.schemas.oauth import (
    OAuthAccountResponse,
    OAuthAuthorizationResponse,
    OAuthLinkResultResponse,
    OAuthUnlinkResponse,
)
from app.services.oauth_service import OAuthService
from app.utils.request import get_client_ip, get_user_agent

router = APIRouter(prefix="/auth/oauth", tags=["OAuth 2.0 / OIDC"])

OAuthServiceDep = Annotated[OAuthService, Depends(get_oauth_service)]


@router.get(
    "/accounts",
    response_model=list[OAuthAccountResponse],
    summary="List OAuth/OIDC accounts linked to the current user",
)
async def list_oauth_accounts(
    user: CurrentUserDep,
    oauth_service: OAuthServiceDep,
) -> list[OAuthAccountResponse]:
    accounts = await oauth_service.list_linked_accounts(user.id)
    return [OAuthAccountResponse.model_validate(acc) for acc in accounts]


@router.get(
    "/{provider}/login",
    summary="Initiate OAuth 2.0 / OIDC Authorization Code Flow with PKCE",
)
async def oauth_login(
    provider: str,
    oauth_service: OAuthServiceDep,
    redirect_uri: str | None = Query(
        default=None,
        description="Optional allowed frontend URL to redirect to after callback.",
    ),
    redirect: bool = Query(
        default=True,
        description="When true returns 302 redirect; when false returns authorization_url as JSON.",
    ),
):
    authorization_url = await oauth_service.start_login(provider, redirect_uri=redirect_uri)
    if redirect:
        return RedirectResponse(url=authorization_url, status_code=302)
    return OAuthAuthorizationResponse(
        provider=provider.lower(),
        authorization_url=authorization_url,
        mode="login",
    )


@router.get(
    "/{provider}/callback",
    summary="Handle OAuth 2.0 / OIDC provider authorization callback",
)
async def oauth_callback(
    provider: str,
    request: Request,
    oauth_service: OAuthServiceDep,
    settings: SettingsDep,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    redirect: bool | None = Query(
        default=None,
        description="Redirect to validated frontend redirect_uri (defaults to true when redirect_uri was supplied).",
    ),
):
    result = await oauth_service.handle_callback(
        provider_name=provider,
        code=code,
        state=state,
        error=error,
        error_description=error_description,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    should_redirect = redirect if redirect is not None else bool(result.frontend_redirect_url)

    if result.mode == "link":
        assert result.linked_account is not None
        if should_redirect and result.frontend_redirect_url:
            target = oauth_service.build_link_redirect_url(
                result.frontend_redirect_url, result.provider
            )
            return RedirectResponse(url=target, status_code=302)
        return OAuthLinkResultResponse(
            message=f"Successfully linked '{result.provider}' account.",
            account=OAuthAccountResponse.model_validate(result.linked_account),
        )

    assert result.token_response is not None
    if should_redirect and result.frontend_redirect_url:
        target = oauth_service.build_login_redirect_url(
            result.frontend_redirect_url, result.token_response
        )
        redir_resp = RedirectResponse(url=target, status_code=302)
        _set_refresh_cookie(redir_resp, settings, result.token_response.refresh_token)
        return redir_resp

    json_resp = JSONResponse(content=result.token_response.model_dump(mode="json"))
    _set_refresh_cookie(json_resp, settings, result.token_response.refresh_token)
    return json_resp


@router.post(
    "/{provider}/link",
    response_model=OAuthAuthorizationResponse,
    summary="Start explicit OAuth/OIDC account linking for the authenticated user",
)
async def oauth_link(
    provider: str,
    user: CurrentUserDep,
    oauth_service: OAuthServiceDep,
    redirect_uri: str | None = Query(default=None),
) -> OAuthAuthorizationResponse:
    authorization_url = await oauth_service.start_link(
        provider,
        user=user,
        redirect_uri=redirect_uri,
    )
    return OAuthAuthorizationResponse(
        provider=provider.lower(),
        authorization_url=authorization_url,
        mode="link",
    )


@router.delete(
    "/{provider}/unlink",
    response_model=OAuthUnlinkResponse,
    summary="Unlink an OAuth/OIDC provider from the authenticated user",
)
async def oauth_unlink(
    provider: str,
    request: Request,
    user: CurrentUserDep,
    oauth_service: OAuthServiceDep,
) -> OAuthUnlinkResponse:
    unlinked_provider, revoked = await oauth_service.unlink_account(
        user=user,
        provider_name=provider,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return OAuthUnlinkResponse(
        message=f"Unlinked '{unlinked_provider}' account successfully.",
        provider=unlinked_provider,
        provider_token_revoked=revoked,
    )
