"""Redis-backed fixed-window rate limiting middleware and endpoint dependencies."""

from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.core.config import Settings
from app.core.exceptions import RateLimitExceededError
from app.core.logging import request_id_ctx
from app.core.redis import RedisManager
from app.utils.request import get_client_ip


@dataclass(frozen=True, slots=True)
class RateLimitRule:
    """Rate limit bucket rule (requests allowed per window_seconds)."""

    bucket: str
    max_requests: int
    window_seconds: int


async def check_rate_limit(
    redis_manager: RedisManager,
    *,
    bucket: str,
    identifier: str,
    max_requests: int,
    window_seconds: int,
) -> tuple[bool, int, int]:
    """Increment counter and return (allowed, remaining, retry_after_seconds)."""
    key = redis_manager.key("ratelimit", bucket, identifier)
    count = await redis_manager.client.incr(key)
    if count == 1:
        await redis_manager.client.expire(key, window_seconds)

    ttl = await redis_manager.client.ttl(key)
    retry_after = ttl if ttl > 0 else window_seconds
    remaining = max(0, max_requests - count)
    allowed = count <= max_requests
    return allowed, remaining, retry_after


def rate_limit_dependency(
    *,
    bucket: str,
    max_requests_attr: str,
    window_seconds_attr: str,
):
    """Create a FastAPI dependency enforcing a route-specific rate limit."""

    async def _limiter(request: Request) -> None:
        settings: Settings = request.app.state.settings
        if not settings.RATE_LIMIT_ENABLED:
            return

        redis_manager: RedisManager = request.app.state.redis_manager
        max_requests = getattr(settings, max_requests_attr)
        window_seconds = getattr(settings, window_seconds_attr)
        client_ip = get_client_ip(request) or "unknown"

        allowed, _, retry_after = await check_rate_limit(
            redis_manager,
            bucket=bucket,
            identifier=client_ip,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )
        if not allowed:
            raise RateLimitExceededError(retry_after=retry_after)

    return _limiter


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Global baseline rate limit middleware applied across API routes."""

    _EXEMPT_PATHS = frozenset({"/health", "/api/v1/health", "/docs", "/redoc", "/openapi.json"})

    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next) -> Response:
        if not self._settings.RATE_LIMIT_ENABLED or request.url.path in self._EXEMPT_PATHS:
            return await call_next(request)

        redis_manager: RedisManager = request.app.state.redis_manager
        client_ip = get_client_ip(request) or "unknown"
        allowed, remaining, retry_after = await check_rate_limit(
            redis_manager,
            bucket="global",
            identifier=client_ip,
            max_requests=self._settings.RATE_LIMIT_DEFAULT_REQUESTS,
            window_seconds=self._settings.RATE_LIMIT_DEFAULT_WINDOW_SECONDS,
        )
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "error_code": "rate_limit_exceeded",
                    "message": "Too many requests. Please try again later.",
                    "details": {"retry_after": retry_after},
                    "request_id": request_id_ctx.get(),
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(self._settings.RATE_LIMIT_DEFAULT_REQUESTS),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        response.headers.setdefault(
            "X-RateLimit-Limit", str(self._settings.RATE_LIMIT_DEFAULT_REQUESTS)
        )
        response.headers.setdefault("X-RateLimit-Remaining", str(remaining))
        return response
