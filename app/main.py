"""FastAPI application factory, lifespan wiring, middleware, and exception handlers."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import AppException
from app.core.logging import configure_logging, request_id_ctx
from app.core.redis import RedisManager
from app.core.security import create_password_service
from app.db.database import create_engine_from_settings, create_session_factory
from app.db.seed import seed_bootstrap_superuser, seed_roles_and_permissions
from app.middleware.rate_limit import RateLimitMiddleware
from app.middleware.request_id import RequestIDMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.oauth.registry import build_default_registry
from app.services.email_service import EmailService

logger = logging.getLogger(__name__)


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppException)
    async def handle_app_exception(request: Request, exc: AppException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code,
                "message": exc.message,
                "details": exc.details,
                "request_id": request_id_ctx.get(),
            },
            headers=exc.headers or None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_errors = []
        for err in exc.errors():
            # Strip raw input values so passwords/tokens are never echoed back in 422 responses
            loc = ".".join(str(part) for part in err.get("loc", ()))
            safe_errors.append(
                {
                    "field": loc,
                    "message": err.get("msg", "Invalid value."),
                    "type": err.get("type", "value_error"),
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error_code": "validation_error",
                "message": "Request validation failed.",
                "details": {"errors": safe_errors},
                "request_id": request_id_ctx.get(),
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled application error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "internal_error",
                "message": "An unexpected error occurred.",
                "details": {},
                "request_id": request_id_ctx.get(),
            },
        )


def create_app(
    settings: Settings | None = None,
    *,
    auto_create_tables: bool = False,
) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    cfg = settings or get_settings()
    configure_logging(cfg.LOG_LEVEL, cfg.LOG_FORMAT)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = create_engine_from_settings(cfg)
        session_factory = create_session_factory(engine)
        redis_manager = RedisManager(cfg)
        password_service = create_password_service(cfg)
        email_service = EmailService(cfg)
        oauth_registry = build_default_registry(cfg)

        app.state.settings = cfg
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.redis_manager = redis_manager
        app.state.password_service = password_service
        app.state.email_service = email_service
        app.state.oauth_registry = oauth_registry

        await redis_manager.connect()

        if auto_create_tables:
            from app import models  # noqa: F401
            from app.db.base import Base

            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        if cfg.SEED_DEFAULT_ROLES:
            async with session_factory() as session:
                try:
                    roles_map = await seed_roles_and_permissions(session)
                    await seed_bootstrap_superuser(
                        session,
                        cfg,
                        roles_map,
                        password_service.hash,
                    )
                    await session.commit()
                except Exception:
                    await session.rollback()
                    logger.warning(
                        "Skipping startup role seed (database may not be migrated yet)."
                    )

        logger.info("Application started", extra={"env": cfg.ENVIRONMENT, "version": cfg.APP_VERSION})
        yield

        await redis_manager.close()
        await engine.dispose()
        logger.info("Application shut down cleanly.")

    app = FastAPI(
        title=cfg.APP_NAME,
        version=cfg.APP_VERSION,
        description=(
            "Production-ready Authentication and Authorization API built with FastAPI, "
            "PostgreSQL, SQLAlchemy 2.0 (async), Alembic, Pydantic v2, Argon2id, JWT, "
            "refresh token rotation with reuse detection, RBAC/PBAC, and Redis."
        ),
        docs_url="/docs" if cfg.ENVIRONMENT != "production" else None,
        redoc_url="/redoc" if cfg.ENVIRONMENT != "production" else None,
        openapi_url="/openapi.json" if cfg.ENVIRONMENT != "production" else None,
        lifespan=lifespan,
    )

    # Note: FastAPI/Starlette executes middleware in reverse registration order.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.CORS_ORIGINS,
        allow_credentials=cfg.CORS_ALLOW_CREDENTIALS,
        allow_methods=cfg.CORS_ALLOW_METHODS,
        allow_headers=cfg.CORS_ALLOW_HEADERS,
    )
    app.add_middleware(RateLimitMiddleware, settings=cfg)
    app.add_middleware(SecurityHeadersMiddleware, settings=cfg)
    app.add_middleware(RequestIDMiddleware)

    _register_exception_handlers(app)

    app.include_router(api_v1_router, prefix=cfg.API_V1_PREFIX)

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {
            "service": cfg.APP_NAME,
            "version": cfg.APP_VERSION,
            "docs": f"{cfg.API_V1_PREFIX}/health",
        }

    return app


app = create_app()
