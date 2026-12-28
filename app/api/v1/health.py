"""Health and readiness check endpoints."""

from fastapi import APIRouter
from sqlalchemy import text

from app.core.dependencies import DBSessionDep, RedisDep, SettingsDep

router = APIRouter(tags=["Health"])


@router.get("/health", summary="Liveness & readiness check")
async def health_check(
    db: DBSessionDep,
    redis_manager: RedisDep,
    settings: SettingsDep,
) -> dict[str, object]:
    db_ok = False
    try:
        await db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    redis_ok = await redis_manager.ping()
    status = "healthy" if db_ok else "degraded"
    return {
        "status": status,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "checks": {
            "database": "up" if db_ok else "down",
            "cache": "up" if redis_ok else "down",
            "redis_connected": redis_manager.is_redis_connected,
        },
    }
