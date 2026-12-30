"""Version 1 API router aggregation."""

from fastapi import APIRouter

from app.api.v1 import admin, auth, health, oauth, users

api_v1_router = APIRouter()
api_v1_router.include_router(health.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(oauth.router)
api_v1_router.include_router(users.router)
api_v1_router.include_router(admin.router)
