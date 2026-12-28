"""Audit logging service persisting security events."""

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog
from app.repositories.audit_repository import AuditRepository


class AuditService:
    """Records security-relevant authentication, authorization, and account events."""

    def __init__(self, session: AsyncSession) -> None:
        self.repo = AuditRepository(session)

    async def log(
        self,
        *,
        event_type: str,
        user_id: uuid.UUID | None = None,
        status: str = "SUCCESS",
        ip_address: str | None = None,
        user_agent: str | None = None,
        resource: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            user_id=user_id,
            event_type=event_type,
            status=status,
            ip_address=ip_address,
            user_agent=user_agent,
            resource=resource,
            metadata_json=metadata or {},
        )
        return await self.repo.add(entry)
