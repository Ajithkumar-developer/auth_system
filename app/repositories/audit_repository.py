"""AuditLog repository for recording and querying security events."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog
from app.repositories.base import BaseRepository


class AuditRepository(BaseRepository[AuditLog]):
    """Async data-access operations for AuditLog entries."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session, AuditLog)

    async def list_logs(
        self,
        *,
        user_id: uuid.UUID | None = None,
        event_type: str | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> tuple[list[AuditLog], int]:
        stmt = select(AuditLog)
        count_stmt = select(func.count(AuditLog.id))
        filters = []
        if user_id is not None:
            filters.append(AuditLog.user_id == user_id)
        if event_type:
            filters.append(AuditLog.event_type == event_type)
        if filters:
            stmt = stmt.where(*filters)
            count_stmt = count_stmt.where(*filters)

        total = int((await self.session.execute(count_stmt)).scalar_one() or 0)
        offset = (page - 1) * page_size
        rows = (
            await self.session.execute(
                stmt.order_by(AuditLog.created_at.desc()).offset(offset).limit(page_size)
            )
        ).scalars().all()
        return list(rows), total
