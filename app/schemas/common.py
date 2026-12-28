"""Common response envelopes and pagination schemas."""

from typing import Any

from pydantic import BaseModel, Field


class MessageResponse(BaseModel):
    """Standard informational message response."""

    message: str


class ErrorResponse(BaseModel):
    """Consistent error envelope returned by all exception handlers."""

    error_code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = None


class PaginatedResponse[ItemT](BaseModel):
    """Generic paginated collection response."""

    items: list[ItemT]
    total: int
    page: int
    page_size: int
    total_pages: int
