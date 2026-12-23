"""Common JSON response envelope and processing stage schemas."""

from typing import Any, Generic, Literal, Optional, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ApiResponse(BaseModel, Generic[T]):
    """Consistent JSON success envelope (FR-10.3)."""

    status: Literal["success"] = "success"
    data: T


class ErrorDetail(BaseModel):
    """Structured non-sensitive error body."""

    code: str
    message: str
    details: Optional[Any] = None


class ApiErrorResponse(BaseModel):
    """Consistent JSON error envelope."""

    status: Literal["error"] = "error"
    error: ErrorDetail


class ProcessingStage(BaseModel):
    """Single step in processing visualization (FR-11)."""

    name: str
    status: Literal["pending", "running", "done", "failed"]
    duration_ms: float = 0.0
    help_text: str = ""
    detail: Optional[str] = Field(default=None, description="Non-secret operational detail only.")


class HealthResponse(BaseModel):
    """Health check payload."""

    service: str = "PixelCipher"
    version: str = "2.0.0"
    database: str = "ok"
    notice: str = (
        "Educational prototype — not a certified security product. "
        "Use only synthetic or non-sensitive sample images."
    )
