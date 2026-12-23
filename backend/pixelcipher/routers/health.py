"""Service health-check router (FR-10.5)."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.models.database import get_db
from pixelcipher.schemas.common import ApiResponse, HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=ApiResponse[HealthResponse])
def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[HealthResponse]:
    """Verify service and database connectivity without authentication."""
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "degraded"

    return ApiResponse(
        data=HealthResponse(
            service=settings.app_name,
            version=settings.app_version,
            database=db_status,
        )
    )
