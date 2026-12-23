"""Operation history, report download, and deletion routers (FR-8, FR-12)."""

import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from pixelcipher.models.database import get_db
from pixelcipher.models.entities import User
from pixelcipher.routers.deps import get_current_user
from pixelcipher.schemas.common import ApiResponse
from pixelcipher.schemas.history import DeleteHistoryOut, OperationOut, PaginatedOperationsOut
from pixelcipher.services.history_service import (
    delete_all_operations,
    delete_single_operation,
    get_owned_operation,
    list_user_operations,
    operation_to_schema,
)
from pixelcipher.services.report_service import generate_operation_report

router = APIRouter(prefix="/operations", tags=["History & Reports"])


@router.get("", response_model=ApiResponse[PaginatedOperationsOut])
def list_operations_endpoint(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApiResponse[PaginatedOperationsOut]:
    """List paginated non-sensitive operation metadata for the authenticated user."""
    items, total = list_user_operations(db, current_user.id, page=page, page_size=page_size)
    return ApiResponse(
        data=PaginatedOperationsOut(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
        )
    )


@router.get("/{operation_id}", response_model=ApiResponse[OperationOut])
def get_operation_endpoint(
    operation_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApiResponse[OperationOut]:
    """Retrieve details for a single operation owned by the authenticated user."""
    op = get_owned_operation(db, current_user.id, operation_id)
    return ApiResponse(data=operation_to_schema(op))


@router.get("/{operation_id}/report")
def download_operation_report_endpoint(
    operation_id: uuid.UUID,
    format: str = Query(default="json", pattern="^(json|html|pdf)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Download a JSON, HTML, or PDF report containing non-secret metadata and disclaimers."""
    op = get_owned_operation(db, current_user.id, operation_id)
    content, media_type, filename = generate_operation_report(op, format)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/{operation_id}", response_model=ApiResponse[DeleteHistoryOut])
def delete_operation_endpoint(
    operation_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApiResponse[DeleteHistoryOut]:
    """Permanently delete a single operation entry and its linked analysis results (FR-12.1)."""
    deleted_count, remaining = delete_single_operation(db, current_user.id, operation_id)
    return ApiResponse(
        data=DeleteHistoryOut(
            deleted_count=deleted_count,
            message=f"Deleted {deleted_count} history entry.",
            operations=remaining,
        )
    )


@router.delete("", response_model=ApiResponse[DeleteHistoryOut])
def delete_all_operations_endpoint(
    confirm: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApiResponse[DeleteHistoryOut]:
    """Permanently delete all operation history for the authenticated user (requires confirm=true)."""
    deleted_count, remaining = delete_all_operations(db, current_user.id, confirm=confirm)
    return ApiResponse(
        data=DeleteHistoryOut(
            deleted_count=deleted_count,
            message=f"Deleted {deleted_count} history record(s).",
            operations=remaining,
        )
    )
