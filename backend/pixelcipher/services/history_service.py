"""Operation history persistence, ownership authorization, and deletion (FR-8, FR-12)."""

import json
from typing import Any, Dict, List, Optional, Tuple
import uuid

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, joinedload

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.models.entities import AnalysisResult, AuditLog, Operation
from pixelcipher.schemas.analysis import AnalysisResponseData
from pixelcipher.schemas.history import AnalysisSummaryOut, OperationOut
from pixelcipher.services.audit_service import record_audit_event


def operation_to_schema(op: Operation) -> OperationOut:
    """Convert an Operation ORM object into a non-secret OperationOut schema."""
    details: Optional[Dict[str, Any]] = None
    if op.non_secret_details:
        try:
            details = json.loads(op.non_secret_details)
        except Exception:
            details = None

    analysis_out = (
        AnalysisSummaryOut.model_validate(op.analysis_result)
        if op.analysis_result is not None
        else None
    )

    return OperationOut(
        id=op.id,
        op_type=op.op_type,
        algorithm=op.algorithm,
        key_source=op.key_source,
        kdf_iterations=op.kdf_iterations,
        nonce_b64=op.nonce_b64,
        width=op.width,
        height=op.height,
        channels=op.channels,
        input_size_bytes=op.input_size_bytes,
        sha256_plain=op.sha256_plain,
        sha256_cipher=op.sha256_cipher,
        status=op.status,
        duration_ms=op.duration_ms,
        key_fingerprint=op.key_fingerprint,
        tag_hex=op.tag_hex,
        orig_format=op.orig_format,
        details=details,
        analysis_result=analysis_out,
        created_at=op.created_at,
    )


def save_operation_record(
    db: Session,
    *,
    operation_id: uuid.UUID,
    user_id: uuid.UUID,
    op_type: str,
    algorithm: str = "AES-256-GCM",
    key_source: str = "none",
    kdf_iterations: int | None = None,
    nonce_b64: str | None = None,
    width: int | None = None,
    height: int | None = None,
    channels: int | None = None,
    input_size_bytes: int | None = None,
    sha256_plain: str | None = None,
    sha256_cipher: str | None = None,
    status: str = "success",
    duration_ms: float = 0.0,
    key_fingerprint: str | None = None,
    tag_hex: str | None = None,
    orig_format: str | None = None,
    non_secret_details: Dict[str, Any] | None = None,
    analysis_data: AnalysisResponseData | None = None,
    audit_event_type: str | None = None,
    audit_outcome: str = "success",
) -> Operation:
    """Persist non-sensitive operation metadata, optional analysis metrics, and an audit log entry."""
    op = Operation(
        id=operation_id,
        user_id=user_id,
        op_type=op_type,
        algorithm=algorithm,
        key_source=key_source,
        kdf_iterations=kdf_iterations,
        nonce_b64=nonce_b64,
        width=width,
        height=height,
        channels=channels,
        input_size_bytes=input_size_bytes,
        sha256_plain=sha256_plain,
        sha256_cipher=sha256_cipher,
        status=status,
        duration_ms=duration_ms,
        key_fingerprint=key_fingerprint,
        tag_hex=tag_hex,
        orig_format=orig_format,
        non_secret_details=json.dumps(non_secret_details) if non_secret_details is not None else None,
    )
    db.add(op)
    db.flush()

    if analysis_data is not None:
        ar = AnalysisResult(
            operation_id=op.id,
            entropy_orig=analysis_data.original.entropy_overall,
            entropy_enc=analysis_data.gcm.entropy_overall,
            corr_h_orig=analysis_data.original.correlation.horizontal,
            corr_v_orig=analysis_data.original.correlation.vertical,
            corr_d_orig=analysis_data.original.correlation.diagonal,
            corr_h_enc=analysis_data.gcm.correlation.horizontal,
            corr_v_enc=analysis_data.gcm.correlation.vertical,
            corr_d_enc=analysis_data.gcm.correlation.diagonal,
            chi_square=analysis_data.gcm.chi_square.statistic,
            p_value=analysis_data.gcm.chi_square.p_value,
            sample_pairs=analysis_data.sample_pairs,
        )
        db.add(ar)

    record_audit_event(
        db,
        event_type=audit_event_type or op_type,
        outcome=audit_outcome,
        user_id=user_id,
        operation_id=op.id,
        commit=False,
    )
    db.commit()
    db.refresh(op)
    return op


def list_user_operations(
    db: Session,
    user_id: uuid.UUID,
    page: int = 1,
    page_size: int = 20,
) -> Tuple[List[OperationOut], int]:
    """Return paginated operation metadata owned by `user_id`."""
    safe_page = max(1, page)
    safe_size = max(1, min(100, page_size))

    total = int(
        db.scalar(select(func.count(Operation.id)).where(Operation.user_id == user_id)) or 0
    )
    rows = db.scalars(
        select(Operation)
        .options(joinedload(Operation.analysis_result))
        .where(Operation.user_id == user_id)
        .order_by(Operation.created_at.desc())
        .offset((safe_page - 1) * safe_size)
        .limit(safe_size)
    ).all()
    return [operation_to_schema(r) for r in rows], total


def get_owned_operation(
    db: Session,
    user_id: uuid.UUID,
    operation_id: uuid.UUID,
) -> Operation:
    """Fetch an operation ensuring strict ownership; returns 404 if missing or unowned."""
    op = db.scalar(
        select(Operation)
        .options(joinedload(Operation.analysis_result))
        .where(Operation.id == operation_id)
    )
    if op is None:
        raise PixelCipherError(
            message="The requested operation was not found.",
            status_code=404,
            code="operation_not_found",
        )
    if op.user_id != user_id:
        record_audit_event(
            db,
            event_type="access_denied",
            outcome="unauthorized_operation_access",
            user_id=user_id,
            operation_id=None,
        )
        raise PixelCipherError(
            message="The requested operation was not found.",
            status_code=404,
            code="operation_not_found",
        )
    return op


def delete_single_operation(
    db: Session,
    user_id: uuid.UUID,
    operation_id: uuid.UUID,
) -> Tuple[int, List[OperationOut]]:
    """Delete one operation and linked analysis results while preserving audit logs (FR-12)."""
    op = get_owned_operation(db, user_id, operation_id)
    try:
        db.execute(
            update(AuditLog)
            .where(AuditLog.operation_id == op.id)
            .values(operation_id=None)
        )
        db.delete(op)
        db.flush()
        record_audit_event(
            db,
            event_type="history_deleted",
            outcome="deleted_1",
            user_id=user_id,
            operation_id=None,
            commit=False,
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        raise PixelCipherError(
            message="History could not be deleted. Please try again.",
            status_code=500,
            code="history_deletion_failed",
        ) from exc

    remaining, _ = list_user_operations(db, user_id, page=1, page_size=20)
    return 1, remaining


def delete_all_operations(
    db: Session,
    user_id: uuid.UUID,
    confirm: bool,
) -> Tuple[int, List[OperationOut]]:
    """Delete all operations owned by `user_id` after explicit confirmation (FR-12)."""
    if not confirm:
        raise PixelCipherError(
            message="Please confirm that you want to delete this history.",
            status_code=400,
            code="confirmation_missing",
        )

    try:
        op_ids = list(
            db.scalars(select(Operation.id).where(Operation.user_id == user_id)).all()
        )
        deleted_count = len(op_ids)
        if deleted_count > 0:
            db.execute(
                update(AuditLog)
                .where(AuditLog.operation_id.in_(op_ids))
                .values(operation_id=None)
            )
            ops = db.scalars(select(Operation).where(Operation.user_id == user_id)).all()
            for op in ops:
                db.delete(op)
            db.flush()

        record_audit_event(
            db,
            event_type="history_deleted",
            outcome=f"deleted_{deleted_count}",
            user_id=user_id,
            operation_id=None,
            commit=False,
        )
        db.commit()
    except PixelCipherError:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise PixelCipherError(
            message="History could not be deleted. Please try again.",
            status_code=500,
            code="history_deletion_failed",
        ) from exc

    return deleted_count, []
