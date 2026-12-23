"""Pydantic schemas for operation history and deletion (FR-8, FR-12)."""

from datetime import datetime
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel


class AnalysisSummaryOut(BaseModel):
    """Non-secret statistical metrics linked to an operation."""

    entropy_orig: float
    entropy_enc: float
    corr_h_orig: float
    corr_v_orig: float
    corr_d_orig: float
    corr_h_enc: float
    corr_v_enc: float
    corr_d_enc: float
    chi_square: float
    p_value: float
    sample_pairs: int

    model_config = {"from_attributes": True}


class OperationOut(BaseModel):
    """Operation metadata list/detail item (FR-8.3: never contains secrets, images, or ciphertext)."""

    id: uuid.UUID
    op_type: str
    algorithm: str
    key_source: str
    kdf_iterations: Optional[int] = None
    nonce_b64: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    channels: Optional[int] = None
    input_size_bytes: Optional[int] = None
    sha256_plain: Optional[str] = None
    sha256_cipher: Optional[str] = None
    status: str
    duration_ms: float
    key_fingerprint: Optional[str] = None
    tag_hex: Optional[str] = None
    orig_format: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    analysis_result: Optional[AnalysisSummaryOut] = None
    created_at: datetime


class PaginatedOperationsOut(BaseModel):
    """Paginated list of user operations."""

    items: List[OperationOut]
    total: int
    page: int
    page_size: int


class DeleteHistoryOut(BaseModel):
    """Confirmation payload after deleting one or all operation records (FR-12)."""

    deleted_count: int
    message: str
    operations: List[OperationOut]
