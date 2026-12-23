"""Statistical analysis (FR-5) and performance benchmarking (FR-7) routers."""

import time
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.core.rate_limit import rate_limiter
from pixelcipher.models.database import get_db
from pixelcipher.models.entities import User
from pixelcipher.routers.deps import get_client_ip, get_current_user
from pixelcipher.schemas.analysis import (
    AnalysisResponseData,
    BenchmarkRequest,
    BenchmarkResponseData,
)
from pixelcipher.schemas.common import ApiResponse
from pixelcipher.services.analysis_service import analyze_image_buffers
from pixelcipher.services.benchmark_service import run_benchmark
from pixelcipher.services.crypto_service import encrypt_image_bytes
from pixelcipher.services.history_service import save_operation_record
from pixelcipher.services.image_service import generate_synthetic_sample, validate_and_decode_image
from pixelcipher.services.key_service import resolve_encryption_key

router = APIRouter(tags=["Analysis & Benchmark"])


@router.post("/analyze", response_model=ApiResponse[AnalysisResponseData])
async def analyze_endpoint(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    sample_name: Optional[str] = Form(default=None),
    sample_pairs: int = Form(default=5000),
    seed: Optional[int] = Form(default=None),
    key_value: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[AnalysisResponseData]:
    """Compute histograms, entropy, pixel correlation, and chi-square comparing Original vs GCM vs ECB."""
    rate_limiter.check_and_record(
        bucket="upload",
        client_key=f"{current_user.id}:{get_client_ip(request)}",
        max_requests=settings.rate_limit_upload_max,
        window_seconds=settings.rate_limit_upload_window,
    )

    t0 = time.perf_counter()
    if file is not None and file.filename:
        raw = await file.read(settings.max_upload_bytes + 1)
        fname, ctype = file.filename, (file.content_type or "")
    elif sample_name:
        fname, raw = generate_synthetic_sample(sample_name, size=512)
        ctype = "image/png"
    else:
        raise PixelCipherError(
            message="Please select an image to analyze.",
            status_code=400,
            code="missing_image",
        )

    validated = validate_and_decode_image(raw, fname, ctype, settings=settings)
    key_opt = "supplied" if (key_value and key_value.strip()) else "generated"
    resolved_key, _, _ = resolve_encryption_key(
        key_option=key_opt,
        key_value=key_value,
        settings=settings,
    )
    enc_outcome = encrypt_image_bytes(image=validated, resolved_key=resolved_key)

    op_id = uuid.uuid4()
    analysis = analyze_image_buffers(
        operation_id=op_id,
        original_arr=validated.pixel_array,
        gcm_cipher_bytes=enc_outcome.ciphertext_bytes,
        ecb_cipher_bytes=enc_outcome.ecb_ciphertext_bytes,
        sample_pairs=sample_pairs,
        seed=seed,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    save_operation_record(
        db,
        operation_id=op_id,
        user_id=current_user.id,
        op_type="analyze",
        algorithm="AES-256-GCM",
        key_source="ephemeral" if key_opt == "generated" else "supplied",
        nonce_b64=enc_outcome.nonce_b64,
        width=validated.width,
        height=validated.height,
        channels=validated.channels,
        input_size_bytes=validated.input_size_bytes,
        sha256_plain=enc_outcome.sha256_plain,
        sha256_cipher=enc_outcome.sha256_cipher,
        status="success",
        duration_ms=duration_ms,
        key_fingerprint=enc_outcome.key_fingerprint,
        tag_hex=enc_outcome.tag_hex,
        orig_format=validated.orig_format,
        non_secret_details={
            "sample_pairs": sample_pairs,
            "comparison_table": [row.model_dump() for row in analysis.comparison_table],
        },
        analysis_data=analysis,
        audit_event_type="analyze",
        audit_outcome="success",
    )

    return ApiResponse(data=analysis)


@router.post("/benchmark", response_model=ApiResponse[BenchmarkResponseData])
def benchmark_endpoint(
    payload: BenchmarkRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[BenchmarkResponseData]:
    """Benchmark AES-256-GCM encryption and decryption across selectable synthetic sizes (FR-7)."""
    rate_limiter.check_and_record(
        bucket="benchmark",
        client_key=f"{current_user.id}:{get_client_ip(request)}",
        max_requests=settings.rate_limit_benchmark_max,
        window_seconds=settings.rate_limit_benchmark_window,
        error_message="Too many benchmark requests. Please wait and try again.",
    )

    op_id = uuid.uuid4()
    bench = run_benchmark(
        operation_id=op_id,
        sizes=payload.sizes,
        repetitions=payload.repetitions,
    )

    save_operation_record(
        db,
        operation_id=op_id,
        user_id=current_user.id,
        op_type="benchmark",
        algorithm="AES-256-GCM",
        key_source="ephemeral",
        status="success",
        duration_ms=bench.total_duration_ms,
        non_secret_details={"results": [r.model_dump() for r in bench.results]},
        audit_event_type="benchmark",
        audit_outcome="success",
    )

    return ApiResponse(data=bench)
