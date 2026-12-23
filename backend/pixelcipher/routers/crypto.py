"""Key generation, image validation, encryption, decryption, and tamper-test routers (FR-1..FR-4, FR-6)."""

import base64
import time
from typing import List, Optional
import uuid

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.core.rate_limit import rate_limiter
from pixelcipher.models.database import get_db
from pixelcipher.models.entities import User
from pixelcipher.routers.deps import get_client_ip, get_current_user
from pixelcipher.schemas.common import ApiResponse
from pixelcipher.schemas.crypto import (
    DecryptResponseData,
    EncryptResponseData,
    GeneratedKeyResponse,
    ImageDimensions,
    ImageValidationResponse,
    TamperTestResponseData,
)
from pixelcipher.services.crypto_service import decrypt_pxc_package, encrypt_image_bytes
from pixelcipher.services.history_service import save_operation_record
from pixelcipher.services.image_service import (
    SAMPLE_NAMES,
    generate_synthetic_sample,
    validate_and_decode_image,
)
from pixelcipher.services.key_service import (
    generate_256_bit_key,
    mask_key_hex,
    resolve_encryption_key,
)
from pixelcipher.services.tamper_service import run_tamper_demonstration

router = APIRouter(tags=["Cryptography"])


async def _load_image_input(
    file: Optional[UploadFile],
    sample_name: Optional[str],
    settings: Settings,
) -> tuple[bytes, str, str]:
    """Read uploaded bytes or generate a bundled synthetic sample image."""
    if file is not None and file.filename:
        raw = await file.read(settings.max_upload_bytes + 1)
        return raw, file.filename, (file.content_type or "")
    if sample_name:
        fname, png_bytes = generate_synthetic_sample(sample_name, size=512)
        return png_bytes, fname, "image/png"
    raise PixelCipherError(
        message="Please select an image and a key option.",
        status_code=400,
        code="missing_image",
    )


@router.get("/samples", response_model=ApiResponse[List[str]])
def list_samples(_current_user: User = Depends(get_current_user)) -> ApiResponse[List[str]]:
    """List available bundled synthetic sample images (FR-1.5)."""
    return ApiResponse(data=list(SAMPLE_NAMES))


@router.get("/samples/{name}")
def get_sample_image(
    name: str,
    _current_user: User = Depends(get_current_user),
) -> Response:
    """Return a synthetic sample PNG image for preview or download (FR-1.5)."""
    fname, png_bytes = generate_synthetic_sample(name, size=512)
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={"Content-Disposition": f'inline; filename="{fname}"'},
    )


@router.post("/images/validate", response_model=ApiResponse[ImageValidationResponse])
async def validate_image_endpoint(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    sample_name: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[ImageValidationResponse]:
    """Validate an uploaded image or sample image and return its preview and metadata (FR-1)."""
    rate_limiter.check_and_record(
        bucket="upload",
        client_key=f"{current_user.id}:{get_client_ip(request)}",
        max_requests=settings.rate_limit_upload_max,
        window_seconds=settings.rate_limit_upload_window,
    )
    raw, fname, ctype = await _load_image_input(file, sample_name, settings)
    validated = validate_and_decode_image(raw, fname, ctype, settings=settings)
    preview_b64 = base64.b64encode(validated.preview_png_bytes).decode("ascii")
    return ApiResponse(
        data=ImageValidationResponse(
            filename=validated.filename,
            orig_format=validated.orig_format,
            content_type=validated.content_type,
            input_size_bytes=validated.input_size_bytes,
            width=validated.width,
            height=validated.height,
            channels=validated.channels,
            preview_data_url=f"data:image/png;base64,{preview_b64}",
        )
    )


@router.post("/keys/generate", response_model=ApiResponse[GeneratedKeyResponse])
def generate_key_endpoint(
    _current_user: User = Depends(get_current_user),
) -> ApiResponse[GeneratedKeyResponse]:
    """Generate a random 256-bit key via CSPRNG and return it once with its fingerprint (FR-2.1, FR-2.4)."""
    _, key_hex, key_b64, fp = generate_256_bit_key()
    return ApiResponse(
        data=GeneratedKeyResponse(
            key_hex=key_hex,
            key_b64=key_b64,
            key_masked=mask_key_hex(key_hex),
            fingerprint=fp,
        )
    )


@router.post(
    "/encrypt",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[EncryptResponseData],
)
async def encrypt_endpoint(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    sample_name: Optional[str] = Form(default=None),
    key_option: str = Form(default="generated"),
    key_value: Optional[str] = Form(default=None),
    password: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[EncryptResponseData]:
    """Encrypt a validated image using AES-256-GCM and return .pxc package, visual cipher, and stages."""
    rate_limiter.check_and_record(
        bucket="upload",
        client_key=f"{current_user.id}:{get_client_ip(request)}",
        max_requests=settings.rate_limit_upload_max,
        window_seconds=settings.rate_limit_upload_window,
    )

    t_val_start = time.perf_counter()
    raw, fname, ctype = await _load_image_input(file, sample_name, settings)
    t_val_end = time.perf_counter()

    t_dec_start = time.perf_counter()
    validated = validate_and_decode_image(raw, fname, ctype, settings=settings)
    decode_ms = (time.perf_counter() - t_dec_start) * 1000.0

    t_key_start = time.perf_counter()
    resolved_key, gen_hex, gen_b64 = resolve_encryption_key(
        key_option=key_option,
        key_value=key_value,
        password=password,
        settings=settings,
    )
    key_ms = (time.perf_counter() - t_key_start) * 1000.0

    outcome = encrypt_image_bytes(
        image=validated,
        resolved_key=resolved_key,
        validation_ms=(t_val_end - t_val_start) * 1000.0,
        decode_ms=decode_ms,
        key_ms=key_ms,
    )

    op_id = uuid.uuid4()
    save_operation_record(
        db,
        operation_id=op_id,
        user_id=current_user.id,
        op_type="encrypt",
        algorithm="AES-256-GCM",
        key_source=outcome.key_source,
        kdf_iterations=outcome.kdf_iterations,
        nonce_b64=outcome.nonce_b64,
        width=validated.width,
        height=validated.height,
        channels=validated.channels,
        input_size_bytes=validated.input_size_bytes,
        sha256_plain=outcome.sha256_plain,
        sha256_cipher=outcome.sha256_cipher,
        status="success",
        duration_ms=outcome.duration_ms,
        key_fingerprint=outcome.key_fingerprint,
        tag_hex=outcome.tag_hex,
        orig_format=validated.orig_format,
        non_secret_details={"stages": [s.model_dump() for s in outcome.stages]},
        audit_event_type="encrypt",
        audit_outcome="success",
    )

    stem = validated.filename.rsplit(".", 1)[0]
    pxc_b64 = base64.b64encode(outcome.package_bytes).decode("ascii")
    vis_b64 = base64.b64encode(outcome.visual_cipher_png).decode("ascii")
    ecb_b64 = base64.b64encode(outcome.ecb_visual_png).decode("ascii")

    return ApiResponse(
        data=EncryptResponseData(
            operation_id=op_id,
            key_source=outcome.key_source,
            kdf_iterations=outcome.kdf_iterations,
            key_fingerprint=outcome.key_fingerprint,
            nonce_b64=outcome.nonce_b64,
            tag_hex=outcome.tag_hex,
            sha256_plain=outcome.sha256_plain,
            sha256_cipher=outcome.sha256_cipher,
            image=ImageDimensions(
                width=validated.width,
                height=validated.height,
                channels=validated.channels,
                orig_format=validated.orig_format,
                input_size_bytes=validated.input_size_bytes,
            ),
            duration_ms=outcome.duration_ms,
            pxc_filename=f"{stem}.pxc",
            pxc_package_b64=pxc_b64,
            visual_cipher_data_url=f"data:image/png;base64,{vis_b64}",
            ecb_baseline_data_url=f"data:image/png;base64,{ecb_b64}",
            generated_key_hex=gen_hex,
            generated_key_b64=gen_b64,
            generated_key_masked=mask_key_hex(gen_hex) if gen_hex else None,
            stages=outcome.stages,
        )
    )


@router.post("/decrypt", response_model=ApiResponse[DecryptResponseData])
async def decrypt_endpoint(
    request: Request,
    package: UploadFile = File(...),
    key_value: Optional[str] = Form(default=None),
    password: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[DecryptResponseData]:
    """Authenticate and decrypt a .pxc package, releasing no plaintext on failure (FR-4)."""
    rate_limiter.check_and_record(
        bucket="upload",
        client_key=f"{current_user.id}:{get_client_ip(request)}",
        max_requests=settings.rate_limit_upload_max,
        window_seconds=settings.rate_limit_upload_window,
    )

    max_pkg_bytes = (settings.max_image_pixels * 3) + 65536
    pkg_bytes = await package.read(max_pkg_bytes)
    outcome, stages, err = decrypt_pxc_package(
        package_bytes=pkg_bytes,
        key_value=key_value,
        password=password,
        settings=settings,
    )

    op_id = uuid.uuid4()
    if err is not None or outcome is None:
        save_operation_record(
            db,
            operation_id=op_id,
            user_id=current_user.id,
            op_type="decrypt",
            algorithm="AES-256-GCM",
            key_source="password" if password else "supplied",
            input_size_bytes=len(pkg_bytes),
            status="failed",
            duration_ms=round(sum(s.duration_ms for s in stages), 3),
            non_secret_details={
                "failure_code": err.code if err else "decryption_failed",
                "stages": [s.model_dump() for s in stages],
            },
            audit_event_type="decrypt",
            audit_outcome="failed",
        )
        assert err is not None
        raise PixelCipherError(
            message=err.message,
            status_code=err.status_code,
            code=err.code,
            details={"operation_id": str(op_id), "stages": [s.model_dump() for s in stages]},
        )

    save_operation_record(
        db,
        operation_id=op_id,
        user_id=current_user.id,
        op_type="decrypt",
        algorithm="AES-256-GCM",
        key_source=outcome.key_source,
        kdf_iterations=outcome.kdf_iterations,
        nonce_b64=outcome.nonce_b64,
        width=outcome.width,
        height=outcome.height,
        channels=outcome.channels,
        input_size_bytes=len(pkg_bytes),
        sha256_plain=outcome.sha256_plain,
        sha256_cipher=outcome.sha256_cipher,
        status="success",
        duration_ms=outcome.duration_ms,
        key_fingerprint=outcome.key_fingerprint,
        tag_hex=outcome.tag_hex,
        orig_format=outcome.orig_format,
        non_secret_details={
            "hash_match": outcome.hash_match,
            "stages": [s.model_dump() for s in stages],
        },
        audit_event_type="decrypt",
        audit_outcome="success",
    )

    png_b64 = base64.b64encode(outcome.recovered_png_bytes).decode("ascii")
    return ApiResponse(
        data=DecryptResponseData(
            operation_id=op_id,
            authenticated=outcome.authenticated,
            hash_match=outcome.hash_match,
            key_source=outcome.key_source,
            kdf_iterations=outcome.kdf_iterations,
            key_fingerprint=outcome.key_fingerprint,
            nonce_b64=outcome.nonce_b64,
            tag_hex=outcome.tag_hex,
            sha256_plain=outcome.sha256_plain,
            sha256_recovered=outcome.sha256_recovered,
            sha256_cipher=outcome.sha256_cipher,
            image=ImageDimensions(
                width=outcome.width,
                height=outcome.height,
                channels=outcome.channels,
                orig_format=outcome.orig_format,
                input_size_bytes=len(pkg_bytes),
            ),
            duration_ms=outcome.duration_ms,
            recovered_png_filename="decrypted.png",
            recovered_png_data_url=f"data:image/png;base64,{png_b64}",
            stages=stages,
        )
    )


@router.post("/tamper-test", response_model=ApiResponse[TamperTestResponseData])
async def tamper_test_endpoint(
    package: UploadFile = File(...),
    target: str = Form(default="ciphertext"),
    flip_bytes: int = Form(default=1),
    key_value: Optional[str] = Form(default=None),
    password: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[TamperTestResponseData]:
    """Run side-by-side unmodified vs. tampered/wrong-key decryption demonstration (FR-6)."""
    max_pkg_bytes = (settings.max_image_pixels * 3) + 65536
    pkg_bytes = await package.read(max_pkg_bytes)
    op_id = uuid.uuid4()

    result = run_tamper_demonstration(
        operation_id=op_id,
        package_bytes=pkg_bytes,
        target=target,
        flip_bytes=flip_bytes,
        key_value=key_value,
        password=password,
        settings=settings,
    )

    save_operation_record(
        db,
        operation_id=op_id,
        user_id=current_user.id,
        op_type="tamper_test",
        algorithm="AES-256-GCM",
        key_source="password" if password else "supplied",
        input_size_bytes=len(pkg_bytes),
        status="success" if not result.tampered_case.accepted else "unexpected_accept",
        duration_ms=round(
            result.unmodified_reference.duration_ms + result.tampered_case.duration_ms, 3
        ),
        non_secret_details={
            "target": result.target,
            "flip_bytes": result.flip_bytes,
            "reference_accepted": result.unmodified_reference.accepted,
            "tampered_accepted": result.tampered_case.accepted,
            "tampered_failure_reason": result.tampered_case.failure_reason,
        },
        audit_event_type="tamper_test",
        audit_outcome="tamper_rejected" if not result.tampered_case.accepted else "unexpected_accept",
    )
    return ApiResponse(data=result)
