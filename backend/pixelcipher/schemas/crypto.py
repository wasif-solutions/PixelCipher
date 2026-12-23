"""Pydantic schemas for key management, encryption, decryption, and tamper testing."""

from typing import List, Literal, Optional
import uuid

from pydantic import BaseModel, Field

from pixelcipher.schemas.common import ProcessingStage


class GeneratedKeyResponse(BaseModel):
    """One-time response for CSPRNG 256-bit key generation (FR-2.1, FR-2.4)."""

    key_hex: str
    key_b64: str
    key_masked: str
    fingerprint: str
    key_size_bits: Literal[256] = 256
    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    notice: str = "Save this key now. PixelCipher never stores keys and will not display it again."


class ImageValidationResponse(BaseModel):
    """Metadata and preview returned after validating an uploaded or sample image (FR-1)."""

    filename: str
    orig_format: str
    content_type: str
    input_size_bytes: int
    width: int
    height: int
    channels: int
    preview_data_url: str


class ImageDimensions(BaseModel):
    """Non-secret image dimensions summary."""

    width: int
    height: int
    channels: int
    orig_format: str
    input_size_bytes: int


class EncryptResponseData(BaseModel):
    """Response payload for POST /encrypt (FR-3, FR-10, FR-11)."""

    operation_id: uuid.UUID
    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    key_source: str
    kdf_iterations: Optional[int] = None
    key_fingerprint: str
    nonce_b64: str
    tag_hex: str
    sha256_plain: str
    sha256_cipher: str
    image: ImageDimensions
    duration_ms: float
    pxc_filename: str
    pxc_package_b64: str
    visual_cipher_data_url: str
    visual_cipher_label: str = "visualization only – not decryptable"
    ecb_baseline_data_url: str
    ecb_baseline_label: str = "Insecure ECB baseline (visualization only – not downloadable)"
    generated_key_hex: Optional[str] = None
    generated_key_b64: Optional[str] = None
    generated_key_masked: Optional[str] = None
    stages: List[ProcessingStage]


class DecryptResponseData(BaseModel):
    """Response payload for POST /decrypt (FR-4, FR-10, FR-11)."""

    operation_id: uuid.UUID
    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    authenticated: bool
    hash_match: bool
    key_source: str
    kdf_iterations: Optional[int] = None
    key_fingerprint: str
    nonce_b64: str
    tag_hex: str
    sha256_plain: str
    sha256_recovered: str
    sha256_cipher: str
    image: ImageDimensions
    duration_ms: float
    recovered_png_filename: str
    recovered_png_data_url: str
    stages: List[ProcessingStage]


class TamperCaseOutcome(BaseModel):
    """Single side of the side-by-side tamper demonstration (FR-6)."""

    label: str
    accepted: bool
    authenticated: bool
    hash_match: bool
    status_code: int
    message: str
    failure_reason: Optional[str] = None
    duration_ms: float
    plaintext_released: bool
    recovered_png_data_url: Optional[str] = None
    stages: List[ProcessingStage]


class TamperTestResponseData(BaseModel):
    """Side-by-side comparison of unmodified vs. tampered/wrong-key decryption (FR-6.3)."""

    operation_id: uuid.UUID
    target: Literal["ciphertext", "tag", "nonce", "header", "key"]
    flip_bytes: int
    original_untouched: bool = True
    no_plaintext_statement: str = "No plaintext image is released for rejected cases."
    unmodified_reference: TamperCaseOutcome
    tampered_case: TamperCaseOutcome
