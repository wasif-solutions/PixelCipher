"""AES-256-GCM authenticated encryption, .pxc package handling (Appendix D), and ECB educational baseline."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any, Dict, List

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.schemas.common import ProcessingStage
from pixelcipher.services.image_service import ValidatedImage, pixels_to_png_bytes
from pixelcipher.services.key_service import (
    ResolvedKey,
    compute_key_fingerprint,
    derive_key_from_password,
    parse_supplied_256_bit_key,
)

PXC_MAGIC = b"PXC1"
PXC_VERSION = 1
ALG_AES_256_GCM = "AES-256-GCM"
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_HEADER_BYTES = 16384


@dataclass(frozen=True)
class ParsedPxcPackage:
    """Structurally validated .pxc binary package components."""

    header: Dict[str, Any]
    header_bytes: bytes
    aad: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes


@dataclass(frozen=True)
class EncryptionOutcome:
    """Complete result of encrypting a validated image with AES-256-GCM."""

    package_bytes: bytes
    ciphertext_bytes: bytes
    ecb_ciphertext_bytes: bytes
    visual_cipher_png: bytes
    ecb_visual_png: bytes
    nonce_b64: str
    tag_hex: str
    key_fingerprint: str
    key_source: str
    kdf_iterations: int | None
    sha256_plain: str
    sha256_cipher: str
    duration_ms: float
    stages: List[ProcessingStage]


@dataclass(frozen=True)
class DecryptionOutcome:
    """Complete result of authenticated decryption of a .pxc package."""

    recovered_pixel_bytes: bytes
    recovered_png_bytes: bytes
    width: int
    height: int
    channels: int
    orig_format: str
    key_fingerprint: str
    key_source: str
    kdf_iterations: int | None
    nonce_b64: str
    tag_hex: str
    sha256_plain: str
    sha256_recovered: str
    sha256_cipher: str
    hash_match: bool
    authenticated: bool
    duration_ms: float
    stages: List[ProcessingStage]


def _encrypt_ecb_educational_baseline(pixel_bytes: bytes, key_bytes: bytes) -> bytes:
    """Encrypt pixel buffer with AES-256-ECB strictly as an insecure educational baseline (FR-3.7)."""
    rem = len(pixel_bytes) % 16
    padded = pixel_bytes if rem == 0 else pixel_bytes + (b"\x00" * (16 - rem))
    cipher = Cipher(algorithms.AES(key_bytes), modes.ECB())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(padded) + encryptor.finalize()
    return encrypted[: len(pixel_bytes)]


def encrypt_image_bytes(
    image: ValidatedImage,
    resolved_key: ResolvedKey,
    validation_ms: float = 0.0,
    decode_ms: float = 0.0,
    key_ms: float = 0.0,
) -> EncryptionOutcome:
    """Encrypt decoded pixel buffer with AES-256-GCM and assemble a .pxc package (FR-3, Appendix D)."""
    total_start = time.perf_counter()
    stages: List[ProcessingStage] = [
        ProcessingStage(
            name="validate",
            status="done",
            duration_ms=round(validation_ms, 3),
            help_text="Checks file size, extension, MIME type, magic bytes, and pixel limits.",
            detail=f"{image.orig_format} ({image.input_size_bytes} bytes)",
        ),
        ProcessingStage(
            name="decode",
            status="done",
            duration_ms=round(decode_ms, 3),
            help_text="Decodes the image into an 8-bit pixel buffer and computes SHA-256.",
            detail=f"{image.width}x{image.height}x{image.channels}",
        ),
        ProcessingStage(
            name="key",
            status="done",
            duration_ms=round(key_ms, 3),
            help_text="Prepares the 256-bit key (CSPRNG, supplied, or PBKDF2) without storing secrets.",
            detail=f"source={resolved_key.key_source}, fingerprint={resolved_key.fingerprint}",
        ),
    ]

    # Nonce stage
    t0 = time.perf_counter()
    nonce = secrets.token_bytes(NONCE_SIZE)
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    nonce_ms = (time.perf_counter() - t0) * 1000.0
    stages.append(
        ProcessingStage(
            name="nonce",
            status="done",
            duration_ms=round(nonce_ms, 3),
            help_text="Generates a fresh 96-bit random nonce via CSPRNG to prevent reuse.",
            detail=f"nonce_b64={nonce_b64}",
        )
    )

    # Encrypt stage (hash + header AAD + AES-256-GCM)
    t1 = time.perf_counter()
    sha256_plain = hashlib.sha256(image.pixel_bytes).hexdigest()
    header_obj = {
        "version": PXC_VERSION,
        "alg": ALG_AES_256_GCM,
        "width": image.width,
        "height": image.height,
        "channels": image.channels,
        "orig_format": image.orig_format,
        "kdf": {
            "name": resolved_key.kdf_name,
            "iterations": resolved_key.kdf_iterations,
            "salt_b64": resolved_key.salt_b64,
        },
        "sha256_plain": sha256_plain,
    }
    header_bytes = json.dumps(header_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    header_len_bytes = struct.pack(">I", len(header_bytes))
    aad = PXC_MAGIC + header_len_bytes + header_bytes

    aesgcm = AESGCM(resolved_key.key_bytes)
    encrypted = aesgcm.encrypt(nonce, image.pixel_bytes, aad)
    ciphertext_bytes = encrypted[:-TAG_SIZE]
    tag_bytes = encrypted[-TAG_SIZE:]
    encrypt_ms = (time.perf_counter() - t1) * 1000.0

    stages.append(
        ProcessingStage(
            name="encrypt",
            status="done",
            duration_ms=round(encrypt_ms, 3),
            help_text="Encrypts pixels with AES-256-GCM using the header as authenticated data (AAD).",
            detail=f"ciphertext={len(ciphertext_bytes)} bytes, tag=16 bytes",
        )
    )

    # Package + visual cipher + ECB baseline stage
    t2 = time.perf_counter()
    package_bytes = PXC_MAGIC + header_len_bytes + header_bytes + nonce + ciphertext_bytes + tag_bytes
    visual_cipher_png = pixels_to_png_bytes(ciphertext_bytes, image.width, image.height, image.channels)
    ecb_ciphertext_bytes = _encrypt_ecb_educational_baseline(image.pixel_bytes, resolved_key.key_bytes)
    ecb_visual_png = pixels_to_png_bytes(ecb_ciphertext_bytes, image.width, image.height, image.channels)
    sha256_cipher = hashlib.sha256(ciphertext_bytes).hexdigest()
    package_ms = (time.perf_counter() - t2) * 1000.0

    stages.append(
        ProcessingStage(
            name="package",
            status="done",
            duration_ms=round(package_ms, 3),
            help_text="Assembles the .pxc binary package and renders visual cipher representations.",
            detail=f"package={len(package_bytes)} bytes",
        )
    )

    total_ms = validation_ms + decode_ms + key_ms + (time.perf_counter() - total_start) * 1000.0
    return EncryptionOutcome(
        package_bytes=package_bytes,
        ciphertext_bytes=ciphertext_bytes,
        ecb_ciphertext_bytes=ecb_ciphertext_bytes,
        visual_cipher_png=visual_cipher_png,
        ecb_visual_png=ecb_visual_png,
        nonce_b64=nonce_b64,
        tag_hex=tag_bytes.hex(),
        key_fingerprint=resolved_key.fingerprint,
        key_source=resolved_key.key_source,
        kdf_iterations=resolved_key.kdf_iterations if resolved_key.kdf_iterations > 0 else None,
        sha256_plain=sha256_plain,
        sha256_cipher=sha256_cipher,
        duration_ms=round(total_ms, 3),
        stages=stages,
    )


def parse_pxc_package(package_bytes: bytes) -> ParsedPxcPackage:
    """Parse and structurally validate a .pxc package without decrypting."""
    min_size = 4 + 4 + 2 + NONCE_SIZE + TAG_SIZE
    if len(package_bytes) < min_size or package_bytes[:4] != PXC_MAGIC:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_package",
        )

    header_len = struct.unpack(">I", package_bytes[4:8])[0]
    if header_len < 2 or header_len > MAX_HEADER_BYTES:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_package",
        )

    header_end = 8 + header_len
    if header_end + NONCE_SIZE + TAG_SIZE > len(package_bytes):
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="truncated_package",
        )

    header_bytes = package_bytes[8:header_end]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_header",
        ) from exc

    if not isinstance(header, dict):
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_header",
        )

    required_fields = {"version", "alg", "width", "height", "channels", "orig_format", "kdf", "sha256_plain"}
    if not required_fields.issubset(header.keys()):
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_header",
        )

    if header.get("version") != PXC_VERSION or header.get("alg") != ALG_AES_256_GCM:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="unsupported_package_version",
        )

    kdf = header.get("kdf")
    if not isinstance(kdf, dict) or "name" not in kdf:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="malformed_header",
        )

    aad = package_bytes[:header_end]
    nonce = package_bytes[header_end : header_end + NONCE_SIZE]
    ciphertext = package_bytes[header_end + NONCE_SIZE : -TAG_SIZE]
    tag = package_bytes[-TAG_SIZE:]

    if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE or len(ciphertext) == 0:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="truncated_package",
        )

    return ParsedPxcPackage(
        header=header,
        header_bytes=header_bytes,
        aad=aad,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
    )


def _build_decryption_stages_template() -> List[ProcessingStage]:
    return [
        ProcessingStage(
            name="parse",
            status="pending",
            help_text="Validates PXC1 magic, header length, JSON header, nonce, ciphertext, and tag.",
        ),
        ProcessingStage(
            name="key",
            status="pending",
            help_text="Obtains the 256-bit key directly or via PBKDF2 using header salt and iterations.",
        ),
        ProcessingStage(
            name="verify_tag",
            status="pending",
            help_text="Verifies the 128-bit GCM authentication tag over ciphertext and header AAD before releasing plaintext.",
        ),
        ProcessingStage(
            name="rebuild_image",
            status="pending",
            help_text="Reconstructs the lossless PNG image from verified pixel bytes.",
        ),
        ProcessingStage(
            name="compare_hash",
            status="pending",
            help_text="Compares SHA-256 of recovered pixels against the authenticated header hash.",
        ),
    ]


def decrypt_pxc_package(
    package_bytes: bytes,
    key_value: str | None = None,
    password: str | None = None,
    settings: Settings | None = None,
) -> tuple[DecryptionOutcome | None, List[ProcessingStage], PixelCipherError | None]:
    """Verify and decrypt a .pxc package, returning (outcome, stages, error).

    Never releases plaintext if authentication or validation fails (FR-4.2).
    """
    cfg = settings or get_settings()
    stages = _build_decryption_stages_template()

    # Stage 1: parse
    t0 = time.perf_counter()
    try:
        parsed = parse_pxc_package(package_bytes)
        stages[0].status = "done"
        stages[0].duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stages[0].detail = f"version={parsed.header['version']}, ciphertext={len(parsed.ciphertext)} bytes"
    except PixelCipherError as exc:
        stages[0].status = "failed"
        stages[0].duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stages[0].detail = "Malformed or truncated package"
        return None, stages, exc

    # Stage 2: key
    t1 = time.perf_counter()
    kdf_info = parsed.header["kdf"]
    kdf_name = str(kdf_info.get("name", "none"))
    try:
        if kdf_name == "PBKDF2-HMAC-SHA256":
            if password is None or password == "":
                raise PixelCipherError(
                    message="Please provide the key or password.",
                    status_code=400,
                    code="missing_key",
                )
            salt_b64 = str(kdf_info.get("salt_b64", ""))
            iterations = int(kdf_info.get("iterations", 0))
            try:
                salt_bytes = base64.b64decode(salt_b64.encode("ascii"), validate=True)
            except Exception as exc:
                raise PixelCipherError(
                    message="The file is not a valid PixelCipher package.",
                    status_code=422,
                    code="malformed_kdf_salt",
                ) from exc
            key_bytes, _, kdf_iters = derive_key_from_password(
                password=password,
                salt=salt_bytes,
                iterations=iterations,
                enforce_min_length=False,
                settings=cfg,
            )
            key_source = "password"
        elif kdf_name == "none":
            if key_value is None or key_value.strip() == "":
                raise PixelCipherError(
                    message="Please provide the key or password.",
                    status_code=400,
                    code="missing_key",
                )
            key_bytes = parse_supplied_256_bit_key(key_value)
            kdf_iters = 0
            key_source = "supplied"
        else:
            raise PixelCipherError(
                message="The file is not a valid PixelCipher package.",
                status_code=422,
                code="unsupported_kdf",
            )

        key_fingerprint = compute_key_fingerprint(key_bytes)
        stages[1].status = "done"
        stages[1].duration_ms = round((time.perf_counter() - t1) * 1000.0, 3)
        stages[1].detail = f"source={key_source}, fingerprint={key_fingerprint}"
    except PixelCipherError as exc:
        stages[1].status = "failed"
        stages[1].duration_ms = round((time.perf_counter() - t1) * 1000.0, 3)
        stages[1].detail = "Key preparation failed"
        return None, stages, exc

    # Stage 3: verify_tag (performed BEFORE trusting dimensions in header, per FR-4 / TC-03)
    t2 = time.perf_counter()
    try:
        aesgcm = AESGCM(key_bytes)
        recovered_pixels = aesgcm.decrypt(parsed.nonce, parsed.ciphertext + parsed.tag, parsed.aad)
        stages[2].status = "done"
        stages[2].duration_ms = round((time.perf_counter() - t2) * 1000.0, 3)
        stages[2].detail = "GCM tag and AAD verified"
    except InvalidTag:
        stages[2].status = "failed"
        stages[2].duration_ms = round((time.perf_counter() - t2) * 1000.0, 3)
        stages[2].detail = "Authentication tag verification failed"
        return (
            None,
            stages,
            PixelCipherError(
                message="Authentication failed. The data was modified or the key is incorrect.",
                status_code=400,
                code="authentication_failed",
            ),
        )

    # Stage 4: rebuild_image
    t3 = time.perf_counter()
    try:
        width = int(parsed.header["width"])
        height = int(parsed.header["height"])
        channels = int(parsed.header["channels"])
        orig_format = str(parsed.header["orig_format"])
        if (
            width <= 0
            or height <= 0
            or channels not in (1, 3)
            or (width * height) > cfg.max_image_pixels
            or len(recovered_pixels) != (width * height * channels)
        ):
            raise PixelCipherError(
                message="The file is not a valid PixelCipher package.",
                status_code=422,
                code="dimension_mismatch",
            )
        recovered_png = pixels_to_png_bytes(recovered_pixels, width, height, channels)
        stages[3].status = "done"
        stages[3].duration_ms = round((time.perf_counter() - t3) * 1000.0, 3)
        stages[3].detail = f"Rebuilt {width}x{height}x{channels} lossless PNG"
    except PixelCipherError as exc:
        stages[3].status = "failed"
        stages[3].duration_ms = round((time.perf_counter() - t3) * 1000.0, 3)
        stages[3].detail = "Image reconstruction failed"
        return None, stages, exc

    # Stage 5: compare_hash
    t4 = time.perf_counter()
    sha256_recovered = hashlib.sha256(recovered_pixels).hexdigest()
    sha256_plain = str(parsed.header["sha256_plain"])
    hash_match = hmac.compare_digest(sha256_recovered, sha256_plain)
    stages[4].status = "done" if hash_match else "failed"
    stages[4].duration_ms = round((time.perf_counter() - t4) * 1000.0, 3)
    stages[4].detail = "SHA-256 matches authenticated header" if hash_match else "SHA-256 mismatch"

    total_ms = sum(s.duration_ms for s in stages)
    outcome = DecryptionOutcome(
        recovered_pixel_bytes=recovered_pixels,
        recovered_png_bytes=recovered_png,
        width=width,
        height=height,
        channels=channels,
        orig_format=orig_format,
        key_fingerprint=key_fingerprint,
        key_source=key_source,
        kdf_iterations=kdf_iters if kdf_iters > 0 else None,
        nonce_b64=base64.b64encode(parsed.nonce).decode("ascii"),
        tag_hex=parsed.tag.hex(),
        sha256_plain=sha256_plain,
        sha256_recovered=sha256_recovered,
        sha256_cipher=hashlib.sha256(parsed.ciphertext).hexdigest(),
        hash_match=hash_match,
        authenticated=True,
        duration_ms=round(total_ms, 3),
        stages=stages,
    )
    return outcome, stages, None
