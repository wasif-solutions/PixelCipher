"""Image upload validation, sanitization, decoding, and synthetic sample generation (FR-1)."""

from dataclasses import dataclass
import io
from pathlib import Path
import re
from typing import Dict, Tuple
import warnings

import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError

ALLOWED_EXTENSIONS: Dict[str, str] = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".bmp": "BMP",
}

ALLOWED_MIME_TYPES: Dict[str, str] = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/jpg": "JPEG",
    "image/bmp": "BMP",
    "image/x-ms-bmp": "BMP",
    "image/x-windows-bmp": "BMP",
}

SAMPLE_NAMES = ("gradient", "checkerboard", "pattern")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class ValidatedImage:
    """In-memory validated image buffer and non-secret metadata."""

    filename: str
    orig_format: str
    content_type: str
    input_size_bytes: int
    width: int
    height: int
    channels: int
    pixel_array: np.ndarray  # uint8 array of shape (H, W, C)
    pixel_bytes: bytes
    preview_png_bytes: bytes


def sanitize_filename(raw_name: str | None) -> str:
    """Strip directory paths and unsafe characters from an uploaded filename."""
    base = Path(raw_name or "upload.png").name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned[:120] or "image.png"


def _detect_magic_format(data: bytes) -> str | None:
    """Identify image format solely from magic-byte signatures."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 2 and data[:2] == b"BM":
        return "BMP"
    return None


def _encode_png(pixel_array: np.ndarray) -> bytes:
    """Encode an 8-bit (H, W, C) pixel array as lossless PNG bytes."""
    height, width, channels = pixel_array.shape
    if channels == 1:
        mode = "L"
        img = Image.fromarray(pixel_array[:, :, 0], mode=mode)
    elif channels == 3:
        mode = "RGB"
        img = Image.fromarray(pixel_array, mode=mode)
    else:
        raise PixelCipherError(
            message="The file is not a valid image.",
            status_code=422,
            code="invalid_image",
        )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def pixels_to_png_bytes(pixel_bytes: bytes, width: int, height: int, channels: int) -> bytes:
    """Render raw pixel or ciphertext bytes onto a W x H x C grid as a PNG."""
    expected_len = width * height * channels
    if len(pixel_bytes) != expected_len:
        raise PixelCipherError(
            message="The file is not a valid PixelCipher package.",
            status_code=422,
            code="invalid_package",
        )
    arr = np.frombuffer(pixel_bytes, dtype=np.uint8).reshape((height, width, channels))
    return _encode_png(arr)


def validate_and_decode_image(
    raw_bytes: bytes,
    filename: str | None,
    content_type: str | None,
    settings: Settings | None = None,
) -> ValidatedImage:
    """Validate file size, extension, MIME type, magic bytes, pixel limits, and decode to 8-bit buffer."""
    cfg = settings or get_settings()
    safe_name = sanitize_filename(filename)

    if len(raw_bytes) == 0:
        raise PixelCipherError(
            message="The file is not a valid image.",
            status_code=422,
            code="corrupt_image",
        )

    if len(raw_bytes) > cfg.max_upload_bytes:
        raise PixelCipherError(
            message="The file exceeds the 10 MB limit.",
            status_code=413,
            code="file_too_large",
        )

    ext = Path(safe_name).suffix.lower()
    declared_ext_fmt = ALLOWED_EXTENSIONS.get(ext)
    if declared_ext_fmt is None:
        raise PixelCipherError(
            message="Unsupported file type. Please upload a PNG, JPEG or BMP image.",
            status_code=415,
            code="unsupported_media_type",
        )

    mime = (content_type or "").split(";")[0].strip().lower()
    if mime:
        declared_mime_fmt = ALLOWED_MIME_TYPES.get(mime)
        if declared_mime_fmt is None:
            raise PixelCipherError(
                message="Unsupported file type. Please upload a PNG, JPEG or BMP image.",
                status_code=415,
                code="unsupported_media_type",
            )
        if declared_mime_fmt != declared_ext_fmt:
            raise PixelCipherError(
                message="The file is not a valid image.",
                status_code=422,
                code="mime_extension_mismatch",
            )

    magic_fmt = _detect_magic_format(raw_bytes)
    if magic_fmt is None or magic_fmt != declared_ext_fmt:
        raise PixelCipherError(
            message="The file is not a valid image.",
            status_code=422,
            code="magic_byte_mismatch",
        )

    # Check dimensions before full decoding to prevent decompression bombs
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            Image.MAX_IMAGE_PIXELS = cfg.max_image_pixels
            with Image.open(io.BytesIO(raw_bytes)) as img:
                width, height = img.size
                if width <= 0 or height <= 0 or (width * height) > cfg.max_image_pixels:
                    raise PixelCipherError(
                        message="Image dimensions exceed the supported limit.",
                        status_code=422,
                        code="too_many_pixels",
                    )
                if img.format != magic_fmt:
                    raise PixelCipherError(
                        message="The file is not a valid image.",
                        status_code=422,
                        code="format_mismatch",
                    )
                img.load()
                img = ImageOps.exif_transpose(img)
                if img.mode == "L":
                    arr = np.asarray(img, dtype=np.uint8)[:, :, np.newaxis]
                    channels = 1
                elif img.mode == "RGB":
                    arr = np.asarray(img, dtype=np.uint8)
                    channels = 3
                else:
                    rgb_img = img.convert("RGB")
                    arr = np.asarray(rgb_img, dtype=np.uint8)
                    channels = 3
    except PixelCipherError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise PixelCipherError(
            message="Image dimensions exceed the supported limit.",
            status_code=422,
            code="too_many_pixels",
        ) from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise PixelCipherError(
            message="The file is not a valid image.",
            status_code=422,
            code="corrupt_image",
        ) from exc

    contiguous = np.ascontiguousarray(arr, dtype=np.uint8)
    preview_png = _encode_png(contiguous)

    return ValidatedImage(
        filename=safe_name,
        orig_format=magic_fmt,
        content_type=f"image/{magic_fmt.lower()}",
        input_size_bytes=len(raw_bytes),
        width=int(contiguous.shape[1]),
        height=int(contiguous.shape[0]),
        channels=channels,
        pixel_array=contiguous,
        pixel_bytes=contiguous.tobytes(),
        preview_png_bytes=preview_png,
    )


def generate_synthetic_sample(name: str, size: int = 512) -> Tuple[str, bytes]:
    """Generate a deterministic synthetic PNG sample image (gradient, checkerboard, or pattern)."""
    clean = name.strip().lower()
    if clean not in SAMPLE_NAMES:
        raise PixelCipherError(
            message=f"Unknown sample image '{name}'. Choose from: {', '.join(SAMPLE_NAMES)}.",
            status_code=404,
            code="sample_not_found",
        )

    y, x = np.mgrid[0:size, 0:size]
    if clean == "gradient":
        r = ((x / max(size - 1, 1)) * 255).astype(np.uint8)
        g = ((y / max(size - 1, 1)) * 255).astype(np.uint8)
        b = (((x + y) / max(2 * (size - 1), 1)) * 255).astype(np.uint8)
        arr = np.stack([r, g, b], axis=-1)
    elif clean == "checkerboard":
        block = max(size // 16, 1)
        tiles = ((x // block) + (y // block)) % 2
        base_r = np.where(tiles == 0, 24, 232).astype(np.uint8)
        base_g = np.where(tiles == 0, 38, 240).astype(np.uint8)
        base_b = np.where(tiles == 0, 62, 248).astype(np.uint8)
        # Add subtle smooth tint so adjacent blocks retain realistic tonal transitions
        tint = ((x / max(size - 1, 1)) * 20).astype(np.uint8)
        arr = np.stack(
            [
                np.clip(base_r.astype(np.int16) + tint, 0, 255).astype(np.uint8),
                base_g,
                np.clip(base_b.astype(np.int16) - tint, 0, 255).astype(np.uint8),
            ],
            axis=-1,
        )
    else:  # pattern: smooth concentric rings + diagonal wave (high natural correlation)
        cx, cy = size / 2.0, size / 2.0
        dist = np.sqrt((x - cx) ** 2 + (y - cy) ** 2)
        r = ((np.sin(dist / 14.0) * 0.5 + 0.5) * 255).astype(np.uint8)
        g = ((np.cos((x - y) / 24.0) * 0.5 + 0.5) * 255).astype(np.uint8)
        b = ((np.sin((x + y) / 32.0) * 0.5 + 0.5) * 255).astype(np.uint8)
        arr = np.stack([r, g, b], axis=-1)

    png_bytes = _encode_png(arr)
    return f"{clean}.png", png_bytes
