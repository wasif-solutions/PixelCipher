"""256-bit AES key generation, validation, PBKDF2 derivation, and fingerprinting (FR-2)."""

import base64
from dataclasses import dataclass
import hashlib
import re
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError

AES_256_KEY_BYTES = 32
_HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_CHARS_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class ResolvedKey:
    """Resolved 256-bit key and non-secret key metadata for an operation."""

    key_bytes: bytes
    key_source: str  # "generated" | "supplied" | "password"
    fingerprint: str
    kdf_name: str
    kdf_iterations: int
    salt_b64: str


def compute_key_fingerprint(key_bytes: bytes) -> str:
    """Compute first 8 hexadecimal characters of SHA-256 of the key."""
    return hashlib.sha256(key_bytes).hexdigest()[:8]


def mask_key_hex(key_hex: str) -> str:
    """Return a masked representation showing only first 4 and last 4 chars."""
    if len(key_hex) <= 8:
        return "*" * len(key_hex)
    return f"{key_hex[:4]}{'*' * (len(key_hex) - 8)}{key_hex[-4:]}"


def generate_256_bit_key() -> tuple[bytes, str, str, str]:
    """Generate a CSPRNG 256-bit key and return (raw_bytes, hex_str, b64_str, fingerprint)."""
    try:
        key_bytes = secrets.token_bytes(AES_256_KEY_BYTES)
    except Exception as exc:
        raise PixelCipherError(
            message="Key generation failed. Please try again.",
            status_code=500,
            code="key_generation_failed",
        ) from exc

    key_hex = key_bytes.hex()
    key_b64 = base64.b64encode(key_bytes).decode("ascii")
    fingerprint = compute_key_fingerprint(key_bytes)
    return key_bytes, key_hex, key_b64, fingerprint


def parse_supplied_256_bit_key(key_value: str) -> bytes:
    """Parse and validate a 256-bit key supplied as 64 hex chars or Base64 encoding 32 bytes."""
    raw = (key_value or "").strip()
    if not raw:
        raise PixelCipherError(
            message="Key must be a 256-bit key: 64 hexadecimal characters or valid Base64 encoding 32 bytes.",
            status_code=422,
            code="invalid_key",
        )

    if _HEX_KEY_RE.match(raw):
        return bytes.fromhex(raw)

    # Reject hex strings of wrong length (e.g., 128-bit = 32 hex chars, 192-bit = 48 hex chars)
    if _HEX_CHARS_ONLY_RE.match(raw) and len(raw) in (32, 48):
        raise PixelCipherError(
            message="Key must be a 256-bit key: 64 hexadecimal characters or valid Base64 encoding 32 bytes.",
            status_code=422,
            code="invalid_key_size",
        )

    try:
        decoded = base64.b64decode(raw.encode("ascii"), validate=True)
    except Exception as exc:
        raise PixelCipherError(
            message="Key must be a 256-bit key: 64 hexadecimal characters or valid Base64 encoding 32 bytes.",
            status_code=422,
            code="invalid_key_format",
        ) from exc

    if len(decoded) != AES_256_KEY_BYTES:
        raise PixelCipherError(
            message="Key must be a 256-bit key: 64 hexadecimal characters or valid Base64 encoding 32 bytes.",
            status_code=422,
            code="invalid_key_size",
        )
    return decoded


def derive_key_from_password(
    password: str,
    salt: bytes | None = None,
    iterations: int | None = None,
    enforce_min_length: bool = True,
    settings: Settings | None = None,
) -> tuple[bytes, bytes, int]:
    """Derive a 256-bit key using PBKDF2-HMAC-SHA256 with >= 600,000 iterations and random 16-byte salt."""
    cfg = settings or get_settings()
    if enforce_min_length and len(password) < 10:
        raise PixelCipherError(
            message="Password must be at least 10 characters long.",
            status_code=422,
            code="weak_password",
        )

    iters = iterations if iterations is not None else cfg.pbkdf2_iterations
    if iters < 600_000:
        raise PixelCipherError(
            message="PBKDF2 iteration count must be at least 600,000.",
            status_code=422,
            code="invalid_kdf_iterations",
        )

    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_256_KEY_BYTES,
        salt=salt_bytes,
        iterations=iters,
    )
    derived = kdf.derive(password.encode("utf-8"))
    return derived, salt_bytes, iters


def resolve_encryption_key(
    key_option: str,
    key_value: str | None = None,
    password: str | None = None,
    settings: Settings | None = None,
) -> tuple[ResolvedKey, str | None, str | None]:
    """Resolve key material for encryption based on key_option ('generated' | 'supplied' | 'password').

    Returns (ResolvedKey, one_time_key_hex, one_time_key_b64).
    One-time plaintext key strings are only populated when key_option == 'generated'.
    """
    option = (key_option or "").strip().lower()
    if option == "generated":
        key_bytes, key_hex, key_b64, fp = generate_256_bit_key()
        return (
            ResolvedKey(
                key_bytes=key_bytes,
                key_source="generated",
                fingerprint=fp,
                kdf_name="none",
                kdf_iterations=0,
                salt_b64="",
            ),
            key_hex,
            key_b64,
        )

    if option == "supplied":
        if not key_value:
            raise PixelCipherError(
                message="Please select an image and a key option.",
                status_code=400,
                code="missing_key",
            )
        key_bytes = parse_supplied_256_bit_key(key_value)
        return (
            ResolvedKey(
                key_bytes=key_bytes,
                key_source="supplied",
                fingerprint=compute_key_fingerprint(key_bytes),
                kdf_name="none",
                kdf_iterations=0,
                salt_b64="",
            ),
            None,
            None,
        )

    if option == "password":
        if password is None or password == "":
            raise PixelCipherError(
                message="Password must be at least 10 characters long.",
                status_code=422,
                code="weak_password",
            )
        key_bytes, salt_bytes, iters = derive_key_from_password(
            password=password, enforce_min_length=True, settings=settings
        )
        return (
            ResolvedKey(
                key_bytes=key_bytes,
                key_source="password",
                fingerprint=compute_key_fingerprint(key_bytes),
                kdf_name="PBKDF2-HMAC-SHA256",
                kdf_iterations=iters,
                salt_b64=base64.b64encode(salt_bytes).decode("ascii"),
            ),
            None,
            None,
        )

    raise PixelCipherError(
        message="Please select an image and a key option.",
        status_code=400,
        code="invalid_key_option",
    )
