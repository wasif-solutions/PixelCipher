"""Tamper and failure scenario demonstration service (FR-6)."""

import base64
import json
import struct
from typing import Literal
import uuid

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.schemas.crypto import TamperCaseOutcome, TamperTestResponseData
from pixelcipher.services.crypto_service import PXC_MAGIC, decrypt_pxc_package, parse_pxc_package

TamperTarget = Literal["ciphertext", "tag", "nonce", "header", "key"]
VALID_TAMPER_TARGETS = ("ciphertext", "tag", "nonce", "header", "key")


def _flip_bytes_in_slice(buf: bytearray, start: int, length: int, flip_count: int) -> None:
    """Flip `flip_count` bytes inside buf[start:start+length] using XOR 0x01."""
    count = max(1, min(flip_count, length))
    for i in range(count):
        buf[start + i] ^= 0x01


def _tamper_package_copy(
    original_bytes: bytes,
    target: TamperTarget,
    flip_bytes: int,
    key_value: str | None,
    password: str | None,
) -> tuple[bytes, str | None, str | None, str]:
    """Create a tampered in-memory copy without modifying original_bytes (FR-6.4)."""
    parsed = parse_pxc_package(original_bytes)
    header_len = len(parsed.header_bytes)
    header_end = 8 + header_len
    nonce_start = header_end
    cipher_start = nonce_start + 12
    tag_start = len(original_bytes) - 16

    copy_buf = bytearray(original_bytes)
    tamper_key = key_value
    tamper_pw = password

    if target == "ciphertext":
        _flip_bytes_in_slice(copy_buf, cipher_start, len(parsed.ciphertext), flip_bytes)
        desc = f"Flipped {min(flip_bytes, len(parsed.ciphertext))} byte(s) in ciphertext"
    elif target == "tag":
        _flip_bytes_in_slice(copy_buf, tag_start, 16, flip_bytes)
        desc = f"Flipped {min(flip_bytes, 16)} byte(s) in 16-byte GCM authentication tag"
    elif target == "nonce":
        _flip_bytes_in_slice(copy_buf, nonce_start, 12, flip_bytes)
        desc = f"Flipped {min(flip_bytes, 12)} byte(s) in 12-byte GCM nonce"
    elif target == "header":
        # Modify header width (same structure, valid JSON) while keeping original tag to test AAD authentication
        tampered_header = dict(parsed.header)
        tampered_header["width"] = int(tampered_header["width"]) + 1
        tampered_header_bytes = json.dumps(
            tampered_header, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        new_len_bytes = struct.pack(">I", len(tampered_header_bytes))
        copy_buf = bytearray(
            PXC_MAGIC + new_len_bytes + tampered_header_bytes + original_bytes[header_end:]
        )
        desc = "Modified authenticated header field (width incremented by 1)"
    elif target == "key":
        if password is not None and password != "":
            tamper_pw = password + "_tampered"
        elif key_value:
            raw = key_value.strip()
            if len(raw) == 64:
                # Flip last hex nibble
                last_char = "0" if raw[-1].lower() != "0" else "1"
                tamper_key = raw[:-1] + last_char
            else:
                tamper_key = raw[:-1] + ("A" if raw[-1] != "A" else "B")
        desc = "Substituted an incorrect key/password"
    else:
        raise PixelCipherError(
            message="Please select a valid modification target.",
            status_code=422,
            code="invalid_tamper_target",
        )

    return bytes(copy_buf), tamper_key, tamper_pw, desc


def run_tamper_demonstration(
    operation_id: uuid.UUID,
    package_bytes: bytes,
    target: str,
    flip_bytes: int = 1,
    key_value: str | None = None,
    password: str | None = None,
    settings: Settings | None = None,
) -> TamperTestResponseData:
    """Execute unmodified reference decryption and tampered decryption side by side (FR-6)."""
    cfg = settings or get_settings()
    clean_target = (target or "").strip().lower()
    if clean_target not in VALID_TAMPER_TARGETS:
        raise PixelCipherError(
            message="Please select a valid modification target.",
            status_code=422,
            code="invalid_tamper_target",
        )

    if flip_bytes < 1 or flip_bytes > 32:
        raise PixelCipherError(
            message="Flip byte count must be between 1 and 32.",
            status_code=422,
            code="invalid_flip_count",
        )

    # 1. Run unmodified reference copy
    ref_outcome, ref_stages, ref_err = decrypt_pxc_package(
        package_bytes=bytes(package_bytes),
        key_value=key_value,
        password=password,
        settings=cfg,
    )
    if ref_err is not None or ref_outcome is None:
        ref_case = TamperCaseOutcome(
            label="Unmodified Package (Reference)",
            accepted=False,
            authenticated=False,
            hash_match=False,
            status_code=ref_err.status_code if ref_err else 400,
            message=ref_err.message if ref_err else "Reference decryption failed.",
            failure_reason=ref_err.code if ref_err else "reference_failed",
            duration_ms=round(sum(s.duration_ms for s in ref_stages), 3),
            plaintext_released=False,
            recovered_png_data_url=None,
            stages=ref_stages,
        )
    else:
        png_b64 = base64.b64encode(ref_outcome.recovered_png_bytes).decode("ascii")
        ref_case = TamperCaseOutcome(
            label="Unmodified Package (Reference)",
            accepted=True,
            authenticated=ref_outcome.authenticated,
            hash_match=ref_outcome.hash_match,
            status_code=200,
            message="Authenticated decryption succeeded and SHA-256 hash matched.",
            failure_reason=None,
            duration_ms=ref_outcome.duration_ms,
            plaintext_released=True,
            recovered_png_data_url=f"data:image/png;base64,{png_b64}",
            stages=ref_stages,
        )

    # 2. Tamper an isolated copy and attempt decryption
    tampered_bytes, t_key, t_pw, desc = _tamper_package_copy(
        original_bytes=package_bytes,
        target=clean_target,  # type: ignore[arg-type]
        flip_bytes=flip_bytes,
        key_value=key_value,
        password=password,
    )
    t_outcome, t_stages, t_err = decrypt_pxc_package(
        package_bytes=tampered_bytes,
        key_value=t_key,
        password=t_pw,
        settings=cfg,
    )
    if t_err is not None or t_outcome is None:
        tampered_case = TamperCaseOutcome(
            label=f"Tampered Case ({desc})",
            accepted=False,
            authenticated=False,
            hash_match=False,
            status_code=t_err.status_code if t_err else 400,
            message=t_err.message if t_err else "Authentication failed. The data was modified or the key is incorrect.",
            failure_reason=t_err.code if t_err else "authentication_failed",
            duration_ms=round(sum(s.duration_ms for s in t_stages), 3),
            plaintext_released=False,
            recovered_png_data_url=None,
            stages=t_stages,
        )
    else:
        tampered_case = TamperCaseOutcome(
            label=f"Tampered Case ({desc})",
            accepted=True,
            authenticated=True,
            hash_match=t_outcome.hash_match,
            status_code=200,
            message="Decryption succeeded unexpectedly.",
            failure_reason=None,
            duration_ms=t_outcome.duration_ms,
            plaintext_released=True,
            recovered_png_data_url=None,
            stages=t_stages,
        )

    return TamperTestResponseData(
        operation_id=operation_id,
        target=clean_target,  # type: ignore[arg-type]
        flip_bytes=flip_bytes,
        original_untouched=True,
        unmodified_reference=ref_case,
        tampered_case=tampered_case,
    )
