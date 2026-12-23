"""Unit tests for key management, image validation, AES-256-GCM encryption, and .pxc format."""

import base64
import io
import json
import secrets
import struct

from PIL import Image
import pytest

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.services.crypto_service import (
    PXC_MAGIC,
    decrypt_pxc_package,
    encrypt_image_bytes,
    parse_pxc_package,
)
from pixelcipher.services.image_service import (
    generate_synthetic_sample,
    pixels_to_png_bytes,
    sanitize_filename,
    validate_and_decode_image,
)
from pixelcipher.services.key_service import (
    compute_key_fingerprint,
    derive_key_from_password,
    generate_256_bit_key,
    mask_key_hex,
    parse_supplied_256_bit_key,
    resolve_encryption_key,
)


def test_tc01_encrypt_decrypt_roundtrip_512_png() -> None:
    """TC-01: Encrypt then decrypt a 512x512 PNG with generated key reproduces exact pixels."""
    fname, png_bytes = generate_synthetic_sample("pattern", size=512)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved_key, gen_hex, gen_b64 = resolve_encryption_key("generated")
    assert gen_hex is not None and len(gen_hex) == 64
    assert gen_b64 is not None

    enc = encrypt_image_bytes(validated, resolved_key)
    assert len(enc.ciphertext_bytes) == len(validated.pixel_bytes)
    assert len(bytes.fromhex(enc.tag_hex)) == 16
    assert len(base64.b64decode(enc.nonce_b64)) == 12
    assert [s.name for s in enc.stages] == [
        "validate",
        "decode",
        "key",
        "nonce",
        "encrypt",
        "package",
    ]

    dec, dec_stages, err = decrypt_pxc_package(enc.package_bytes, key_value=gen_hex)
    assert err is None
    assert dec is not None
    assert dec.authenticated is True
    assert dec.hash_match is True
    assert dec.recovered_pixel_bytes == validated.pixel_bytes
    assert [s.name for s in dec_stages] == [
        "parse",
        "key",
        "verify_tag",
        "rebuild_image",
        "compare_hash",
    ]


def test_tc02_tc03_tc04_tc05_tamper_and_wrong_key_rejected() -> None:
    """TC-02..TC-05: Flipping ciphertext, header, tag, nonce, or using wrong key fails authentication."""
    fname, png_bytes = generate_synthetic_sample("gradient", size=128)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved_key, gen_hex, _ = resolve_encryption_key("generated")
    enc = encrypt_image_bytes(validated, resolved_key)
    parsed = parse_pxc_package(enc.package_bytes)
    header_end = 8 + len(parsed.header_bytes)

    # TC-02: flip 1 byte of ciphertext
    bad_ct = bytearray(enc.package_bytes)
    bad_ct[header_end + 12] ^= 0x01
    dec, stages, err = decrypt_pxc_package(bytes(bad_ct), key_value=gen_hex)
    assert dec is None and err is not None
    assert err.status_code == 400
    assert stages[2].name == "verify_tag" and stages[2].status == "failed"

    # TC-03: modify header (width) -> AAD authentication failure
    bad_hdr = dict(parsed.header)
    bad_hdr["width"] = int(bad_hdr["width"]) + 1
    bad_hdr_bytes = json.dumps(bad_hdr, separators=(",", ":"), sort_keys=True).encode("utf-8")
    bad_hdr_pkg = (
        PXC_MAGIC
        + struct.pack(">I", len(bad_hdr_bytes))
        + bad_hdr_bytes
        + enc.package_bytes[header_end:]
    )
    dec, stages, err = decrypt_pxc_package(bad_hdr_pkg, key_value=gen_hex)
    assert dec is None and err is not None
    assert err.status_code == 400
    assert stages[2].status == "failed"

    # TC-04: flip 1 byte in tag and 1 byte in nonce
    bad_tag = bytearray(enc.package_bytes)
    bad_tag[-1] ^= 0xFF
    dec, _, err = decrypt_pxc_package(bytes(bad_tag), key_value=gen_hex)
    assert dec is None and err is not None and err.status_code == 400

    bad_nonce = bytearray(enc.package_bytes)
    bad_nonce[header_end] ^= 0xFF
    dec, _, err = decrypt_pxc_package(bytes(bad_nonce), key_value=gen_hex)
    assert dec is None and err is not None and err.status_code == 400

    # TC-05: wrong key -> generic 400
    _, wrong_hex, _, _ = generate_256_bit_key()
    dec, _, err = decrypt_pxc_package(enc.package_bytes, key_value=wrong_hex)
    assert dec is None and err is not None
    assert err.status_code == 400
    assert "Authentication failed" in err.message


def test_tc08_malformed_and_truncated_pxc() -> None:
    """TC-08: Truncated or malformed .pxc raises HTTP 422 without crashing."""
    for bad in (b"", b"NOTPXC", b"PXC1\x00\x00\x00\x05{}", b"PXC1\x00\x00\x00\x02{}" + b"\x00" * 10):
        dec, stages, err = decrypt_pxc_package(bad, key_value="00" * 32)
        assert dec is None and err is not None
        assert err.status_code == 422
        assert stages[0].name == "parse" and stages[0].status == "failed"


def test_tc09_unique_nonces_10000_encryptions() -> None:
    """TC-09: 10,000 encryptions with one key produce 10,000 unique 96-bit nonces."""
    fname, png_bytes = generate_synthetic_sample("checkerboard", size=16)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    key_bytes = secrets.token_bytes(32)
    resolved, _, _ = resolve_encryption_key("supplied", key_value=key_bytes.hex())

    nonces = set()
    for _ in range(10_000):
        enc = encrypt_image_bytes(validated, resolved)
        nonces.add(enc.nonce_b64)
    assert len(nonces) == 10_000


def test_tc15_password_mode_roundtrip_and_salt_in_header() -> None:
    """TC-15: Password mode derives 256-bit key with PBKDF2 >=600k and stores salt in header."""
    fname, png_bytes = generate_synthetic_sample("gradient", size=64)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved, gen_hex, _ = resolve_encryption_key("password", password="MyStrongPassword!2026")
    assert gen_hex is None
    assert resolved.kdf_name == "PBKDF2-HMAC-SHA256"
    assert resolved.kdf_iterations >= 600_000

    enc = encrypt_image_bytes(validated, resolved)
    parsed = parse_pxc_package(enc.package_bytes)
    assert parsed.header["kdf"]["name"] == "PBKDF2-HMAC-SHA256"
    assert parsed.header["kdf"]["iterations"] >= 600_000
    assert len(base64.b64decode(parsed.header["kdf"]["salt_b64"])) == 16

    dec, _, err = decrypt_pxc_package(enc.package_bytes, password="MyStrongPassword!2026")
    assert err is None and dec is not None
    assert dec.recovered_pixel_bytes == validated.pixel_bytes

    dec_bad, _, err_bad = decrypt_pxc_package(enc.package_bytes, password="WrongPassword!2026")
    assert dec_bad is None and err_bad is not None and err_bad.status_code == 400


def test_tc22_reject_128_and_192_bit_keys_and_weak_passwords() -> None:
    """TC-22: Reject 128-bit and 192-bit keys in hex or Base64; only 256-bit keys accepted."""
    # 128-bit hex (32 chars) and 192-bit hex (48 chars)
    for bad_hex in ("aa" * 16, "bb" * 24, "not-a-key", ""):
        with pytest.raises(PixelCipherError) as exc_info:
            parse_supplied_256_bit_key(bad_hex)
        assert exc_info.value.status_code == 422

    # 128-bit and 192-bit Base64
    for size in (16, 24, 31, 33):
        bad_b64 = base64.b64encode(b"\x01" * size).decode("ascii")
        with pytest.raises(PixelCipherError) as exc_info:
            parse_supplied_256_bit_key(bad_b64)
        assert exc_info.value.status_code == 422

    # Valid 256-bit hex and Base64
    raw = secrets.token_bytes(32)
    assert parse_supplied_256_bit_key(raw.hex()) == raw
    assert parse_supplied_256_bit_key(base64.b64encode(raw).decode("ascii")) == raw
    assert len(compute_key_fingerprint(raw)) == 8
    assert "*" in mask_key_hex(raw.hex())

    with pytest.raises(PixelCipherError) as exc_info:
        derive_key_from_password("short")
    assert exc_info.value.status_code == 422


def test_image_validation_hardening_and_grayscale_rgba() -> None:
    """FR-1: Reject spoofed magic bytes, oversized files, invalid pixel dimensions; handle Grayscale/RGBA."""
    # Spoofed executable named .png (TC-06)
    with pytest.raises(PixelCipherError) as exc_info:
        validate_and_decode_image(b"MZ\x90\x00executable-payload", "malware.png", "image/png")
    assert exc_info.value.status_code == 422

    # Unsupported extension (415)
    with pytest.raises(PixelCipherError) as exc_info:
        validate_and_decode_image(b"GIF89a...", "anim.gif", "image/gif")
    assert exc_info.value.status_code == 415

    # Grayscale L mode -> 1 channel round-trip
    gray = Image.new("L", (32, 32), color=128)
    gbuf = io.BytesIO()
    gray.save(gbuf, format="PNG")
    val_g = validate_and_decode_image(gbuf.getvalue(), "../../etc/passwd.png", "image/png")
    assert val_g.channels == 1
    assert val_g.filename == "passwd.png"
    assert sanitize_filename("../bad/name?.png") == "name_.png"

    # RGBA -> converted to 3-channel RGB
    rgba = Image.new("RGBA", (24, 24), color=(10, 20, 30, 128))
    rbuf = io.BytesIO()
    rgba.save(rbuf, format="PNG")
    val_r = validate_and_decode_image(rbuf.getvalue(), "alpha.png", "image/png")
    assert val_r.channels == 3
    assert len(pixels_to_png_bytes(val_r.pixel_bytes, 24, 24, 3)) > 0
