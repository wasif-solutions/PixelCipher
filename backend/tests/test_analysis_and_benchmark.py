"""Unit tests for statistical analysis (FR-5, Appendix E) and benchmarking (FR-7)."""

import uuid

import pytest

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.services.analysis_service import (
    STATISTICAL_DISCLAIMER,
    analyze_image_buffers,
)
from pixelcipher.services.benchmark_service import run_benchmark
from pixelcipher.services.crypto_service import encrypt_image_bytes
from pixelcipher.services.image_service import generate_synthetic_sample, validate_and_decode_image
from pixelcipher.services.key_service import resolve_encryption_key


def test_tc10_tc11_tc12_tc13_statistical_analysis_512() -> None:
    """TC-10..TC-13: Verify entropy >= 7.99, |r| <= 0.05, chi-square consistency, and ECB leakage."""
    fname, png_bytes = generate_synthetic_sample("gradient", size=512)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved_key, _, _ = resolve_encryption_key("generated")
    enc = encrypt_image_bytes(validated, resolved_key)

    res = analyze_image_buffers(
        operation_id=uuid.uuid4(),
        original_arr=validated.pixel_array,
        gcm_cipher_bytes=enc.ciphertext_bytes,
        ecb_cipher_bytes=enc.ecb_ciphertext_bytes,
        sample_pairs=5000,
        seed=42,
    )

    # TC-10: Per-channel entropy >= 7.99 bits for 512x512 GCM ciphertext
    for ch, h_val in res.gcm.entropy_per_channel.items():
        assert h_val >= 7.99, f"Channel {ch} entropy {h_val} < 7.99"
    assert res.gcm.entropy_overall >= 7.99

    # TC-11: Correlation |r| <= 0.05 for GCM in all directions; original > 0.8
    assert abs(res.gcm.correlation.horizontal) <= 0.05
    assert abs(res.gcm.correlation.vertical) <= 0.05
    assert abs(res.gcm.correlation.diagonal) <= 0.05
    assert res.original.correlation.horizontal > 0.8
    assert res.original.correlation.vertical > 0.8
    assert res.original.correlation.diagonal > 0.8

    # TC-13: Chi-square consistent with uniform at alpha = 0.05 (usually <= 293.25)
    assert res.gcm.chi_square.degrees_of_freedom == 255
    assert res.gcm.chi_square.critical_value_0_05 == 293.25
    assert res.gcm.chi_square.consistent_with_uniform is True
    assert res.gcm.chi_square.p_value >= 0.05

    # FR-5.5, FR-5.6, FR-5.7
    assert STATISTICAL_DISCLAIMER in res.disclaimer
    assert len(res.comparison_table) == 3
    assert res.gcm.assessment == "consistent with random data"
    assert res.original.assessment == "inconsistent with random data"


def test_tc12_ecb_pattern_leakage_on_structured_image() -> None:
    """TC-12: ECB baseline leaks spatial correlation on a structured checkerboard image."""
    fname, png_bytes = generate_synthetic_sample("checkerboard", size=512)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved_key, _, _ = resolve_encryption_key("generated")
    enc = encrypt_image_bytes(validated, resolved_key)

    res = analyze_image_buffers(
        operation_id=uuid.uuid4(),
        original_arr=validated.pixel_array,
        gcm_cipher_bytes=enc.ciphertext_bytes,
        ecb_cipher_bytes=enc.ecb_ciphertext_bytes,
        sample_pairs=5000,
        seed=7,
    )

    # Identical 16-byte blocks in vertical rows cause high vertical correlation in ECB
    assert abs(res.ecb.correlation.vertical) > abs(res.gcm.correlation.vertical)
    assert res.ecb.assessment == "inconsistent with random data"


def test_analysis_validation_errors() -> None:
    """FR-5: Reject invalid sample sizes and images too small for requested sample count."""
    fname, png_bytes = generate_synthetic_sample("gradient", size=16)
    validated = validate_and_decode_image(png_bytes, fname, "image/png")
    resolved_key, _, _ = resolve_encryption_key("generated")
    enc = encrypt_image_bytes(validated, resolved_key)

    with pytest.raises(PixelCipherError) as exc_info:
        analyze_image_buffers(
            uuid.uuid4(), validated.pixel_array, enc.ciphertext_bytes, enc.ecb_ciphertext_bytes, sample_pairs=2
        )
    assert exc_info.value.status_code == 422

    with pytest.raises(PixelCipherError) as exc_info:
        analyze_image_buffers(
            uuid.uuid4(), validated.pixel_array, enc.ciphertext_bytes, enc.ecb_ciphertext_bytes, sample_pairs=5000
        )
    assert exc_info.value.status_code == 422


def test_tc14_benchmark_four_sizes() -> None:
    """TC-14: Benchmark returns timing (mean/SD) and throughput for four selectable sizes."""
    res = run_benchmark(uuid.uuid4(), sizes=[256, 512, 1024, 2048], repetitions=2)
    assert [r.size for r in res.results] == [256, 512, 1024, 2048]
    for row in res.results:
        assert row.encrypt_mean_ms > 0
        assert row.decrypt_mean_ms > 0
        assert row.encrypt_throughput_mb_s > 0
        assert row.decrypt_throughput_mb_s > 0
    # 2048x2048 takes noticeably longer than 256x256
    assert res.results[-1].encrypt_mean_ms > res.results[0].encrypt_mean_ms

    with pytest.raises(PixelCipherError) as exc_info:
        run_benchmark(uuid.uuid4(), sizes=[999], repetitions=2)
    assert exc_info.value.status_code == 422
