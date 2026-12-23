"""AES-256-GCM encryption and decryption performance benchmarking service (FR-7)."""

import secrets
import statistics
import time
from typing import List
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import numpy as np

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.schemas.analysis import BenchmarkResponseData, BenchmarkSizeResult

ALLOWED_BENCHMARK_SIZES = (256, 512, 1024, 2048)
MIN_REPETITIONS = 1
MAX_REPETITIONS = 20


def run_benchmark(
    operation_id: uuid.UUID,
    sizes: List[int],
    repetitions: int,
) -> BenchmarkResponseData:
    """Measure AES-256-GCM encryption and decryption timing and throughput across synthetic sizes."""
    if not sizes or repetitions < MIN_REPETITIONS or repetitions > MAX_REPETITIONS:
        raise PixelCipherError(
            message="Please select valid image sizes and repetition count.",
            status_code=422,
            code="invalid_benchmark_params",
        )

    unique_sizes = sorted(set(sizes))
    if any(s not in ALLOWED_BENCHMARK_SIZES for s in unique_sizes):
        raise PixelCipherError(
            message="Please select valid image sizes and repetition count.",
            status_code=422,
            code="invalid_benchmark_params",
        )

    overall_start = time.perf_counter()
    results: List[BenchmarkSizeResult] = []
    aad = b"PXC1-BENCHMARK-AAD"

    for size in unique_sizes:
        # Synthetic 3-channel RGB pixel payload (created outside timed crypto loop)
        rng = np.random.default_rng(size)
        pixel_bytes = rng.integers(0, 256, size=(size, size, 3), dtype=np.uint8).tobytes()
        payload_bytes = len(pixel_bytes)
        payload_mb = payload_bytes / (1024.0 * 1024.0)

        enc_times_ms: List[float] = []
        dec_times_ms: List[float] = []

        for _ in range(repetitions):
            key = secrets.token_bytes(32)
            nonce = secrets.token_bytes(12)
            aesgcm = AESGCM(key)

            t0 = time.perf_counter()
            ct = aesgcm.encrypt(nonce, pixel_bytes, aad)
            enc_times_ms.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            _ = aesgcm.decrypt(nonce, ct, aad)
            dec_times_ms.append((time.perf_counter() - t1) * 1000.0)

        enc_mean = statistics.mean(enc_times_ms)
        dec_mean = statistics.mean(dec_times_ms)
        enc_std = statistics.stdev(enc_times_ms) if repetitions > 1 else 0.0
        dec_std = statistics.stdev(dec_times_ms) if repetitions > 1 else 0.0

        enc_tp = payload_mb / max(enc_mean / 1000.0, 1e-9)
        dec_tp = payload_mb / max(dec_mean / 1000.0, 1e-9)

        results.append(
            BenchmarkSizeResult(
                size=size,
                label=f"{size}x{size}",
                pixels=size * size,
                payload_bytes=payload_bytes,
                repetitions=repetitions,
                encrypt_mean_ms=round(enc_mean, 4),
                encrypt_std_ms=round(enc_std, 4),
                encrypt_throughput_mb_s=round(enc_tp, 2),
                decrypt_mean_ms=round(dec_mean, 4),
                decrypt_std_ms=round(dec_std, 4),
                decrypt_throughput_mb_s=round(dec_tp, 2),
            )
        )

    total_ms = (time.perf_counter() - overall_start) * 1000.0
    return BenchmarkResponseData(
        operation_id=operation_id,
        total_duration_ms=round(total_ms, 3),
        results=results,
    )
