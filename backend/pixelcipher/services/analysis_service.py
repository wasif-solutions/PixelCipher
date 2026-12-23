"""Statistical analysis and visualization metrics (FR-5, Appendix E)."""

import math
from typing import Dict, List, Optional, Tuple
import uuid

import numpy as np

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.schemas.analysis import (
    AnalysisResponseData,
    BufferStatistics,
    ChiSquareMetrics,
    ComparisonRow,
    CorrelationMetrics,
    ScatterData,
    ScatterPoint,
)

STATISTICAL_DISCLAIMER = (
    "Statistical metrics (Shannon entropy, histograms, adjacent-pixel correlation, and chi-square tests) "
    "are screening indicators of gross statistical structure only. They do NOT by themselves prove "
    "cryptographic security. PixelCipher's confidentiality and integrity rest on AES-256-GCM."
)

CHI2_CRITICAL_255_0_05 = 293.25
MIN_SAMPLE_PAIRS = 10
MAX_SAMPLE_PAIRS = 100_000


def _gammaincc_series(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a, x) via series expansion."""
    gln = math.lgamma(a)
    ap = a
    total = 1.0 / a
    delta = total
    for _ in range(1000):
        ap += 1.0
        delta *= x / ap
        total += delta
        if abs(delta) < abs(total) * 1e-14:
            break
    return total * math.exp(-x + a * math.log(x) - gln)


def _gammaincc_cf(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) via modified Lentz's continued fraction."""
    gln = math.lgamma(a)
    fpmin = 1e-300
    b = x + 1.0 - a
    c = 1.0 / fpmin
    d = 1.0 / b if abs(b) > fpmin else 1.0 / fpmin
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < fpmin:
            d = fpmin
        c = b + an / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-14:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def chi2_survival_function(chi2_stat: float, df: int = 255) -> float:
    """Compute upper-tail p-value P(X >= chi2_stat) for chi-square distribution."""
    if chi2_stat <= 0.0:
        return 1.0
    a = df / 2.0
    x = chi2_stat / 2.0
    if x < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _gammaincc_series(a, x)))
    return max(0.0, min(1.0, _gammaincc_cf(a, x)))


def compute_shannon_entropy(byte_values: np.ndarray) -> float:
    """Compute Shannon entropy H = -sum(p_i * log2(p_i)) over 256 byte values (max 8.0 bits)."""
    counts = np.bincount(byte_values.ravel(), minlength=256)
    total = counts.sum()
    if total == 0:
        return 0.0
    probs = counts[counts > 0] / total
    entropy = float(-np.sum(probs * np.log2(probs)))
    return round(entropy, 6)


def compute_chi_square(byte_values: np.ndarray) -> ChiSquareMetrics:
    """Compute chi-square uniformity statistic against E = N / 256 (255 df, alpha=0.05)."""
    counts = np.bincount(byte_values.ravel(), minlength=256).astype(np.float64)
    total = float(counts.sum())
    expected = total / 256.0
    if expected <= 0.0:
        return ChiSquareMetrics(
            statistic=0.0,
            p_value=1.0,
            consistent_with_uniform=False,
        )
    stat = float(np.sum(((counts - expected) ** 2) / expected))
    p_val = chi2_survival_function(stat, df=255)
    return ChiSquareMetrics(
        statistic=round(stat, 4),
        p_value=round(p_val, 6),
        degrees_of_freedom=255,
        critical_value_0_05=CHI2_CRITICAL_255_0_05,
        consistent_with_uniform=(stat <= CHI2_CRITICAL_255_0_05),
    )


def _pearson_correlation(x: np.ndarray, y: np.ndarray) -> float:
    """Compute Pearson correlation coefficient r_xy safely without NaN."""
    xf = x.astype(np.float64)
    yf = y.astype(np.float64)
    dx = xf - np.mean(xf)
    dy = yf - np.mean(yf)
    denom = math.sqrt(float(np.sum(dx * dx))) * math.sqrt(float(np.sum(dy * dy)))
    if denom == 0.0:
        return 0.0
    r = float(np.sum(dx * dy) / denom)
    return round(max(-1.0, min(1.0, r)), 6)


def _sample_adjacent_indices(
    height: int,
    width: int,
    channels: int,
    sample_pairs: int,
    rng: np.random.Generator,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Sample N (row, col, channel) coordinates valid for H, V, and D neighbors."""
    max_h = height - 1
    max_w = width - 1
    total_candidates = max_h * max_w * channels
    if total_candidates <= 2_000_000:
        flat_idx = rng.choice(total_candidates, size=sample_pairs, replace=False)
    else:
        flat_idx = rng.integers(0, total_candidates, size=sample_pairs)
    rows = flat_idx // (max_w * channels)
    rem = flat_idx % (max_w * channels)
    cols = rem // channels
    chs = rem % channels
    return rows, cols, chs


def _analyze_buffer(
    label: str,
    arr: np.ndarray,
    rows: np.ndarray,
    cols: np.ndarray,
    chs: np.ndarray,
    scatter_limit: int = 300,
) -> BufferStatistics:
    """Compute histograms, entropy, correlation, scatter, and chi-square for one (H, W, C) array."""
    channels = arr.shape[2]
    channel_names = ["Gray"] if channels == 1 else ["R", "G", "B"]

    histograms: Dict[str, List[int]] = {}
    entropy_per_channel: Dict[str, float] = {}
    for idx, ch_name in enumerate(channel_names):
        ch_slice = arr[:, :, idx]
        hist = np.bincount(ch_slice.ravel(), minlength=256).tolist()
        histograms[ch_name] = hist
        entropy_per_channel[ch_name] = compute_shannon_entropy(ch_slice)

    entropy_overall = compute_shannon_entropy(arr)
    chi_sq = compute_chi_square(arr)

    base_px = arr[rows, cols, chs]
    horiz_px = arr[rows, cols + 1, chs]
    vert_px = arr[rows + 1, cols, chs]
    diag_px = arr[rows + 1, cols + 1, chs]

    corr_h = _pearson_correlation(base_px, horiz_px)
    corr_v = _pearson_correlation(base_px, vert_px)
    corr_d = _pearson_correlation(base_px, diag_px)

    s_n = min(scatter_limit, len(base_px))
    scatter = ScatterData(
        horizontal=[ScatterPoint(x=int(base_px[i]), y=int(horiz_px[i])) for i in range(s_n)],
        vertical=[ScatterPoint(x=int(base_px[i]), y=int(vert_px[i])) for i in range(s_n)],
        diagonal=[ScatterPoint(x=int(base_px[i]), y=int(diag_px[i])) for i in range(s_n)],
    )

    is_random_like = (
        entropy_overall >= 7.90
        and abs(corr_h) <= 0.05
        and abs(corr_v) <= 0.05
        and abs(corr_d) <= 0.05
        and chi_sq.consistent_with_uniform
    )

    return BufferStatistics(
        label=label,
        histograms=histograms,
        entropy_per_channel=entropy_per_channel,
        entropy_overall=entropy_overall,
        correlation=CorrelationMetrics(horizontal=corr_h, vertical=corr_v, diagonal=corr_d),
        scatter=scatter,
        chi_square=chi_sq,
        assessment="consistent with random data" if is_random_like else "inconsistent with random data",
    )


def analyze_image_buffers(
    operation_id: uuid.UUID,
    original_arr: np.ndarray,
    gcm_cipher_bytes: bytes,
    ecb_cipher_bytes: bytes,
    sample_pairs: int = 5000,
    seed: Optional[int] = None,
) -> AnalysisResponseData:
    """Compute complete FR-5 statistical analysis comparing Original, AES-256-GCM, and ECB baseline."""
    if sample_pairs < MIN_SAMPLE_PAIRS or sample_pairs > MAX_SAMPLE_PAIRS:
        raise PixelCipherError(
            message="Please enter a valid number of sample pairs.",
            status_code=422,
            code="invalid_sample_size",
        )

    if original_arr.ndim != 3:
        raise PixelCipherError(
            message="Analysis could not be completed. Please try again.",
            status_code=422,
            code="invalid_buffer_shape",
        )

    height, width, channels = original_arr.shape
    expected_len = height * width * channels
    if len(gcm_cipher_bytes) != expected_len or len(ecb_cipher_bytes) != expected_len:
        raise PixelCipherError(
            message="Analysis could not be completed. Please try again.",
            status_code=422,
            code="buffer_size_mismatch",
        )

    if height < 2 or width < 2 or sample_pairs > (height - 1) * (width - 1) * channels:
        raise PixelCipherError(
            message="The image is too small for the requested analysis.",
            status_code=422,
            code="image_too_small",
        )

    gcm_arr = np.frombuffer(gcm_cipher_bytes, dtype=np.uint8).reshape((height, width, channels))
    ecb_arr = np.frombuffer(ecb_cipher_bytes, dtype=np.uint8).reshape((height, width, channels))

    rng = np.random.default_rng(seed)
    rows, cols, chs = _sample_adjacent_indices(height, width, channels, sample_pairs, rng)

    orig_stats = _analyze_buffer("Original Image", original_arr, rows, cols, chs)
    gcm_stats = _analyze_buffer("AES-256-GCM Ciphertext", gcm_arr, rows, cols, chs)
    ecb_stats = _analyze_buffer("AES-256-ECB Baseline (Insecure)", ecb_arr, rows, cols, chs)

    comparison_table = [
        ComparisonRow(
            representation=stats.label,
            entropy_overall=stats.entropy_overall,
            corr_horizontal=stats.correlation.horizontal,
            corr_vertical=stats.correlation.vertical,
            corr_diagonal=stats.correlation.diagonal,
            chi_square=stats.chi_square.statistic,
            p_value=stats.chi_square.p_value,
            assessment=stats.assessment,
        )
        for stats in (orig_stats, gcm_stats, ecb_stats)
    ]

    return AnalysisResponseData(
        operation_id=operation_id,
        width=width,
        height=height,
        channels=channels,
        sample_pairs=sample_pairs,
        seed=seed,
        disclaimer=STATISTICAL_DISCLAIMER,
        original=orig_stats,
        gcm=gcm_stats,
        ecb=ecb_stats,
        comparison_table=comparison_table,
    )
