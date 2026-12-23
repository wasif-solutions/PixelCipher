"""Pydantic schemas for statistical analysis (FR-5) and benchmarking (FR-7)."""

from typing import Dict, List, Literal, Optional
import uuid

from pydantic import BaseModel, Field


class CorrelationMetrics(BaseModel):
    """Adjacent-pixel correlation coefficients in three directions."""

    horizontal: float
    vertical: float
    diagonal: float


class ScatterPoint(BaseModel):
    """Single adjacent pixel pair (x, y) for scatter visualization."""

    x: int
    y: int


class ScatterData(BaseModel):
    """Sampled adjacent pixel pairs for horizontal, vertical, and diagonal plots."""

    horizontal: List[ScatterPoint]
    vertical: List[ScatterPoint]
    diagonal: List[ScatterPoint]


class ChiSquareMetrics(BaseModel):
    """Chi-square uniformity test results (255 degrees of freedom, alpha=0.05)."""

    statistic: float
    p_value: float
    degrees_of_freedom: int = 255
    critical_value_0_05: float = 293.25
    consistent_with_uniform: bool


class BufferStatistics(BaseModel):
    """Complete statistical metrics for one image/ciphertext representation."""

    label: str
    histograms: Dict[str, List[int]]
    entropy_per_channel: Dict[str, float]
    entropy_overall: float
    correlation: CorrelationMetrics
    scatter: ScatterData
    chi_square: ChiSquareMetrics
    assessment: Literal["consistent with random data", "inconsistent with random data"]


class ComparisonRow(BaseModel):
    """Row in Original vs. GCM vs. ECB comparison table (FR-5.5)."""

    representation: str
    entropy_overall: float
    corr_horizontal: float
    corr_vertical: float
    corr_diagonal: float
    chi_square: float
    p_value: float
    assessment: Literal["consistent with random data", "inconsistent with random data"]


class AnalysisResponseData(BaseModel):
    """Complete statistical analysis response (FR-5)."""

    operation_id: uuid.UUID
    width: int
    height: int
    channels: int
    sample_pairs: int
    seed: Optional[int] = None
    disclaimer: str
    original: BufferStatistics
    gcm: BufferStatistics
    ecb: BufferStatistics
    comparison_table: List[ComparisonRow]


class BenchmarkRequest(BaseModel):
    """Benchmark configuration payload (FR-7)."""

    sizes: List[int] = Field(default=[256, 512, 1024, 2048])
    repetitions: int = Field(default=5)


class BenchmarkSizeResult(BaseModel):
    """Timing and throughput statistics for one synthetic image size."""

    size: int
    label: str
    pixels: int
    payload_bytes: int
    repetitions: int
    encrypt_mean_ms: float
    encrypt_std_ms: float
    encrypt_throughput_mb_s: float
    decrypt_mean_ms: float
    decrypt_std_ms: float
    decrypt_throughput_mb_s: float


class BenchmarkResponseData(BaseModel):
    """Benchmark execution summary (FR-7)."""

    operation_id: uuid.UUID
    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    total_duration_ms: float
    results: List[BenchmarkSizeResult]
