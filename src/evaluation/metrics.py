import math
from dataclasses import dataclass


@dataclass
class PerformanceMetrics:
    """Dataclass holding computational performance and throughput metrics."""
    execution_time_sec: float
    throughput_commits_sec: float
    throughput_mb_sec: float
    peak_memory_mb: float


def compute_precision(tp: int, fp: int) -> float:
    """
    Computes Precision = TP / (TP + FP).
    Returns NaN when TP + FP == 0 (mathematically undefined).
    """
    if (tp + fp) == 0:
        return float("nan")
    return tp / (tp + fp)


def compute_recall(tp: int, fn: int) -> float:
    """
    Computes Recall (Detection Rate) = TP / (TP + FN).
    Returns NaN when TP + FN == 0 (mathematically undefined).
    """
    if (tp + fn) == 0:
        return float("nan")
    return tp / (tp + fn)


def compute_f_beta(precision: float, recall: float, beta: float = 1.0) -> float:
    """
    Computes generalized F-beta score: (1 + beta^2) * (P * R) / ((beta^2 * P) + R).
    """
    if math.isnan(precision) or math.isnan(recall):
        return float("nan")
    beta_sq = beta ** 2
    denominator = (beta_sq * precision) + recall
    if denominator == 0.0:
        return 0.0
    return (1.0 + beta_sq) * (precision * recall) / denominator


def compute_throughput(
    commits: int,
    size_mb: float,
    duration_seconds: float,
    peak_ram_mb: float = 0.0,
) -> PerformanceMetrics:
    """Computes throughput rates and wraps performance metrics."""
    safe_duration = max(duration_seconds, 0.0001)
    commits_per_sec = commits / safe_duration
    mb_per_sec = size_mb / safe_duration

    return PerformanceMetrics(
        execution_time_sec=duration_seconds,
        throughput_commits_sec=commits_per_sec,
        throughput_mb_sec=mb_per_sec,
        peak_memory_mb=peak_ram_mb,
    )