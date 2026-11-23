import math
from dataclasses import dataclass


@dataclass
class AccuracyMetrics:
    """Dataclass holding computed confusion matrix and accuracy scores."""
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1_score: float
    f2_score: float  # F2-measure weights recall higher than precision (vital in DevSecOps)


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
    Measures the proportion of identified secrets that were genuinely secrets.
    Returns NaN when TP + FP == 0 (mathematically undefined).
    """
    if (tp + fp) == 0:
        return float("nan")
    return tp / (tp + fp)


def compute_recall(tp: int, fn: int) -> float:
    """
    Computes Recall (Detection Rate) = TP / (TP + FN).
    Measures the ability of the scanner to find all actual secrets in history.
    Returns NaN when TP + FN == 0 (mathematically undefined).
    """
    if (tp + fn) == 0:
        return float("nan")
    return tp / (tp + fn)


def compute_f_beta(precision: float, recall: float, beta: float = 1.0) -> float:
    """
    Computes generalized F-beta score: (1 + beta^2) * (P * R) / ((beta^2 * P) + R).
    - beta = 1.0 -> F1-score (balanced harmonic mean)
    - beta = 2.0 -> F2-score (penalizes False Negatives / missed secrets twice as heavily)
    """
    if math.isnan(precision) or math.isnan(recall):
        return float("nan")
    beta_sq = beta ** 2
    denominator = (beta_sq * precision) + recall
    if denominator == 0.0:
        return 0.0
    return (1.0 + beta_sq) * (precision * recall) / denominator


def calculate_accuracy_suite(tp: int, fp: int, fn: int) -> AccuracyMetrics:
    """Computes the full suite of classification accuracy metrics maintaining float precision."""
    prec = compute_precision(tp, fp)
    rec = compute_recall(tp, fn)
    f1 = compute_f_beta(prec, rec, beta=1.0)
    f2 = compute_f_beta(prec, rec, beta=2.0)

    return AccuracyMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=prec,
        recall=rec,
        f1_score=f1,
        f2_score=f2,
    )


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


def compute_cicd_overhead(
    scan_duration_sec: float,
    baseline_pipeline_duration_sec: float = 120.0,
) -> float:
    """
    Computes percentage latency overhead added by secret scanning to a CI/CD pipeline.
    Example: 15s scan on a 120s base build -> +12.5% overhead.
    """
    if baseline_pipeline_duration_sec <= 0:
        return 0.0
    return (scan_duration_sec / baseline_pipeline_duration_sec) * 100.0
