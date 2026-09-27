from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass
class AccuracyMetrics:
    """Dataclass holding computed confusion matrix and accuracy scores."""
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1_score: float
    f2_score: float  # F2-measure weights recall higher than precision (crucial in security)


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
    """
    if (tp + fp) == 0:
        return 0.0
    return round(tp / (tp + fp), 4)


def compute_recall(tp: int, fn: int) -> float:
    """
    Computes Recall (Detection Rate) = TP / (TP + FN).
    Measures the ability of the scanner to find all actual secrets in history.
    """
    if (tp + fn) == 0:
        return 0.0
    return round(tp / (tp + fn), 4)


def compute_f_beta(precision: float, recall: float, beta: float = 1.0) -> float:
    """
    Computes generalized F-beta score: (1 + beta^2) * (P * R) / ((beta^2 * P) + R).
    - beta = 1.0 -> F1-score (balanced harmonic mean)
    - beta = 2.0 -> F2-score (penalizes False Negatives / missed secrets more heavily)
    """
    beta_sq = beta ** 2
    denominator = (beta_sq * precision) + recall
    if denominator == 0.0:
        return 0.0
    score = (1 + beta_sq) * (precision * recall) / denominator
    return round(score, 4)


def calculate_accuracy_suite(tp: int, fp: int, fn: int) -> AccuracyMetrics:
    """Computes the full suite of classification accuracy metrics."""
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
    
    commits_per_sec = round(commits / safe_duration, 2)
    mb_per_sec = round(size_mb / safe_duration, 3)

    return PerformanceMetrics(
        execution_time_sec=round(duration_seconds, 3),
        throughput_commits_sec=commits_per_sec,
        throughput_mb_sec=mb_per_sec,
        peak_memory_mb=round(peak_ram_mb, 2),
    )


def compute_cicd_overhead(
    scan_duration_sec: float,
    baseline_pipeline_duration_sec: float = 120.0,
) -> float:
    """
    Computes percentage latency overhead added by secret scanning to a standard CI/CD pipeline.
    Example: 15s scan on a 120s base build -> +12.5% overhead.
    """
    if baseline_pipeline_duration_sec <= 0:
        return 0.0
    overhead_pct = (scan_duration_sec / baseline_pipeline_duration_sec) * 100.0
    return round(overhead_pct, 2)