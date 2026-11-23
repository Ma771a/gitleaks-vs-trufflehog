import math
from typing import Callable, List, Optional, Sequence, Tuple

import numpy as np
import scipy.stats as stats

NAN_PAIR = (float("nan"), float("nan"))


def wilson_ci(successes: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Wilson score interval for a binomial proportion (default 95% CI)."""
    if total <= 0:
        return NAN_PAIR
    p = successes / total
    denom = 1.0 + z * z / total
    centre = (p + z * z / (2.0 * total)) / denom
    half = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def bootstrap_ci(
    values: Sequence[float],
    stat_fn: Callable[[np.ndarray], float] = np.median,
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float]:
    """Percentile bootstrap confidence interval for any scalar summary statistic."""
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return NAN_PAIR
    if arr.size == 1:
        return float(arr[0]), float(arr[0])
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    resamples = arr[idx]
    stats_dist = np.apply_along_axis(stat_fn, 1, resamples)
    lo, hi = np.percentile(stats_dist, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(lo), float(hi)


def bootstrap_f_beta_ci(
    detection_outcomes: Sequence[bool],
    fp_count: int,
    beta: float = 1.0,
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float]:
    """
    10,000-resample percentile bootstrap 95% CI for F_beta score.
    Resamples ground truth detection outcomes (TP vs FN).
    """
    arr = np.asarray(detection_outcomes, dtype=bool)
    n = arr.size
    if n == 0:
        return NAN_PAIR
    rng = np.random.default_rng(seed)
    # Resample indices with replacement
    idx = rng.integers(0, n, size=(n_boot, n))
    tp_boot = np.sum(arr[idx], axis=1)
    fn_boot = n - tp_boot
    fp_boot = float(fp_count)

    # Compute P and R
    denom_p = tp_boot + fp_boot
    p_boot = np.where(denom_p > 0, tp_boot / denom_p, 0.0)
    denom_r = tp_boot + fn_boot
    r_boot = np.where(denom_r > 0, tp_boot / denom_r, 0.0)

    beta_sq = beta ** 2
    f_denom = (beta_sq * p_boot) + r_boot
    f_boot = np.where(f_denom > 0, (1 + beta_sq) * (p_boot * r_boot) / f_denom, 0.0)

    lo, hi = np.percentile(f_boot, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(lo), float(hi)


def hodges_lehmann_paired(
    diffs: Sequence[float],
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float, float]:
    """
    Computes the Hodges-Lehmann pseudo-median for paired differences (TruffleHog - Gitleaks)
    and its 95% percentile bootstrap confidence interval.
    """
    arr = np.asarray(diffs, dtype=float)
    if arr.size == 0:
        return float("nan"), float("nan"), float("nan")

    # Pairwise Walsh averages (d_i + d_j) / 2 for i <= j
    walsh = [(arr[i] + arr[j]) / 2.0 for i in range(arr.size) for j in range(i, arr.size)]
    hl_estimate = float(np.median(walsh))

    if arr.size < 3:
        return hl_estimate, hl_estimate, hl_estimate

    # Bootstrap CI on Walsh pseudo-median
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    boot_hl = []
    for b in range(n_boot):
        sample = arr[idx[b]]
        w_sample = [(sample[i] + sample[j]) / 2.0 for i in range(sample.size) for j in range(i, sample.size)]
        boot_hl.append(np.median(w_sample))

    lo, hi = np.percentile(boot_hl, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return hl_estimate, float(lo), float(hi)


def rank_biserial_r(diffs: Sequence[float]) -> float:
    """
    Computes rank-biserial correlation (r) for Wilcoxon signed-rank test.
    r = (W_+ - W_-) / (W_+ + W_-). Value in [-1.0, 1.0].
    """
    arr = np.asarray(diffs, dtype=float)
    non_zero = arr[arr != 0]
    if non_zero.size == 0:
        return 0.0
    abs_vals = np.abs(non_zero)
    ranks = stats.rankdata(abs_vals)
    w_pos = np.sum(ranks[non_zero > 0])
    w_neg = np.sum(ranks[non_zero < 0])
    total = w_pos + w_neg
    if total == 0:
        return 0.0
    return float((w_pos - w_neg) / total)


def wilcoxon_paired(diffs: Sequence[float]) -> float:
    """Two-sided Wilcoxon signed-rank test on paired differences."""
    arr = np.asarray(diffs, dtype=float)
    non_zero = arr[arr != 0]
    if non_zero.size < 5:  # small sample / identical
        return 1.0
    try:
        res = stats.wilcoxon(non_zero, alternative="two-sided")
        return float(res.pvalue)
    except Exception:
        return 1.0


def mcnemar_exact(b: int, c: int) -> float:
    """
    Exact two-sided McNemar test via binomial test on discordant pairs (b, c).
    b: detected by A, missed by B
    c: detected by B, missed by A
    """
    n = b + c
    if n == 0:
        return 1.0
    try:
        res = stats.binomtest(b, n, 0.5, alternative="two-sided")
        return float(res.pvalue)
    except Exception:
        tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / (2 ** n)
        return min(1.0, 2.0 * tail)


def holm_bonferroni(p_values: Sequence[float]) -> List[float]:
    """
    Applies Holm-Bonferroni step-down correction for Family-Wise Error Rate (FWER).
    Returns adjusted p-values in the same order as input.
    """
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = (m - rank) * p
        running_max = max(running_max, adj)
        adjusted[orig_idx] = min(1.0, running_max)
    return adjusted
