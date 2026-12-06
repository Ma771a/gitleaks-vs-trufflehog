import math
from typing import Callable, Dict, List, Sequence, Tuple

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
    arr = arr[~np.isnan(arr)]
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


def _f_beta_array(tp: np.ndarray, fp: np.ndarray, fn: np.ndarray, beta: float) -> np.ndarray:
    denom_p = tp + fp
    p = np.where(denom_p > 0, tp / denom_p, 0.0)
    denom_r = tp + fn
    r = np.where(denom_r > 0, tp / denom_r, 0.0)
    beta_sq = beta ** 2
    f_denom = (beta_sq * p) + r
    return np.where(f_denom > 0, (1.0 + beta_sq) * (p * r) / f_denom, 0.0)


def bootstrap_classification_ci_repos(
    repo_counts: Sequence[Tuple[int, int, int]],
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Dict[str, Tuple[float, float]]:
    """
    Repository-level cluster bootstrap 95% CIs for Precision, Recall, F1, and F2.
    Resamples (tp, fp, fn) tuples across repositories to respect intra-repo clustering.
    When all clusters have zero errors on Precision or Recall (zero inter-cluster variance),
    falls back to Wilson CI on the pooled total to avoid degenerate zero-width [1.0, 1.0] bounds.
    """
    nan_dict = {"precision": NAN_PAIR, "recall": NAN_PAIR, "f1": NAN_PAIR, "f2": NAN_PAIR}
    arr = np.asarray(repo_counts, dtype=float)
    n_repos = arr.shape[0]
    if n_repos == 0:
        return nan_dict

    tot_tp = int(arr[:, 0].sum())
    tot_fp = int(arr[:, 1].sum())
    tot_fn = int(arr[:, 2].sum())

    if n_repos == 1:
        p = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) > 0 else float("nan")
        r = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) > 0 else float("nan")
        f1 = float(_f_beta_array(arr[:, 0], arr[:, 1], arr[:, 2], 1.0)[0])
        f2 = float(_f_beta_array(arr[:, 0], arr[:, 1], arr[:, 2], 2.0)[0])
        return {
            "precision": (p, p),
            "recall": (r, r),
            "f1": (f1, f1),
            "f2": (f2, f2),
        }

    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n_repos, size=(n_boot, n_repos))
    sampled = arr[idx]  # (n_boot, n_repos, 3)
    tp_b = sampled[:, :, 0].sum(axis=1)
    fp_b = sampled[:, :, 1].sum(axis=1)
    fn_b = sampled[:, :, 2].sum(axis=1)

    denom_p = tp_b + fp_b
    p_boot = np.where(denom_p > 0, tp_b / denom_p, np.nan)
    denom_r = tp_b + fn_b
    r_boot = np.where(denom_r > 0, tp_b / denom_r, np.nan)
    f1_boot = _f_beta_array(tp_b, fp_b, fn_b, 1.0)
    f2_boot = _f_beta_array(tp_b, fp_b, fn_b, 2.0)

    q_lo, q_hi = 100 * alpha / 2, 100 * (1 - alpha / 2)

    if tot_fp == 0 and tot_tp > 0:
        p_ci = wilson_ci(tot_tp, tot_tp + tot_fp)
    elif tot_tp == 0 and tot_fp > 0:
        p_ci = wilson_ci(0, tot_fp)
    else:
        valid_p = p_boot[~np.isnan(p_boot)]
        p_ci = tuple(float(x) for x in np.percentile(valid_p, [q_lo, q_hi])) if valid_p.size else NAN_PAIR

    if tot_fn == 0 and tot_tp > 0:
        r_ci = wilson_ci(tot_tp, tot_tp + tot_fn)
    elif tot_tp == 0 and tot_fn > 0:
        r_ci = wilson_ci(0, tot_fn)
    else:
        valid_r = r_boot[~np.isnan(r_boot)]
        r_ci = tuple(float(x) for x in np.percentile(valid_r, [q_lo, q_hi])) if valid_r.size else NAN_PAIR

    f1_ci = tuple(float(x) for x in np.percentile(f1_boot, [q_lo, q_hi]))
    f2_ci = tuple(float(x) for x in np.percentile(f2_boot, [q_lo, q_hi]))

    return {
        "precision": (p_ci[0], p_ci[1]),
        "recall": (r_ci[0], r_ci[1]),
        "f1": (f1_ci[0], f1_ci[1]),
        "f2": (f2_ci[0], f2_ci[1]),
    }


def bootstrap_recall_ci_repos(
    repo_tp_fn: Sequence[Tuple[int, int]],
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float]:
    """
    Repository-level cluster bootstrap 95% CI for subset Recall from (tp, fn) pairs.
    Falls back to Wilson CI if every repository has 0% or 100% recall.
    """
    arr = np.asarray(repo_tp_fn, dtype=float)
    if arr.size == 0:
        return NAN_PAIR
    tot_tp = int(arr[:, 0].sum())
    tot_fn = int(arr[:, 1].sum())
    tot_n = tot_tp + tot_fn
    if tot_n == 0:
        return NAN_PAIR
    if arr.shape[0] == 1:
        r = tot_tp / tot_n
        return r, r
    if tot_fn == 0 or tot_tp == 0:
        return wilson_ci(tot_tp, tot_n)

    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.shape[0], size=(n_boot, arr.shape[0]))
    sampled = arr[idx]
    tp_b = sampled[:, :, 0].sum(axis=1)
    fn_b = sampled[:, :, 1].sum(axis=1)
    denom = tp_b + fn_b
    r_boot = np.where(denom > 0, tp_b / denom, np.nan)
    valid = r_boot[~np.isnan(r_boot)]
    if valid.size == 0:
        return NAN_PAIR
    lo, hi = np.percentile(valid, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(lo), float(hi)


def bootstrap_f_beta_ci_repos(
    repo_counts: Sequence[Tuple[int, int, int]],
    beta: float = 1.0,
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float]:
    """Backward-compatible wrapper around bootstrap_classification_ci_repos for F_beta."""
    key = "f1" if math.isclose(beta, 1.0) else ("f2" if math.isclose(beta, 2.0) else None)
    if key is not None:
        return bootstrap_classification_ci_repos(repo_counts, n_boot=n_boot, alpha=alpha, seed=seed)[key]

    arr = np.asarray(repo_counts, dtype=float)
    n_repos = arr.shape[0]
    if n_repos == 0:
        return NAN_PAIR
    if n_repos == 1:
        val = float(_f_beta_array(arr[:, 0], arr[:, 1], arr[:, 2], beta)[0])
        return val, val
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n_repos, size=(n_boot, n_repos))
    sampled = arr[idx]
    f_boot = _f_beta_array(sampled[:, :, 0].sum(axis=1), sampled[:, :, 1].sum(axis=1), sampled[:, :, 2].sum(axis=1), beta)
    lo, hi = np.percentile(f_boot, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(lo), float(hi)


def hodges_lehmann_paired(
    diffs: Sequence[float],
    n_boot: int = 10000,
    alpha: float = 0.05,
    seed: int = 1234,
) -> Tuple[float, float, float]:
    """
    Computes the Hodges-Lehmann pseudo-median for paired differences
    and its 95% percentile bootstrap confidence interval.
    """
    arr = np.asarray(diffs, dtype=float)
    arr = arr[~np.isnan(arr)]
    n = arr.size
    if n == 0:
        return float("nan"), float("nan"), float("nan")

    i_idx, j_idx = np.triu_indices(n)
    walsh = (arr[i_idx] + arr[j_idx]) / 2.0
    hl_estimate = float(np.median(walsh))

    if n < 3:
        return hl_estimate, hl_estimate, hl_estimate

    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n, size=(n_boot, n))
    samples = arr[idx]
    w_boot = (samples[:, i_idx] + samples[:, j_idx]) / 2.0
    boot_hl = np.median(w_boot, axis=1)

    lo, hi = np.percentile(boot_hl, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return hl_estimate, float(lo), float(hi)


def wilcoxon_paired(diffs: Sequence[float]) -> float:
    """
    Two-sided Wilcoxon signed-rank test on paired differences.
    Zero differences are dropped (Wilcoxon's convention).
    """
    arr = np.asarray(diffs, dtype=float)
    arr = arr[~np.isnan(arr)]
    non_zero = arr[arr != 0]
    if non_zero.size == 0:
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