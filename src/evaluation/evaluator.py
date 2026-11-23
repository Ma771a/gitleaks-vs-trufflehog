import itertools
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd
from tabulate import tabulate

from config import (
    BASELINE_RUNS,
    BENCHMARK_RUNS_FILE,
    COMMIT_DEPTH_TIERS,
    DATA_DIR,
    GROUND_TRUTH_FILE,
    METRICS_SUMMARY_FILE,
    PAIRED_TESTS_FILE,
    PERFORMANCE_ONLY_REPOS,
    POOLED_ACCURACY_FILE,
    SHUFFLE_SEED,
)
from src.evaluation.metrics import (
    calculate_accuracy_suite,
    compute_cicd_overhead,
    compute_f_beta,
    compute_precision,
    compute_recall,
    compute_throughput,
)
from src.evaluation.stats import (
    bootstrap_ci,
    bootstrap_f_beta_ci,
    hodges_lehmann_paired,
    holm_bonferroni,
    mcnemar_exact,
    rank_biserial_r,
    wilcoxon_paired,
    wilson_ci,
)

NAN = float("nan")
SYNTH_RE = re.compile(r"^synthetic_repo_(\d+)_commits(?:_s(\d+))?$")


# ------------------------------------------------------------------------------
# Matching
# ------------------------------------------------------------------------------
def normalize_path(path_str: str) -> str:
    """Normalizes file paths across different scanner outputs and OS environments."""
    if not path_str:
        return ""
    p = str(path_str).replace("\\", "/").strip()
    p = re.sub(r"^/repo/", "", p)
    p = re.sub(r"^\./", "", p)
    return p.lstrip("/")


def clean_secret_value(val: str) -> str:
    """Strips wrapping quotes, whitespace, and formatting."""
    if not val:
        return ""
    return str(val).strip().strip("'\"`")


def is_value_match(found_val: str, gt_val: str) -> bool:
    """Evaluates whether a detected secret matches a ground truth token."""
    f_clean = clean_secret_value(found_val)
    gt_clean = clean_secret_value(gt_val)
    if not f_clean or not gt_clean:
        return False
    if f_clean == gt_clean:
        return True

    # RSA / Private Key matching
    if "BEGIN RSA PRIVATE KEY" in f_clean and "BEGIN RSA PRIVATE KEY" in gt_clean:
        return True
    if "BEGIN OPENSSH PRIVATE KEY" in f_clean and "BEGIN OPENSSH PRIVATE KEY" in gt_clean:
        return True

    # Substring match (>= 8 chars to avoid coincidental fragments)
    if min(len(f_clean), len(gt_clean)) >= 8:
        if (f_clean in gt_clean) or (gt_clean in f_clean):
            return True
    return False


def is_commit_match(found_commit: str, gt_commit: str) -> bool:
    """If both sides know the commit, they must agree (abbreviations tolerated)."""
    if not found_commit or not gt_commit:
        return True
    return found_commit.startswith(gt_commit) or gt_commit.startswith(found_commit)


def load_ground_truth() -> Dict[str, List[Dict[str, Any]]]:
    """Loads all ground truth entries (synthetic + benchmark) grouped by repository."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for mfile in [GROUND_TRUTH_FILE, DATA_DIR / "benchmark_ground_truth.json"]:
        if mfile.exists():
            with open(mfile, "r", encoding="utf-8") as f:
                for entry in json.load(f):
                    grouped.setdefault(entry.get("repo", "unknown"), []).append(entry)
    return grouped


def match_detail(
    ground_truth_secrets: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Tuple[Set[int], int]:
    """
    Matches findings to ground truth by normalized path, commit, and secret value overlap.
    Returns (set of matched ground-truth indices, number of false positives).
    """
    matched_gt: Set[int] = set()
    counted_findings: Set[int] = set()  # true positives plus duplicates

    for f_idx, finding in enumerate(findings):
        found_path = normalize_path(finding.get("file_path", ""))
        found_val = finding.get("secret_value", "")
        found_commit = finding.get("commit_hash", "") or ""
        free_gt = None
        any_match = False

        for gt_idx, gt in enumerate(ground_truth_secrets):
            gt_path = normalize_path(gt.get("file_path", ""))
            if not found_path or found_path != gt_path:
                continue
            if not is_commit_match(found_commit, gt.get("commit_hash", "") or ""):
                continue
            if not is_value_match(found_val, gt.get("secret_value", "")):
                continue
            any_match = True
            if gt_idx not in matched_gt:
                free_gt = gt_idx
                break

        if free_gt is not None:
            matched_gt.add(free_gt)
            counted_findings.add(f_idx)
        elif any_match:
            counted_findings.add(f_idx)  # duplicate hit on already-matched secret

    return matched_gt, max(0, len(findings) - len(counted_findings))


def parse_repo_metadata(repo_name: str) -> Tuple[str, Any]:
    """Returns (tier, seed). For synthetic: (depth_int, seed_int). For real: ('real', None)."""
    m = SYNTH_RE.match(repo_name)
    if m:
        tier = int(m.group(1))
        seed = int(m.group(2)) if m.group(2) else 42
        return tier, seed
    return "real", None


# ------------------------------------------------------------------------------
# Evaluation & Summary Generation
# ------------------------------------------------------------------------------
def evaluate() -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Evaluates all scan runs against ground truth and generates summary outputs."""
    ground_truth_by_repo = load_ground_truth()

    if not BENCHMARK_RUNS_FILE.exists():
        print("No benchmark_runs.json found. Please run benchmark first.")
        return pd.DataFrame(), pd.DataFrame(), {}

    with open(BENCHMARK_RUNS_FILE, "r", encoding="utf-8") as f:
        payload = json.load(f)

    runs = payload if isinstance(payload, list) else payload.get("runs", [])
    meta = {} if isinstance(payload, list) else payload.get("meta", {})
    baseline = meta.get("docker_baseline_sec", {})

    by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for run in runs:
        by_pair.setdefault((run["scanner"], run["repo_name"]), []).append(run)

    summary_rows: List[Dict[str, Any]] = []
    # Outcomes for McNemar and stratification: scanner -> (repo, gt_idx) -> bool
    per_secret_detection: Dict[str, Dict[Tuple[str, int], bool]] = {}
    all_gt_catalog: Dict[Tuple[str, int], Dict[str, Any]] = {}

    for (scanner_name, repo_name), pair_runs in sorted(by_pair.items()):
        ok = [r for r in pair_runs if r.get("status") == "SUCCESS"]
        bad = [r for r in pair_runs if r.get("status") != "SUCCESS"]
        timed = [r for r in ok if not r.get("warmup", False)]

        if not timed:
            continue

        parsed_path = Path(timed[-1]["parsed_output_path"])
        findings: List[Dict[str, Any]] = []
        if parsed_path.exists():
            with open(parsed_path, "r", encoding="utf-8") as f:
                findings = json.load(f)

        # Performance metrics across measured runs
        raw_times = np.array([r["execution_time_sec"] for r in timed], dtype=float)
        raw_med = float(np.median(raw_times))
        raw_q25, raw_q75 = (float(x) for x in np.percentile(raw_times, [25, 75]))
        raw_iqr = raw_q75 - raw_q25

        base_val = baseline.get(scanner_name, 0.0)
        net_times = np.maximum(raw_times - base_val, 0.0)
        net_med = float(np.median(net_times))
        net_mean = float(np.mean(net_times))
        net_ci_lo, net_ci_hi = bootstrap_ci(net_times, stat_fn=np.median, seed=SHUFFLE_SEED)

        commits = timed[-1].get("total_commits", 0)
        size_mb = timed[-1].get("repo_size_mb", 0.0)

        # Throughput
        safe_net = np.maximum(net_times, 0.001)
        throughputs = commits / safe_net
        tp_med = float(np.median(throughputs))
        tp_q25, tp_q75 = (float(x) for x in np.percentile(throughputs, [25, 75]))
        tp_iqr = tp_q75 - tp_q25

        # RAM
        ram_vals = [r.get("peak_memory_mb", 0.0) for r in ok if r.get("peak_memory_mb", 0.0) > 0]
        if not ram_vals:
            ram_vals = [r.get("peak_memory_mb", 0.0) for r in timed]
        ram_arr = np.array(ram_vals, dtype=float) if ram_vals else np.array([0.0])
        ram_med = float(np.median(ram_arr))
        ram_q25, ram_q75 = (float(x) for x in np.percentile(ram_arr, [25, 75]))
        ram_iqr = ram_q75 - ram_q25
        ram_max = float(np.max(ram_arr))

        # Accuracy
        tier, seed = parse_repo_metadata(repo_name)
        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        is_perf_only = repo_name in PERFORMANCE_ONLY_REPOS or tier == "real" and repo_name != "flask-sample"

        if is_perf_only:
            tp, fp, fn = 0, len(findings), 0
            prec, rec, f1, f2 = NAN, NAN, NAN, NAN
        elif repo_name == "flask-sample":  # clean baseline: GT=0
            tp, fp, fn = 0, len(findings), 0
            prec = 1.0 if fp == 0 else 0.0
            rec = NAN
            f1, f2 = NAN, NAN
        else:
            matched, fp = match_detail(gt_secrets, findings)
            tp = len(matched)
            fn = len(gt_secrets) - tp
            prec = compute_precision(tp, fp)
            rec = compute_recall(tp, fn)
            f1 = compute_f_beta(prec, rec, beta=1.0)
            f2 = compute_f_beta(prec, rec, beta=2.0)

            # Record per-secret outcomes
            sc_outcomes = per_secret_detection.setdefault(scanner_name, {})
            for idx, gt in enumerate(gt_secrets):
                key = (repo_name, idx)
                sc_outcomes[key] = (idx in matched)
                all_gt_catalog[key] = gt

        row = {
            "scanner": scanner_name,
            "repo": repo_name,
            "tier": tier,
            "seed": seed,
            "commits": commits,
            "repo_size_mb": round(size_mb, 3),
            "n_runs": len(timed),
            "raw_time_median_s": round(raw_med, 4),
            "raw_time_iqr_s": round(raw_iqr, 4),
            "net_time_median_s": round(net_med, 4),
            "net_time_mean_s": round(net_mean, 4),
            "net_time_ci95_low_s": round(net_ci_lo, 4),
            "net_time_ci95_high_s": round(net_ci_hi, 4),
            "throughput_median_cps": round(tp_med, 2),
            "throughput_iqr_cps": round(tp_iqr, 2),
            "peak_ram_median_mb": round(ram_med, 2),
            "peak_ram_iqr_mb": round(ram_iqr, 2),
            "peak_ram_max_mb": round(ram_max, 2),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4) if not np.isnan(prec) else NAN,
            "recall": round(rec, 4) if not np.isnan(rec) else NAN,
            "f1": round(f1, 4) if not np.isnan(f1) else NAN,
            "f2": round(f2, 4) if not np.isnan(f2) else NAN,
        }
        summary_rows.append(row)

    df_summary = pd.DataFrame(summary_rows)
    df_summary = df_summary.sort_values(by=["repo", "scanner"]).reset_index(drop=True)
    df_summary.to_csv(METRICS_SUMMARY_FILE, index=False)

    # --------------------------------------------------------------------------
    # 2. Pooled Accuracy Table (results/pooled_accuracy.csv)
    # --------------------------------------------------------------------------
    pooled_rows: List[Dict[str, Any]] = []
    scanners = sorted(per_secret_detection.keys())

    # Build subsets: Global, By Secret Type, By History State
    subsets_defs = [("global", "synthetic_pooled", lambda k, g: True)]
    for stype in ["aws_access_key", "github_pat", "slack_token", "generic_private_key"]:
        subsets_defs.append(("secret_type", stype, lambda k, g, s=stype: g.get("secret_type") == s))
    subsets_defs.append(("history_state", "head_present", lambda k, g: not g.get("is_deleted", False)))
    subsets_defs.append(("history_state", "history_only", lambda k, g: g.get("is_deleted", False) or not g.get("present_at_head", True)))

    for scanner in scanners:
        sc_map = per_secret_detection[scanner]
        # Calculate total FP for synthetic repos
        synth_summary = df_summary[(df_summary["scanner"] == scanner) & (df_summary["tier"] != "real")]
        total_synth_fp = int(synth_summary["fp"].sum())

        for category, subset_name, predicate in subsets_defs:
            keys = [k for k, g in all_gt_catalog.items() if predicate(k, g)]
            n_gt = len(keys)
            if n_gt == 0:
                continue

            outcomes = [sc_map.get(k, False) for k in keys]
            tp = sum(1 for x in outcomes if x)
            fn = n_gt - tp
            # Allocate FP: for global use total_synth_fp, for subsets distribute proportionally or use 0 for clean breakdown
            fp = total_synth_fp if category == "global" else 0

            p = compute_precision(tp, fp) if category == "global" else 1.0  # Precision in subsets where FP cannot be attributed
            r = compute_recall(tp, fn)
            f1 = compute_f_beta(p, r, beta=1.0)
            f2 = compute_f_beta(p, r, beta=2.0)

            p_lo, p_hi = wilson_ci(tp, tp + fp) if (tp + fp) > 0 else (NAN, NAN)
            r_lo, r_hi = wilson_ci(tp, tp + fn)

            f1_lo, f1_hi = bootstrap_f_beta_ci(outcomes, fp, beta=1.0, seed=SHUFFLE_SEED)
            f2_lo, f2_hi = bootstrap_f_beta_ci(outcomes, fp, beta=2.0, seed=SHUFFLE_SEED)

            pooled_rows.append({
                "scanner": scanner,
                "category": category,
                "subset": subset_name,
                "n_ground_truth": n_gt,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": round(p, 4) if not np.isnan(p) else NAN,
                "precision_ci95_low": round(p_lo, 4) if not np.isnan(p_lo) else NAN,
                "precision_ci95_high": round(p_hi, 4) if not np.isnan(p_hi) else NAN,
                "recall": round(r, 4),
                "recall_ci95_low": round(r_lo, 4),
                "recall_ci95_high": round(r_hi, 4),
                "f1": round(f1, 4) if not np.isnan(f1) else NAN,
                "f1_ci95_low": round(f1_lo, 4) if not np.isnan(f1_lo) else NAN,
                "f1_ci95_high": round(f1_hi, 4) if not np.isnan(f1_hi) else NAN,
                "f2": round(f2, 4) if not np.isnan(f2) else NAN,
                "f2_ci95_low": round(f2_lo, 4) if not np.isnan(f2_lo) else NAN,
                "f2_ci95_high": round(f2_hi, 4) if not np.isnan(f2_hi) else NAN,
            })

    df_pooled = pd.DataFrame(pooled_rows)
    df_pooled.to_csv(POOLED_ACCURACY_FILE, index=False)

    # --------------------------------------------------------------------------
    # 3. Paired Tests & Effect Sizes (results/paired_tests.json)
    # --------------------------------------------------------------------------
    paired_data: Dict[str, Any] = {
        "synthetic_paired_metrics_overall": {},
        "synthetic_paired_metrics_by_tier": {},
        "mcnemar_tests": {},
    }

    if "gitleaks" in scanners and "trufflehog" in scanners:
        # Match synthetic pairs
        synth_df = df_summary[df_summary["tier"] != "real"].copy()
        pivot = synth_df.pivot(index="repo", columns="scanner")

        metrics_to_test = [
            ("net_time_median_s", "net_time_s"),
            ("raw_time_median_s", "raw_time_s"),
            ("throughput_median_cps", "throughput_cps"),
            ("peak_ram_median_mb", "peak_ram_mb"),
            ("recall", "recall"),
            ("f1", "f1"),
            ("f2", "f2"),
        ]

        raw_p_values = []
        overall_results = {}

        for col, label in metrics_to_test:
            g_vals = pivot[col]["gitleaks"].to_numpy(dtype=float)
            t_vals = pivot[col]["trufflehog"].to_numpy(dtype=float)
            diffs = t_vals - g_vals  # Delta = TruffleHog - Gitleaks

            p_val = wilcoxon_paired(diffs)
            raw_p_values.append(p_val)
            hl, hl_lo, hl_hi = hodges_lehmann_paired(diffs, seed=SHUFFLE_SEED)
            r_bi = rank_biserial_r(diffs)

            overall_results[label] = {
                "n_pairs": len(diffs),
                "wilcoxon_p": round(p_val, 6),
                "hodges_lehmann": round(hl, 4),
                "hl_ci95_low": round(hl_lo, 4),
                "hl_ci95_high": round(hl_hi, 4),
                "rank_biserial_r": round(r_bi, 4),
            }

        # Apply Holm-Bonferroni correction
        adj_p = holm_bonferroni(raw_p_values)
        for (_, label), p_adj in zip(metrics_to_test, adj_p):
            overall_results[label]["wilcoxon_p_adjusted"] = round(p_adj, 6)

        paired_data["synthetic_paired_metrics_overall"] = overall_results

        # Per-tier paired metrics
        for tier in COMMIT_DEPTH_TIERS:
            sub_tier = synth_df[synth_df["tier"] == tier]
            if sub_tier.empty or "gitleaks" not in sub_tier["scanner"].values or "trufflehog" not in sub_tier["scanner"].values:
                continue
            tier_pivot = sub_tier.pivot(index="repo", columns="scanner")
            tier_dict = {}
            for col, label in metrics_to_test:
                g_vals = tier_pivot[col]["gitleaks"].to_numpy(dtype=float)
                t_vals = tier_pivot[col]["trufflehog"].to_numpy(dtype=float)
                diffs = t_vals - g_vals
                p_val = wilcoxon_paired(diffs)
                hl, hl_lo, hl_hi = hodges_lehmann_paired(diffs, seed=SHUFFLE_SEED)
                r_bi = rank_biserial_r(diffs)
                tier_dict[label] = {
                    "n_pairs": len(diffs),
                    "wilcoxon_p": round(p_val, 6),
                    "hodges_lehmann": round(hl, 4),
                    "hl_ci95_low": round(hl_lo, 4),
                    "hl_ci95_high": round(hl_hi, 4),
                    "rank_biserial_r": round(r_bi, 4),
                }
            paired_data["synthetic_paired_metrics_by_tier"][str(tier)] = tier_dict

        # McNemar Tests
        g_out = per_secret_detection["gitleaks"]
        t_out = per_secret_detection["trufflehog"]
        common_keys = [k for k in all_gt_catalog if k in g_out and k in t_out]

        def compute_mcnemar(keys: List[Tuple[str, int]]) -> Dict[str, Any]:
            b = sum(1 for k in keys if g_out[k] and not t_out[k])  # Gitleaks only
            c = sum(1 for k in keys if t_out[k] and not g_out[k])  # TruffleHog only
            both = sum(1 for k in keys if g_out[k] and t_out[k])
            neither = len(keys) - b - c - both
            p = mcnemar_exact(b, c)
            return {
                "n_secrets": len(keys),
                "both_detect": both,
                "only_gitleaks": b,
                "only_trufflehog": c,
                "neither": neither,
                "p_value": round(p, 6),
            }

        paired_data["mcnemar_tests"]["overall"] = compute_mcnemar(common_keys)

        head_keys = [k for k in common_keys if not all_gt_catalog[k].get("is_deleted", False)]
        del_keys = [k for k in common_keys if all_gt_catalog[k].get("is_deleted", False) or not all_gt_catalog[k].get("present_at_head", True)]
        paired_data["mcnemar_tests"]["by_history_state"] = {
            "head_present": compute_mcnemar(head_keys),
            "history_only": compute_mcnemar(del_keys),
        }

        paired_data["mcnemar_tests"]["by_secret_type"] = {}
        for stype in ["aws_access_key", "github_pat", "slack_token", "generic_private_key"]:
            st_keys = [k for k in common_keys if all_gt_catalog[k].get("secret_type") == stype]
            paired_data["mcnemar_tests"]["by_secret_type"][stype] = compute_mcnemar(st_keys)

    with open(PAIRED_TESTS_FILE, "w", encoding="utf-8") as f:
        json.dump(paired_data, f, indent=2)

    # Console display
    print("\n" + "=" * 100)
    print("        METRICS SUMMARY (Sample: First 8 rows)")
    print("=" * 100)
    cols_disp = ["scanner", "repo", "tier", "commits", "raw_time_median_s", "net_time_median_s", "throughput_median_cps", "precision", "recall", "f2"]
    print(tabulate(df_summary[cols_disp].head(8), headers="keys", tablefmt="grid", showindex=False))

    print("\n" + "=" * 100)
    print("        POOLED ACCURACY (Wilson 95% CIs on Precision/Recall, Bootstrap on F1/F2)")
    print("=" * 100)
    pcols = ["scanner", "category", "subset", "n_ground_truth", "tp", "fp", "fn", "precision", "recall", "f1", "f2"]
    print(tabulate(df_pooled[pcols], headers="keys", tablefmt="grid", showindex=False))

    print(f"\n[OK] Evaluator completed.")
    print(f"Summary table:   {METRICS_SUMMARY_FILE}")
    print(f"Pooled accuracy: {POOLED_ACCURACY_FILE}")
    print(f"Paired tests:    {PAIRED_TESTS_FILE}")

    return df_summary, df_pooled, paired_data


def main():
    evaluate()


if __name__ == "__main__":
    main()
