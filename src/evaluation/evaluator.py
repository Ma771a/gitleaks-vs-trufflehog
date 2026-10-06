import itertools
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import numpy as np
import pandas as pd
from tabulate import tabulate

from config import (
    BENCHMARK_RUNS_FILE,
    DATA_DIR,
    GROUND_TRUTH_FILE,
    METRICS_SUMMARY_FILE,
    PAIRED_TESTS_FILE,
    PERFORMANCE_ONLY_REPOS,
    POOLED_ACCURACY_FILE,
)
from src.evaluation.metrics import (
    calculate_accuracy_suite,
    compute_cicd_overhead,
    compute_throughput,
)
from src.evaluation.stats import bootstrap_median_ci, mcnemar_exact, wilson_ci

NAN = float("nan")
SYNTH_RE = re.compile(r"^synthetic_repo_(\d+)_commits_s(\d+)$")


# ------------------------------------------------------------------------------
# Matching
# ------------------------------------------------------------------------------
def normalize_path(path_str: str) -> str:
    """Normalizes file paths across different scanner outputs and OS environments."""
    if not path_str:
        return ""
    p = path_str.replace("\\", "/").strip()
    p = re.sub(r"^/repo/", "", p)
    p = re.sub(r"^\./", "", p)
    return p.lstrip("/")


def clean_secret_value(val: str) -> str:
    """Strips wrapping quotes and whitespace."""
    if not val:
        return ""
    return val.strip().strip("'\"`")


def is_value_match(found_val: str, gt_val: str) -> bool:
    """Evaluates whether a detected secret matches a ground truth token."""
    f_clean = clean_secret_value(found_val)
    gt_clean = clean_secret_value(gt_val)
    if not f_clean or not gt_clean:
        return False
    if f_clean == gt_clean:
        return True
    # Substring match (>= 8 chars to avoid coincidental fragments)
    if min(len(f_clean), len(gt_clean)) >= 8:
        if (f_clean in gt_clean) or (gt_clean in f_clean):
            return True
    return False


def is_commit_match(found_commit: str, gt_commit: str) -> bool:
    """If both sides know the commit, they must agree (abbreviations tolerated).
    The real-world manifest has no commit hashes, so it is path+value only."""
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
    Matches findings to ground truth by EXACT normalized path, commit (when known
    on both sides) and secret value overlap. Repeat hits on an already-matched
    secret are ignored, not counted as FPs.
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
            counted_findings.add(f_idx)  # duplicate of an already-matched secret

    return matched_gt, len(findings) - len(counted_findings)


def match_findings(
    ground_truth_secrets: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Tuple[int, int, int]:
    """Returns (TP, FP, FN)."""
    matched, fp = match_detail(ground_truth_secrets, findings)
    tp = len(matched)
    return tp, fp, len(ground_truth_secrets) - tp


# ------------------------------------------------------------------------------
# Scope policy (documented, and reported with AND without exclusions)
# ------------------------------------------------------------------------------
# Rationale per marker -- document these in the paper:
#   src/test/                    unit-test fixtures, not deployed credentials
#   .adoc                        documentation that quotes example secrets
#   codex-session-transcript     tooling artifact, not application code
#   RSAprivatekey                challenge fixture duplicated outside curated list
OUT_OF_SCOPE_MARKERS = ("src/test/", ".adoc", "codex-session-transcript", "RSAprivatekey")


def is_out_of_scope(repo_name: str, path: str) -> bool:
    """Only the curated WrongSecrets ground truth has an exclusion policy.
    On the clean Flask baseline every alert counts as a false positive."""
    if repo_name != "owasp-wrongsecrets":
        return False
    return any(m in path for m in OUT_OF_SCOPE_MARKERS)


def plot_group_of(repo: str) -> str:
    m = SYNTH_RE.match(repo)
    return f"synthetic_{m.group(1)}" if m else repo


def accuracy_group_of(repo: str) -> str:
    return "synthetic (pooled)" if SYNTH_RE.match(repo) else repo


# ------------------------------------------------------------------------------
# Aggregation
# ------------------------------------------------------------------------------
def build_pooled_table(df: pd.DataFrame) -> pd.DataFrame:
    """Micro-averaged (pooled TP/FP/FN) accuracy per scanner and group, with
    Wilson 95% intervals for precision and recall."""
    acc = df[df["accuracy_valid"]]
    rows = []
    for (scanner, group), g in acc.groupby(["scanner", "accuracy_group"]):
        tp, fp, fn = int(g["tp"].sum()), int(g["fp"].sum()), int(g["fn"].sum())
        gt_n = int(g["ground_truth_secrets"].sum())
        suite = calculate_accuracy_suite(tp, fp, fn)
        p_lo, p_hi = wilson_ci(tp, tp + fp)
        r_lo, r_hi = wilson_ci(tp, tp + fn)
        row = {
            "scanner": scanner, "group": group, "n_repos": len(g),
            "ground_truth_secrets": gt_n, "tp": tp, "fp": fp, "fn": fn,
            "precision": suite.precision, "precision_ci_low": p_lo, "precision_ci_high": p_hi,
            "recall": suite.recall, "recall_ci_low": r_lo, "recall_ci_high": r_hi,
            "f1_score": suite.f1_score, "f2_score": suite.f2_score,
            "gt_deleted": int(g["gt_deleted"].sum()), "tp_deleted": int(g["tp_deleted"].sum()),
        }
        if gt_n == 0:  # clean baseline: only FP count is meaningful
            for k in ("precision", "precision_ci_low", "precision_ci_high", "recall",
                      "recall_ci_low", "recall_ci_high", "f1_score", "f2_score"):
                row[k] = NAN
        rows.append(row)
    return pd.DataFrame(rows)


def paired_tests(outcomes: Dict[str, Dict[Tuple[str, str, int], bool]]) -> List[Dict[str, Any]]:
    """Exact McNemar on per-secret detection outcomes (same secrets, both scanners)."""
    results: List[Dict[str, Any]] = []
    for a, b in itertools.combinations(sorted(outcomes), 2):
        common = set(outcomes[a]) & set(outcomes[b])
        groups = sorted({k[0] for k in common})
        slices = [("ALL", common)] + [(g, {k for k in common if k[0] == g}) for g in groups]
        for label, keys in slices:
            only_a = sum(1 for k in keys if outcomes[a][k] and not outcomes[b][k])
            only_b = sum(1 for k in keys if outcomes[b][k] and not outcomes[a][k])
            both = sum(1 for k in keys if outcomes[a][k] and outcomes[b][k])
            neither = len(keys) - only_a - only_b - both
            results.append({
                "scanner_a": a, "scanner_b": b, "group": label, "n_secrets": len(keys),
                "both_detect": both, "only_a": only_a, "only_b": only_b, "neither": neither,
                "mcnemar_exact_p": round(mcnemar_exact(only_a, only_b), 4),
            })
    return results


def evaluate() -> pd.DataFrame:
    """Evaluates all scan runs against ground truth and aggregates repeats."""
    ground_truth_by_repo = load_ground_truth()

    if not BENCHMARK_RUNS_FILE.exists():
        print("No benchmark_runs.json found. Please run benchmark first.")
        return pd.DataFrame()
    with open(BENCHMARK_RUNS_FILE, "r", encoding="utf-8") as f:
        payload = json.load(f)
    runs = payload if isinstance(payload, list) else payload.get("runs", [])
    meta = {} if isinstance(payload, list) else payload.get("meta", {})
    baseline = meta.get("docker_baseline_sec", {})

    by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for run in runs:
        by_pair.setdefault((run["scanner"], run["repo_name"]), []).append(run)

    summary_rows: List[Dict[str, Any]] = []
    skipped: List[str] = []
    outcomes: Dict[str, Dict[Tuple[str, str, int], bool]] = {}

    for (scanner_name, repo_name), pair_runs in sorted(by_pair.items()):
        ok = [r for r in pair_runs if r.get("status") == "SUCCESS"]
        bad = [r for r in pair_runs if r.get("status") != "SUCCESS"]
        timed = [r for r in ok if not r.get("warmup", False)]

        # A timed-out / crashed scan is NOT "found nothing". Exclude it explicitly.
        if not timed:
            reasons = ", ".join(sorted({str(r.get("status")) for r in bad})) or "no measured runs"
            skipped.append(f"{scanner_name} on {repo_name}: {reasons}")
            continue
        if bad:
            skipped.append(f"{scanner_name} on {repo_name}: {len(bad)} failed run(s) dropped")

        parsed_path = Path(timed[-1]["parsed_output_path"])
        if not parsed_path.exists():
            skipped.append(f"{scanner_name} on {repo_name}: parsed findings file missing")
            continue
        with open(parsed_path, "r", encoding="utf-8") as f:
            findings = json.load(f)

        # ---- performance (median over measured runs) --------------------------
        times = np.array([r["execution_time_sec"] for r in timed], dtype=float)
        t_med = float(np.median(times))
        t_p25, t_p75 = (float(x) for x in np.percentile(times, [25, 75]))
        t_lo, t_hi = bootstrap_median_ci(times)
        commits = timed[-1].get("total_commits", 0)
        size_mb = timed[-1].get("repo_size_mb", 0.0)
        mem_vals = [r["peak_memory_mb"] for r in ok
                    if r.get("memory_monitored", True) and r.get("peak_memory_mb", 0) > 0]
        peak_mem = max(mem_vals) if mem_vals else 0.0
        perf = compute_throughput(commits, size_mb, t_med, peak_mem)

        row: Dict[str, Any] = {
            "scanner": scanner_name,
            "repository": repo_name,
            "plot_group": plot_group_of(repo_name),
            "accuracy_group": accuracy_group_of(repo_name),
            "total_commits": commits,
            "repo_size_mb": size_mb,
            "n_runs": len(timed),
            "n_failed_runs": len(bad),
            "execution_time_sec": round(t_med, 3),
            "time_p25_sec": round(t_p25, 3),
            "time_p75_sec": round(t_p75, 3),
            "time_ci_low_sec": round(t_lo, 3),
            "time_ci_high_sec": round(t_hi, 3),
            "net_time_sec": round(max(t_med - baseline.get(scanner_name, 0.0), 0.0), 3),
            "throughput_commits_sec": perf.throughput_commits_sec,
            "throughput_mb_sec": perf.throughput_mb_sec,
            "peak_memory_mb": perf.peak_memory_mb,
            "cicd_overhead_pct": compute_cicd_overhead(t_med),
            "detected_findings": len(findings),
        }

        # ---- accuracy -----------------------------------------------------------
        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        accuracy_valid = repo_name not in PERFORMANCE_ONLY_REPOS
        row["accuracy_valid"] = accuracy_valid
        row["ground_truth_secrets"] = len(gt_secrets) if accuracy_valid else 0

        in_scope = [x for x in findings if not is_out_of_scope(repo_name, x.get("file_path", ""))]
        row["out_of_scope_findings"] = len(findings) - len(in_scope)

        if accuracy_valid:
            matched, fp = match_detail(gt_secrets, in_scope)
            tp, fn = len(matched), len(gt_secrets) - len(matched)
            acc = calculate_accuracy_suite(tp, fp, fn)
            tp_u, fp_u, fn_u = match_findings(gt_secrets, findings)  # no exclusions
            acc_u = calculate_accuracy_suite(tp_u, fp_u, fn_u)
            p_lo, p_hi = wilson_ci(tp, tp + fp)
            r_lo, r_hi = wilson_ci(tp, tp + fn)
            deleted_idx = {i for i, g in enumerate(gt_secrets) if g.get("present_at_head") is False}
            row.update({
                "tp": tp, "fp": fp, "fn": fn,
                "precision": acc.precision, "recall": acc.recall,
                "f1_score": acc.f1_score, "f2_score": acc.f2_score,
                "precision_ci_low": p_lo, "precision_ci_high": p_hi,
                "recall_ci_low": r_lo, "recall_ci_high": r_hi,
                "fp_unfiltered": fp_u,
                "precision_unfiltered": acc_u.precision, "recall_unfiltered": acc_u.recall,
                "gt_deleted": len(deleted_idx), "tp_deleted": len(matched & deleted_idx),
            })
            if not gt_secrets:  # clean baseline: recall/F-scores are undefined
                for k in ("precision", "recall", "f1_score", "f2_score", "precision_ci_low",
                          "precision_ci_high", "recall_ci_low", "recall_ci_high",
                          "precision_unfiltered", "recall_unfiltered"):
                    row[k] = NAN
            else:
                bucket = outcomes.setdefault(scanner_name, {})
                for idx in range(len(gt_secrets)):
                    bucket[(row["accuracy_group"], repo_name, idx)] = idx in matched
        else:
            row.update({"tp": 0, "fp": 0, "fn": 0, "gt_deleted": 0, "tp_deleted": 0, "fp_unfiltered": 0})
            for k in ("precision", "recall", "f1_score", "f2_score", "precision_ci_low",
                      "precision_ci_high", "recall_ci_low", "recall_ci_high",
                      "precision_unfiltered", "recall_unfiltered"):
                row[k] = NAN

        summary_rows.append(row)

    if skipped:
        print("\nNotes / exclusions:")
        for s in skipped:
            print(f"    - {s}")

    df = pd.DataFrame(summary_rows)
    if df.empty:
        print("No findings evaluated. Please run benchmark first.")
        return df

    df = df.sort_values(by=["repository", "scanner"]).reset_index(drop=True)
    df.to_csv(METRICS_SUMMARY_FILE, index=False)

    pooled = build_pooled_table(df)
    pooled.to_csv(POOLED_ACCURACY_FILE, index=False)
    tests = paired_tests(outcomes)
    with open(PAIRED_TESTS_FILE, "w", encoding="utf-8") as f:
        json.dump(tests, f, indent=2)

    # ---- console report ---------------------------------------------------------
    print("\n" + "=" * 95)
    print("            PER-REPOSITORY RESULTS (non-synthetic; median of measured runs)")
    print("=" * 95)
    real = df[~df["repository"].str.match(SYNTH_RE)]
    cols = ["scanner", "repository", "n_runs", "execution_time_sec", "time_ci_low_sec",
            "time_ci_high_sec", "peak_memory_mb", "tp", "fp", "fn", "precision", "recall", "f2_score"]
    if not real.empty:
        print(tabulate(real[cols], headers="keys", tablefmt="grid", showindex=False))

    print("\n" + "=" * 95)
    print("        POOLED ACCURACY (micro-average, Wilson 95% CI on precision / recall)")
    print("=" * 95)
    if not pooled.empty:
        pcols = ["scanner", "group", "ground_truth_secrets", "tp", "fp", "fn",
                 "precision", "precision_ci_low", "precision_ci_high",
                 "recall", "recall_ci_low", "recall_ci_high", "f2_score"]
        print(tabulate(pooled[pcols], headers="keys", tablefmt="grid", showindex=False))

    if tests:
        print("\n" + "=" * 95)
        print("        PAIRED DETECTION TEST (exact McNemar on per-secret outcomes)")
        print("=" * 95)
        print(tabulate(pd.DataFrame(tests), headers="keys", tablefmt="grid", showindex=False))

    print(f"\nFull per-repo metrics:  {METRICS_SUMMARY_FILE}")
    print(f"Pooled accuracy:        {POOLED_ACCURACY_FILE}")
    print(f"Paired tests:           {PAIRED_TESTS_FILE}")
    return df


def main():
    evaluate()


if __name__ == "__main__":
    main()