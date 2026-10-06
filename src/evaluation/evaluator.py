import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd
from tabulate import tabulate

from config import (
    DATA_DIR,
    GROUND_TRUTH_FILE,
    METRICS_SUMMARY_FILE,
    RESULTS_DIR,
)
from src.evaluation.metrics import calculate_accuracy_suite, compute_cicd_overhead


def normalize_path(path_str: str) -> str:
    """Normalizes file paths across different scanner outputs and OS environments."""
    if not path_str:
        return ""
    # Strip container mount prefixes and leading separators
    p = path_str.replace("\\", "/").strip()
    p = re.sub(r"^/repo/", "", p)
    p = re.sub(r"^\./", "", p)
    return p.lstrip("/")


def clean_secret_value(val: str) -> str:
    """Strips wrapping quotes, whitespace, and variable assignment artifacts."""
    if not val:
        return ""
    v = val.strip().strip("'\"`")
    return v


def is_value_match(found_val: str, gt_val: str) -> bool:
    """Evaluates whether a detected secret matches a ground truth token."""
    f_clean = clean_secret_value(found_val)
    gt_clean = clean_secret_value(gt_val)

    if not f_clean or not gt_clean:
        return False

    # 1. Exact match
    if f_clean == gt_clean:
        return True

    # 2. Substring match (require >= 8 chars to avoid coincidental fragments)
    min_len = min(len(f_clean), len(gt_clean))
    if min_len >= 8:
        if (f_clean in gt_clean) or (gt_clean in f_clean):
            return True

    return False


def load_ground_truth() -> Dict[str, List[Dict[str, Any]]]:
    """Loads all ground truth entries (synthetic + benchmark) grouped by repository."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}

    manifest_files = [
        GROUND_TRUTH_FILE,
        DATA_DIR / "benchmark_ground_truth.json",
    ]

    for mfile in manifest_files:
        if mfile.exists():
            with open(mfile, "r", encoding="utf-8") as f:
                entries = json.load(f)
                for entry in entries:
                    repo = entry.get("repo", "unknown")
                    grouped.setdefault(repo, []).append(entry)

    return grouped


def match_findings(
    ground_truth_secrets: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Tuple[int, int, int]:
    """
    Matches findings to ground truth by file path and secret value overlap.
    Repeat hits on an already-matched secret are ignored, not counted as FPs.
    Returns (TP, FP, FN).
    """
    if not ground_truth_secrets and not findings:
        return 0, 0, 0
    if not ground_truth_secrets:
        return 0, len(findings), 0
    if not findings:
        return 0, 0, len(ground_truth_secrets)

    matched_gt: Set[int] = set()
    counted_findings: Set[int] = set()  # true positives plus duplicates

    for f_idx, finding in enumerate(findings):
        found_path = normalize_path(finding.get("file_path", ""))
        found_val = finding.get("secret_value", "")
        free_gt = None
        any_match = False

        for gt_idx, gt in enumerate(ground_truth_secrets):
            gt_path = normalize_path(gt.get("file_path", ""))
            path_ok = bool(found_path and gt_path) and (
                found_path == gt_path
                or found_path.endswith(gt_path)
                or gt_path.endswith(found_path)
            )
            if path_ok and is_value_match(found_val, gt.get("secret_value", "")):
                any_match = True
                if gt_idx not in matched_gt:
                    free_gt = gt_idx
                    break

        if free_gt is not None:
            matched_gt.add(free_gt)
            counted_findings.add(f_idx)
        elif any_match:
            counted_findings.add(f_idx)  # duplicate of an already-matched secret

    tp = len(matched_gt)
    fn = len(ground_truth_secrets) - tp
    fp = len(findings) - len(counted_findings)

    return tp, fp, fn


OUT_OF_SCOPE_MARKERS = ("src/test/", ".adoc", "codex-session-transcript", "RSAprivatekey")


def is_out_of_scope(repo_name: str, path: str) -> bool:
    """Only the curated WrongSecrets ground truth has an exclusion policy.
    On the clean Flask baseline every alert counts as a false positive."""
    if repo_name != "owasp-wrongsecrets":
        return False
    return any(m in path for m in OUT_OF_SCOPE_MARKERS)

def evaluate() -> pd.DataFrame:
    """Evaluates all successful scan runs against ground truth."""
    ground_truth_by_repo = load_ground_truth()

    runs_file = RESULTS_DIR / "benchmark_runs.json"
    if not runs_file.exists():
        print("No benchmark_runs.json found. Please run benchmark first.")
        return pd.DataFrame()
    with open(runs_file, "r", encoding="utf-8") as f:
        runs = json.load(f)

    summary_rows = []
    skipped = []

    for run in runs:
        scanner_name, repo_name = run["scanner"], run["repo_name"]

        # A timed-out / crashed scan is NOT "found nothing". Exclude it explicitly.
        if run.get("status") != "SUCCESS":
            skipped.append(f"{scanner_name} on {repo_name}: {run.get('status')}")
            continue

        with open(run["parsed_output_path"], "r", encoding="utf-8") as f:
            findings = json.load(f)

        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        in_scope = [x for x in findings if not is_out_of_scope(repo_name, x.get("file_path", ""))]
        tp, fp, fn = match_findings(gt_secrets, in_scope)
        acc = calculate_accuracy_suite(tp, fp, fn)
        exec_time = run.get("execution_time_sec", 0.0)

        row = {
            "scanner": scanner_name,
            "repository": repo_name,
            "total_commits": run.get("total_commits", 0),
            "repo_size_mb": run.get("repo_size_mb", 0.0),
            "execution_time_sec": exec_time,
            "throughput_commits_sec": run.get("throughput_commits_per_sec", 0.0),
            "peak_memory_mb": run.get("peak_memory_mb", 0.0),
            "cicd_overhead_pct": compute_cicd_overhead(exec_time),
            "ground_truth_secrets": len(gt_secrets),
            "detected_findings": len(findings),
            "out_of_scope_findings": len(findings) - len(in_scope),
            "tp": acc.tp, "fp": acc.fp, "fn": acc.fn,
            "precision": acc.precision, "recall": acc.recall,
            "f1_score": acc.f1_score, "f2_score": acc.f2_score,
        }
        if not gt_secrets:  # clean baseline: recall/F-scores are undefined
            row["precision"] = row["recall"] = row["f1_score"] = row["f2_score"] = float("nan")
        summary_rows.append(row)

    if skipped:
        print("\nExcluded from metrics (scan did not succeed):")
        for s in skipped:
            print(f"    - {s}")

    df = pd.DataFrame(summary_rows)
    
    if not df.empty:
        df = df.sort_values(by=["repository", "scanner"]).reset_index(drop=True)
        df.to_csv(METRICS_SUMMARY_FILE, index=False)

        print("\n" + "=" * 95)
        print("                                EVALUATION METRICS SUMMARY")
        print("=" * 95)
        table_cols = [
            "scanner", "repository", "execution_time_sec",
            "throughput_commits_sec", "peak_memory_mb", "tp", "fp", "fn", "precision", "recall", "f2_score"
        ]
        print(tabulate(df[table_cols], headers="keys", tablefmt="grid", showindex=False))
        print(f"\nFull evaluation metrics exported to: {METRICS_SUMMARY_FILE}")
    else:
        print("No findings evaluated. Please run benchmark first.")

    return df


def main():
    evaluate()


if __name__ == "__main__":
    main()