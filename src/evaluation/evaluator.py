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
    PARSED_RESULTS_DIR,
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
    """Evaluates all parsed findings against ground truth and compiles metrics."""
    ground_truth_by_repo = load_ground_truth()

    benchmark_meta_file = RESULTS_DIR / "benchmark_runs.json"
    benchmark_meta: Dict[str, Dict[str, Any]] = {}
    if benchmark_meta_file.exists():
        with open(benchmark_meta_file, "r", encoding="utf-8") as f:
            runs_list = json.load(f)
            for item in runs_list:
                key = f"{item['scanner']}_{item['repo_name']}"
                benchmark_meta[key] = item

    summary_rows = []
    finding_files = list(PARSED_RESULTS_DIR.glob("*_findings.json"))

    for fpath in finding_files:
        parts = fpath.name.replace("_findings.json", "").split("_", 1)
        if len(parts) != 2:
            continue
        scanner_name, repo_name = parts[0], parts[1]

        with open(fpath, "r", encoding="utf-8") as f:
            findings = json.load(f)

        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        in_scope = [f for f in findings if not is_out_of_scope(repo_name, f.get("file_path", ""))]
        out_of_scope = len(findings) - len(in_scope)
        tp, fp, fn = match_findings(gt_secrets, in_scope)

        acc = calculate_accuracy_suite(tp, fp, fn)

        meta_key = f"{scanner_name}_{repo_name}"
        meta = benchmark_meta.get(meta_key, {})
        exec_time = meta.get("execution_time_sec", 0.0)

        row = {
            "scanner": scanner_name,
            "repository": repo_name,
            "total_commits": meta.get("total_commits", 0),
            "repo_size_mb": meta.get("repo_size_mb", 0.0),
            "execution_time_sec": exec_time,
            "throughput_commits_sec": meta.get("throughput_commits_per_sec", 0.0),
            "peak_memory_mb": meta.get("peak_memory_mb", 0.0),
            "cicd_overhead_pct": compute_cicd_overhead(exec_time),
            "ground_truth_secrets": len(gt_secrets),
            "detected_findings": len(findings),
            "out_of_scope_findings": out_of_scope,
            "true_positives (TP)": acc.tp,
            "false_positives (FP)": acc.fp,
            "false_negatives (FN)": acc.fn,
            "precision": acc.precision,
            "recall": acc.recall,
            "f1_score": acc.f1_score,
            "f2_score": acc.f2_score,
        }
        if not gt_secrets:
            row["precision"] = row["recall"] = row["f1_score"] = row["f2_score"] = float("nan")
        summary_rows.append(row)

    df = pd.DataFrame(summary_rows)

    if not df.empty:
        df = df.sort_values(by=["repository", "scanner"]).reset_index(drop=True)
        df.to_csv(METRICS_SUMMARY_FILE, index=False)

        print("\n" + "=" * 95)
        print("                                EVALUATION METRICS SUMMARY")
        print("=" * 95)
        table_cols = [
            "scanner", "repository", "execution_time_sec",
            "throughput_commits_sec", "peak_memory_mb", "TP", "FP", "FN", "precision", "recall", "f2_score"
        ]
        display_df = df.rename(columns={
            "true_positives (TP)": "TP",
            "false_positives (FP)": "FP",
            "false_negatives (FN)": "FN",
        })
        print(tabulate(display_df[table_cols], headers="keys", tablefmt="grid", showindex=False))
        print(f"\nFull evaluation metrics exported to: {METRICS_SUMMARY_FILE}")
    else:
        print("No findings evaluated. Please run benchmark first.")

    return df


def main():
    evaluate()


if __name__ == "__main__":
    main()