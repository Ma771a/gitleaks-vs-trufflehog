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
    """
    Evaluates whether a detected secret matches a ground truth token.
    Prevents short substrings from matching large secrets accidentally.
    """
    f_clean = clean_secret_value(found_val)
    gt_clean = clean_secret_value(gt_val)

    if not f_clean or not gt_clean:
        return False

    # 1. Exact match
    if f_clean == gt_clean:
        return True

    # 2. Strict substring check: require >= 8 chars and >= 70% length overlap
    min_len = min(len(f_clean), len(gt_clean))
    max_len = max(len(f_clean), len(gt_clean))

    if min_len >= 8 and (min_len / max_len) >= 0.70:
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
    Performs 1-to-1 context-aware matching between findings and ground truth secrets.
    Requires matching file path and valid secret value overlap.
    Returns (TP, FP, FN).
    """
    if not ground_truth_secrets and not findings:
        return 0, 0, 0
    if not ground_truth_secrets and findings:
        return 0, len(findings), 0
    if ground_truth_secrets and not findings:
        return 0, 0, len(ground_truth_secrets)

    matched_gt_indices: Set[int] = set()
    matched_finding_indices: Set[int] = set()

    for f_idx, finding in enumerate(findings):
        found_path = normalize_path(finding.get("file_path", ""))
        found_val = finding.get("secret_value", "")

        for gt_idx, gt in enumerate(ground_truth_secrets):
            if gt_idx in matched_gt_indices:
                continue  # 1-to-1 association: don't double count GT entries

            gt_path = normalize_path(gt.get("file_path", ""))
            gt_val = gt.get("secret_value", "")

            # Verify file context (exact match or path suffix match)
            path_matches = (found_path == gt_path) or (
                found_path.endswith(gt_path) or gt_path.endswith(found_path)
            )

            if path_matches and is_value_match(found_val, gt_val):
                matched_gt_indices.add(gt_idx)
                matched_finding_indices.add(f_idx)
                break

    tp = len(matched_gt_indices)
    fn = len(ground_truth_secrets) - tp
    fp = len(findings) - len(matched_finding_indices)

    return tp, fp, fn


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
        tp, fp, fn = match_findings(gt_secrets, findings)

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
            "true_positives (TP)": acc.tp,
            "false_positives (FP)": acc.fp,
            "false_negatives (FN)": acc.fn,
            "precision": acc.precision,
            "recall": acc.recall,
            "f1_score": acc.f1_score,
            "f2_score": acc.f2_score,
        }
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