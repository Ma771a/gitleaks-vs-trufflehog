import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tabulate import tabulate

from config import (
    BENCHMARK_DATA_DIR,
    CLEAN_BASELINE_REPOS,
    COMMIT_DEPTH_TIERS,
    CUSTOM_PG_CONFIG_FILE,
    CUSTOM_PG_RESULTS_FILE,
    ENCODINGS,
    PARSED_RESULTS_DIR,
    PERFORMANCE_ONLY_REPOS,
    PER_SECRET_FILE,
    SECRET_PATTERNS,
    SHUFFLE_SEED,
    SYNTHETIC_DATA_DIR,
    SYNTHETIC_SEEDS,
)
from src.evaluation.evaluator import load_ground_truth, match_detail
from src.evaluation.metrics import compute_f_beta, compute_precision, compute_recall
from src.evaluation.stats import (
    bootstrap_f_beta_ci,
    bootstrap_f_beta_ci_repos,
    wilson_ci,
)
from src.scanners.gitleaks import GitleaksScanner

PG_RULE_ID = "postgres-connection-uri"


def _round_or_none(val: float, digits: int = 4) -> Optional[float]:
    if val != val:  # NaN check
        return None
    return round(float(val), digits)


def _history_state(gt: Dict[str, Any]) -> str:
    if gt.get("is_deleted", False) or not gt.get("present_at_head", True):
        return "history_only"
    return "head_present"


def score_synthetic_corpus(
    repo_findings: Dict[str, List[Dict[str, Any]]],
    ground_truth_by_repo: Dict[str, List[Dict[str, Any]]],
    trufflehog_detected_map: Optional[Dict[Tuple[str, int], bool]] = None,
) -> Dict[str, Any]:
    """Scores custom-rule Gitleaks findings across synthetic repositories using match_detail()."""
    per_repo: List[Dict[str, Any]] = []
    repo_counts: List[Tuple[int, int, int]] = []
    catalog: Dict[Tuple[str, int], Dict[str, Any]] = {}
    detected: Dict[Tuple[str, int], bool] = {}

    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_findings = 0
    total_pg_hits = 0

    for repo_name in sorted(repo_findings):
        findings = repo_findings[repo_name]
        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        matched, fp_list = match_detail(gt_secrets, findings)

        tp = len(matched)
        fp = len(fp_list)
        fn = len(gt_secrets) - tp
        pg_hits = sum(1 for f in findings if f.get("secret_type") == PG_RULE_ID)

        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_findings += len(findings)
        total_pg_hits += pg_hits
        repo_counts.append((tp, fp, fn))

        per_repo.append({
            "repo": repo_name,
            "n_ground_truth": len(gt_secrets),
            "findings_count": len(findings),
            "postgres_rule_hits": pg_hits,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": _round_or_none(compute_precision(tp, fp)),
            "recall": _round_or_none(compute_recall(tp, fn)),
        })

        for idx, gt in enumerate(gt_secrets):
            key = (repo_name, idx)
            catalog[key] = gt
            detected[key] = idx in matched

    prec = compute_precision(total_tp, total_fp)
    rec = compute_recall(total_tp, total_fn)
    f1 = compute_f_beta(prec, rec, beta=1.0)
    f2 = compute_f_beta(prec, rec, beta=2.0)
    p_lo, p_hi = wilson_ci(total_tp, total_tp + total_fp)
    r_lo, r_hi = wilson_ci(total_tp, total_tp + total_fn)
    f1_lo, f1_hi = bootstrap_f_beta_ci_repos(repo_counts, beta=1.0, seed=SHUFFLE_SEED)
    f2_lo, f2_hi = bootstrap_f_beta_ci_repos(repo_counts, beta=2.0, seed=SHUFFLE_SEED)

    def _subset_rows(group_keys: Sequence[str], extractor) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for label in group_keys:
            keys = [k for k, gt in catalog.items() if extractor(gt) == label]
            n_gt = len(keys)
            tp_s = sum(1 for k in keys if detected[k])
            fn_s = n_gt - tp_s
            r_s = compute_recall(tp_s, fn_s)
            lo_s, hi_s = wilson_ci(tp_s, n_gt)
            out[label] = {
                "n_ground_truth": n_gt,
                "tp": tp_s,
                "fn": fn_s,
                "recall": _round_or_none(r_s),
                "recall_ci95_low": _round_or_none(lo_s),
                "recall_ci95_high": _round_or_none(hi_s),
            }
        return out

    missed = [
        {
            "repo": k[0],
            "gt_index": k[1],
            "secret_type": catalog[k].get("secret_type", ""),
            "encoding": catalog[k].get("encoding", "plain"),
            "history_state": _history_state(catalog[k]),
            "file_path": catalog[k].get("file_path", ""),
            "trufflehog_detected": trufflehog_detected_map.get(k) if trufflehog_detected_map else None,
        }
        for k in sorted(catalog)
        if not detected[k]
    ]

    two_tier: Optional[Dict[str, Any]] = None
    if trufflehog_detected_map:
        common = [k for k in catalog if k in trufflehog_detected_map]
        if common:
            both = sum(1 for k in common if detected[k] and trufflehog_detected_map[k])
            only_gl = sum(1 for k in common if detected[k] and not trufflehog_detected_map[k])
            only_th = sum(1 for k in common if not detected[k] and trufflehog_detected_map[k])
            neither = sum(1 for k in common if not detected[k] and not trufflehog_detected_map[k])
            combined = len(common) - neither
            two_tier = {
                "n_secrets": len(common),
                "both_detect": both,
                "only_gitleaks_custom": only_gl,
                "only_trufflehog": only_th,
                "neither": neither,
                "combined_detected": combined,
                "combined_recall": _round_or_none(combined / len(common)),
            }

    return {
        "n_repos": len(repo_findings),
        "n_ground_truth": len(catalog),
        "findings_count": total_findings,
        "postgres_rule_hits": total_pg_hits,
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "precision": _round_or_none(prec),
        "precision_ci95_low": _round_or_none(p_lo),
        "precision_ci95_high": _round_or_none(p_hi),
        "recall": _round_or_none(rec),
        "recall_ci95_low": _round_or_none(r_lo),
        "recall_ci95_high": _round_or_none(r_hi),
        "f1": _round_or_none(f1),
        "f1_ci95_low": _round_or_none(f1_lo),
        "f1_ci95_high": _round_or_none(f1_hi),
        "f2": _round_or_none(f2),
        "f2_ci95_low": _round_or_none(f2_lo),
        "f2_ci95_high": _round_or_none(f2_hi),
        "by_secret_type": _subset_rows(list(SECRET_PATTERNS.keys()), lambda g: g.get("secret_type", "")),
        "by_encoding": _subset_rows(["plain", *ENCODINGS], lambda g: g.get("encoding", "plain")),
        "by_history_state": _subset_rows(["head_present", "history_only"], _history_state),
        "two_tier_with_trufflehog": two_tier,
        "missed_secrets": missed,
        "per_repo": per_repo,
    }


def score_real_repo(
    repo_name: str,
    findings: List[Dict[str, Any]],
    gt_secrets: List[Dict[str, Any]],
    baseline_findings_count: Optional[int] = None,
) -> Dict[str, Any]:
    """Scores custom-rule Gitleaks findings on a real-world baseline or benchmark repo."""
    pg_hits = sum(1 for f in findings if f.get("secret_type") == PG_RULE_ID)
    is_clean = repo_name in CLEAN_BASELINE_REPOS
    is_perf_only = repo_name in PERFORMANCE_ONLY_REPOS or (not is_clean and not gt_secrets)

    row: Dict[str, Any] = {
        "repo": repo_name,
        "role": "performance_only" if is_perf_only else ("clean_baseline" if is_clean else "labeled_benchmark"),
        "findings_count": len(findings),
        "postgres_rule_hits": pg_hits,
        "baseline_findings_count": baseline_findings_count,
        "delta_findings": (len(findings) - baseline_findings_count) if baseline_findings_count is not None else None,
    }

    if is_perf_only:
        row.update({"tp": None, "fp": None, "fn": None, "precision": None, "recall": None, "f1": None, "f2": None})
        return row

    if is_clean:
        row.update({
            "tp": 0,
            "fp": len(findings),
            "fn": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "f2": None,
        })
        return row

    matched, fp_list = match_detail(gt_secrets, findings)
    tp = len(matched)
    fp = len(fp_list)
    fn = len(gt_secrets) - tp
    prec = compute_precision(tp, fp)
    rec = compute_recall(tp, fn)
    f1 = compute_f_beta(prec, rec, beta=1.0)
    f2 = compute_f_beta(prec, rec, beta=2.0)
    outcomes = [idx in matched for idx in range(len(gt_secrets))]
    p_lo, p_hi = wilson_ci(tp, tp + fp)
    r_lo, r_hi = wilson_ci(tp, tp + fn)
    f1_lo, f1_hi = bootstrap_f_beta_ci(outcomes, fp, beta=1.0, seed=SHUFFLE_SEED)
    f2_lo, f2_hi = bootstrap_f_beta_ci(outcomes, fp, beta=2.0, seed=SHUFFLE_SEED)

    row.update({
        "n_ground_truth": len(gt_secrets),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": _round_or_none(prec),
        "precision_ci95_low": _round_or_none(p_lo),
        "precision_ci95_high": _round_or_none(p_hi),
        "recall": _round_or_none(rec),
        "recall_ci95_low": _round_or_none(r_lo),
        "recall_ci95_high": _round_or_none(r_hi),
        "f1": _round_or_none(f1),
        "f1_ci95_low": _round_or_none(f1_lo),
        "f1_ci95_high": _round_or_none(f1_hi),
        "f2": _round_or_none(f2),
        "f2_ci95_low": _round_or_none(f2_lo),
        "f2_ci95_high": _round_or_none(f2_hi),
    })
    return row


def _load_trufflehog_outcomes() -> Dict[Tuple[str, int], bool]:
    if not PER_SECRET_FILE.exists():
        return {}
    import pandas as pd

    df = pd.read_csv(PER_SECRET_FILE)
    synth = df[df["dataset"] == "synthetic"]
    outcomes: Dict[Tuple[str, int], bool] = {}
    for _, row in synth.iterrows():
        val = row["trufflehog_detected"]
        if pd.isna(val):
            continue
        parsed = val if isinstance(val, bool) else str(val).strip().lower() in {"true", "1", "yes"}
        outcomes[(str(row["repo"]), int(row["gt_index"]))] = parsed
    return outcomes


def _baseline_gitleaks_count(repo_name: str) -> Optional[int]:
    p = PARSED_RESULTS_DIR / f"gitleaks_{repo_name}_findings.json"
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8") as f:
        return len(json.load(f))


def run_evaluation(
    config_path: Path = CUSTOM_PG_CONFIG_FILE,
    output_path: Path = CUSTOM_PG_RESULTS_FILE,
    include_real: bool = True,
    include_flask_history: bool = True,
) -> Dict[str, Any]:
    if not config_path.exists():
        raise FileNotFoundError(f"Custom Gitleaks config not found: {config_path}")

    expected_synth = {
        f"synthetic_repo_{depth}_commits_s{seed}"
        for seed in SYNTHETIC_SEEDS
        for depth in COMMIT_DEPTH_TIERS
    }
    synth_repos = sorted(
        p for p in SYNTHETIC_DATA_DIR.iterdir()
        if p.is_dir() and (p / ".git").exists() and p.name in expected_synth
    ) if SYNTHETIC_DATA_DIR.exists() else []
    missing_synth = sorted(expected_synth - {p.name for p in synth_repos})
    if missing_synth:
        raise RuntimeError(
            f"Missing {len(missing_synth)} synthetic repositories in '{SYNTHETIC_DATA_DIR}' "
            f"(e.g. {missing_synth[0]}). Run 'make data-synthetic' first."
        )

    ground_truth_by_repo = load_ground_truth()
    scanner = GitleaksScanner(config_path=config_path, name="gitleaks")

    synth_findings: Dict[str, List[Dict[str, Any]]] = {}
    for repo in synth_repos:
        synth_findings[repo.name] = scanner.scan_findings(repo)

    trufflehog_map = _load_trufflehog_outcomes()
    synth_summary = score_synthetic_corpus(synth_findings, ground_truth_by_repo, trufflehog_map)

    real_results: List[Dict[str, Any]] = []
    if include_real and BENCHMARK_DATA_DIR.exists():
        real_repos = sorted(
            p for p in BENCHMARK_DATA_DIR.iterdir()
            if p.is_dir() and (p / ".git").exists()
            and (include_flask_history or p.name not in PERFORMANCE_ONLY_REPOS)
        )
        for repo in real_repos:
            findings = scanner.scan_findings(repo)
            real_results.append(
                score_real_repo(
                    repo.name,
                    findings,
                    ground_truth_by_repo.get(repo.name, []),
                    baseline_findings_count=_baseline_gitleaks_count(repo.name),
                )
            )

    payload = {
        "meta": {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "config_path": config_path.relative_to(config_path.parent.parent).as_posix()
            if config_path.is_relative_to(config_path.parent.parent)
            else str(config_path),
            "rule_id": PG_RULE_ID,
            "scanner": scanner.image_info(),
        },
        "synthetic": synth_summary,
        "real_world": real_results,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    return payload


def _fmt_float(val: Optional[float], digits: int = 4) -> str:
    return f"{val:.{digits}f}" if val is not None else "-"


def _print_summary(payload: Dict[str, Any], output_path: Path) -> None:
    s = payload["synthetic"]
    print("\n" + "=" * 90)
    print("  GITLEAKS + CUSTOM POSTGRESQL RULE EVALUATION (WITH --redact=0 & match_detail)")
    print("=" * 90)
    print(
        f"Synthetic Corpus ({s['n_repos']} repos, N={s['n_ground_truth']}): "
        f"TP={s['tp']}, FP={s['fp']}, FN={s['fn']} | "
        f"Precision={_fmt_float(s['precision'])} [{_fmt_float(s['precision_ci95_low'])}, {_fmt_float(s['precision_ci95_high'])}], "
        f"Recall={_fmt_float(s['recall'])} [{_fmt_float(s['recall_ci95_low'])}, {_fmt_float(s['recall_ci95_high'])}], "
        f"F1={_fmt_float(s['f1'])}, F2={_fmt_float(s['f2'])}"
    )
    print(f"Total findings: {s['findings_count']} (custom rule hits: {s['postgres_rule_hits']})")

    for title, key in [
        ("By Secret Type", "by_secret_type"),
        ("By Encoding", "by_encoding"),
        ("By History State", "by_history_state"),
    ]:
        rows = [
            [
                subset,
                vals["n_ground_truth"],
                vals["tp"],
                vals["fn"],
                f"{_fmt_float(vals['recall'])} [{_fmt_float(vals['recall_ci95_low'])}, {_fmt_float(vals['recall_ci95_high'])}]",
            ]
            for subset, vals in s[key].items()
        ]
        print(f"\n--- {title} ---")
        print(tabulate(rows, headers=["Subset", "N", "TP", "FN", "Recall (95% CI)"], tablefmt="grid"))

    if s.get("two_tier_with_trufflehog"):
        tt = s["two_tier_with_trufflehog"]
        print(
            f"\nTwo-Tier Combined Coverage (Custom Gitleaks + TruffleHog): "
            f"{tt['combined_detected']}/{tt['n_secrets']} ({tt['combined_recall'] * 100:.2f}%), "
            f"both={tt['both_detect']}, only_gitleaks={tt['only_gitleaks_custom']}, "
            f"only_trufflehog={tt['only_trufflehog']}, neither={tt['neither']}"
        )

    if payload.get("real_world"):
        print("\n--- Real-World Baselines ---")
        r_rows = [
            [
                r["repo"],
                r["role"],
                r["findings_count"],
                r["postgres_rule_hits"],
                r["delta_findings"] if r["delta_findings"] is not None else "-",
                r["tp"] if r["tp"] is not None else "-",
                r["fp"] if r["fp"] is not None else "-",
                r["fn"] if r["fn"] is not None else "-",
                f"{r['precision']:.4f}" if r["precision"] is not None else "-",
                f"{r['recall']:.4f}" if r["recall"] is not None else "-",
            ]
            for r in payload["real_world"]
        ]
        print(
            tabulate(
                r_rows,
                headers=["Repo", "Role", "Findings", "PG Hits", "Delta vs Default", "TP", "FP", "FN", "Precision", "Recall"],
                tablefmt="grid",
            )
        )

    print(f"\n[OK] Results saved to {output_path}")


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate Gitleaks with the custom PostgreSQL connection URI rule."
    )
    parser.add_argument("--config", type=Path, default=CUSTOM_PG_CONFIG_FILE, help="Path to custom Gitleaks TOML config.")
    parser.add_argument("--output", type=Path, default=CUSTOM_PG_RESULTS_FILE, help="Path to write JSON summary.")
    parser.add_argument("--skip-real", action="store_true", help="Skip real-world repositories.")
    parser.add_argument("--skip-flask-history", action="store_true", help="Skip 5,173-commit flask-history scan.")
    args = parser.parse_args(argv)

    try:
        payload = run_evaluation(
            config_path=args.config,
            output_path=args.output,
            include_real=not args.skip_real,
            include_flask_history=not args.skip_flask_history,
        )
    except Exception as exc:
        print(f"[!] Custom PostgreSQL rule evaluation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    _print_summary(payload, args.output)


if __name__ == "__main__":
    main()
