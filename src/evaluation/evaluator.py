import base64
import json
import re
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd
from tabulate import tabulate

from config import (
    BASE_DIR,
    BENCHMARK_EXTRA_GT_FILE,
    BENCHMARK_RUNS_FILE,
    CLEAN_BASELINE_REPOS,
    COMMIT_DEPTH_TIERS,
    DATA_DIR,
    DISCORDANT_FILE,
    DISAGREEMENT_SUMMARY_FILE,
    ENCODINGS,
    FALSE_POSITIVES_FILE,
    FP_BREAKDOWN_FILE,
    GROUND_TRUTH_FILE,
    METRICS_SUMMARY_FILE,
    PAIRED_TESTS_FILE,
    PARSED_RESULTS_DIR,
    PERFORMANCE_ONLY_REPOS,
    PER_SECRET_FILE,
    POOLED_ACCURACY_FILE,
    SECRET_PATTERNS,
    SHUFFLE_SEED,
)
from src.evaluation.metrics import compute_f_beta, compute_precision, compute_recall
from src.evaluation.stats import (
    bootstrap_ci,
    bootstrap_classification_ci_repos,
    bootstrap_recall_ci_repos,
    hodges_lehmann_paired,
    holm_bonferroni,
    mcnemar_exact,
    wilcoxon_paired,
    wilson_ci,
)

NAN = float("nan")
SYNTH_RE = re.compile(r"^synthetic_repo_(\d+)_commits(?:_s(\d+))?$")


# ------------------------------------------------------------------------------
# Matching Helpers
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


def _try_b64_decode(val: str) -> Optional[str]:
    """Best-effort UTF-8 Base64 decode for matching decoded scanner findings against
    manifests that store the encoded form (e.g. OWASP WrongSecrets k8s YAML)."""
    if len(val) < 8 or len(val) % 4 != 0:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", val):
        return None
    try:
        raw = base64.b64decode(val, validate=True)
        decoded = raw.decode("utf-8").strip()
        if decoded and all(c.isprintable() or c in "\r\n\t" for c in decoded):
            return decoded
    except Exception:
        return None
    return None


def _encode_companion(value: str, encoding: str) -> str:
    if not value or encoding == "plain":
        return value
    raw = value.encode("utf-8")
    if encoding == "base64":
        return base64.b64encode(raw).decode("ascii")
    if encoding == "hex":
        return raw.hex()
    if encoding == "urlencoded":
        return urllib.parse.quote(value, safe="")
    return value


def is_value_match(found_val: str, gt_val: str) -> bool:
    """Evaluates whether a detected secret matches a ground truth token."""
    f_clean = clean_secret_value(found_val)
    gt_clean = clean_secret_value(gt_val)
    if not f_clean or not gt_clean:
        return False
    if f_clean == gt_clean:
        return True

    if "BEGIN RSA PRIVATE KEY" in f_clean and "BEGIN RSA PRIVATE KEY" in gt_clean:
        return True
    if "BEGIN OPENSSH PRIVATE KEY" in f_clean and "BEGIN OPENSSH PRIVATE KEY" in gt_clean:
        return True

    if min(len(f_clean), len(gt_clean)) >= 8:
        if (f_clean in gt_clean) or (gt_clean in f_clean):
            return True

    gt_dec = _try_b64_decode(gt_clean)
    if gt_dec and (f_clean == gt_dec or (min(len(f_clean), len(gt_dec)) >= 8 and (f_clean in gt_dec or gt_dec in f_clean))):
        return True
    f_dec = _try_b64_decode(f_clean)
    if f_dec and (f_dec == gt_clean or (min(len(f_dec), len(gt_clean)) >= 8 and (f_dec in gt_clean or gt_clean in f_dec))):
        return True

    return False


def is_commit_match(found_commit: str, gt_commit: str) -> bool:
    """If both sides know the commit, they must agree (abbreviations tolerated)."""
    if not found_commit or not gt_commit:
        return True
    return found_commit.startswith(gt_commit) or gt_commit.startswith(found_commit)


def resolve_parsed_output_path(raw_path_str: str, scanner_name: str, repo_name: str) -> Path:
    """Resolves persisted parsed finding paths portably across hosts and OSes."""
    norm = str(raw_path_str or "").replace("\\", "/").strip()
    if norm:
        if not PurePosixPath(norm).is_absolute() and ":" not in norm:
            rel_candidate = BASE_DIR / norm
            if rel_candidate.exists():
                return rel_candidate
        direct = Path(raw_path_str)
        if direct.exists():
            return direct
        name = PurePosixPath(norm).name
        if name:
            by_name = PARSED_RESULTS_DIR / name
            if by_name.exists():
                return by_name
    return PARSED_RESULTS_DIR / f"{scanner_name}_{repo_name}_findings.json"


def load_ground_truth() -> Dict[str, List[Dict[str, Any]]]:
    """Loads all ground truth entries (synthetic + benchmark + optional triaged extras)."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for mfile in [GROUND_TRUTH_FILE, DATA_DIR / "benchmark_ground_truth.json", BENCHMARK_EXTRA_GT_FILE]:
        if mfile.exists():
            with open(mfile, "r", encoding="utf-8") as f:
                for entry in json.load(f):
                    grouped.setdefault(entry.get("repo", "unknown"), []).append(entry)
    return grouped


def match_detail(
    ground_truth_secrets: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Tuple[Set[int], List[Dict[str, Any]]]:
    """
    Matches findings to ground truth by normalized path, commit, and secret value.
    Returns (set of matched ground-truth indices, list of unmatched false-positive findings).
    """
    matched_gt: Set[int] = set()
    counted_findings: Set[int] = set()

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

            primary_candidates = [gt.get("secret_value", ""), gt.get("encoded_value", "")]
            matched_primary = any(is_value_match(found_val, c) for c in primary_candidates if c)

            if matched_primary:
                any_match = True
                if gt_idx not in matched_gt:
                    free_gt = gt_idx
                    break
                continue

            comp = gt.get("companion_value", "")
            if comp:
                enc_comp = _encode_companion(comp, gt.get("encoding", "plain"))
                if is_value_match(found_val, comp) or (enc_comp != comp and is_value_match(found_val, enc_comp)):
                    any_match = True

        if free_gt is not None:
            matched_gt.add(free_gt)
            counted_findings.add(f_idx)
        elif any_match:
            counted_findings.add(f_idx)

    fp_findings = [f for i, f in enumerate(findings) if i not in counted_findings]
    return matched_gt, fp_findings


def parse_repo_metadata(repo_name: str) -> Tuple[Any, Any]:
    """Returns (tier, seed). For synthetic: (depth_int, seed_int). For real: ('real', None)."""
    m = SYNTH_RE.match(repo_name)
    if m:
        tier = int(m.group(1))
        seed = int(m.group(2)) if m.group(2) else 42
        return tier, seed
    return "real", None


def is_history_only(gt: Dict[str, Any]) -> bool:
    """A secret is history-only if it was deleted later or is absent at HEAD."""
    return bool(gt.get("is_deleted", False) or not gt.get("present_at_head", True))


def _safe_round(val: float, digits: int = 4) -> float:
    return round(val, digits) if not np.isnan(val) else NAN


def _round_p(p: float) -> float:
    """Rounds a p-value to 6 decimals, keeping 3 significant figures below 1e-6."""
    if np.isnan(p):
        return NAN
    if p == 0.0 or p >= 1e-6:
        return round(p, 6)
    return float(f"{p:.3g}")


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

    synth_detection: Dict[str, Dict[Tuple[str, int], bool]] = {}
    synth_catalog: Dict[Tuple[str, int], Dict[str, Any]] = {}
    synth_repo_counts: Dict[str, List[Tuple[int, int, int]]] = {}

    real_detection: Dict[str, Dict[Tuple[str, int], bool]] = {}
    real_catalog: Dict[Tuple[str, int], Dict[str, Any]] = {}

    false_positive_rows: List[Dict[str, Any]] = []

    for (scanner_name, repo_name), pair_runs in sorted(by_pair.items()):
        ok = [r for r in pair_runs if r.get("status") == "SUCCESS"]
        timed = [r for r in ok if not r.get("warmup", False) and r.get("phase", "timed") != "memory"]

        if not timed:
            continue

        parsed_path = resolve_parsed_output_path(
            timed[-1].get("parsed_output_path", ""),
            scanner_name,
            repo_name,
        )
        findings: List[Dict[str, Any]] = []
        if parsed_path.exists():
            with open(parsed_path, "r", encoding="utf-8") as f:
                findings = json.load(f)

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

        safe_net = np.maximum(net_times, 0.001)
        throughputs = commits / safe_net
        tp_med = float(np.median(throughputs))
        tp_q25, tp_q75 = (float(x) for x in np.percentile(throughputs, [25, 75]))
        tp_iqr = tp_q75 - tp_q25

        mem_runs = [r for r in ok if r.get("phase") == "memory" and r.get("peak_memory_mb", 0.0) > 0]
        if not mem_runs:
            mem_runs = [r for r in ok if r.get("peak_memory_mb", 0.0) > 0]
        ram_vals = [r["peak_memory_mb"] for r in mem_runs]
        if not ram_vals:
            ram_vals = [r.get("peak_memory_mb", 0.0) for r in timed]
        ram_arr = np.array(ram_vals, dtype=float) if ram_vals else np.array([0.0])
        ram_med = float(np.median(ram_arr))
        ram_q25, ram_q75 = (float(x) for x in np.percentile(ram_arr, [25, 75]))
        ram_iqr = ram_q75 - ram_q25
        ram_max = float(np.max(ram_arr))

        tier, seed = parse_repo_metadata(repo_name)
        is_synth = tier != "real"
        gt_secrets = ground_truth_by_repo.get(repo_name, [])
        is_clean = repo_name in CLEAN_BASELINE_REPOS
        is_perf_only = repo_name in PERFORMANCE_ONLY_REPOS or (not is_synth and not is_clean and not gt_secrets)

        if is_perf_only:
            tp_val: Any = NAN
            fp_val: Any = NAN
            fn_val: Any = NAN
            prec, rec, f1, f2 = NAN, NAN, NAN, NAN
        elif is_clean:
            tp_val = 0
            fp_val = len(findings)
            fn_val = 0
            prec, rec, f1, f2 = NAN, NAN, NAN, NAN
            for f_item in findings:
                false_positive_rows.append({
                    "repo_group": "clean_baseline",
                    "repo": repo_name,
                    "scanner": scanner_name,
                    "file_path": normalize_path(f_item.get("file_path", "")),
                    "commit_hash": f_item.get("commit_hash", ""),
                    "line_number": f_item.get("line_number"),
                    "secret_type": f_item.get("secret_type", ""),
                    "secret_preview": clean_secret_value(f_item.get("secret_value", ""))[:80],
                })
        else:
            matched, fp_list = match_detail(gt_secrets, findings)
            tp_val = len(matched)
            fp_val = len(fp_list)
            fn_val = len(gt_secrets) - tp_val
            prec = compute_precision(tp_val, fp_val)
            rec = compute_recall(tp_val, fn_val)
            f1 = compute_f_beta(prec, rec, beta=1.0)
            f2 = compute_f_beta(prec, rec, beta=2.0)

            repo_group = "synthetic" if is_synth else "real_benchmark"
            for f_item in fp_list:
                false_positive_rows.append({
                    "repo_group": repo_group,
                    "repo": repo_name,
                    "scanner": scanner_name,
                    "file_path": normalize_path(f_item.get("file_path", "")),
                    "commit_hash": f_item.get("commit_hash", ""),
                    "line_number": f_item.get("line_number"),
                    "secret_type": f_item.get("secret_type", ""),
                    "secret_preview": clean_secret_value(f_item.get("secret_value", ""))[:80],
                })

            if is_synth:
                synth_repo_counts.setdefault(scanner_name, []).append((tp_val, fp_val, fn_val))
                sc_out = synth_detection.setdefault(scanner_name, {})
                for idx, gt in enumerate(gt_secrets):
                    key = (repo_name, idx)
                    sc_out[key] = idx in matched
                    synth_catalog[key] = gt
            else:
                sc_out = real_detection.setdefault(scanner_name, {})
                for idx, gt in enumerate(gt_secrets):
                    key = (repo_name, idx)
                    sc_out[key] = idx in matched
                    real_catalog[key] = gt

        summary_rows.append({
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
            "findings_count": len(findings),
            "tp": tp_val,
            "fp": fp_val,
            "fn": fn_val,
            "precision": _safe_round(prec),
            "recall": _safe_round(rec),
            "f1": _safe_round(f1),
            "f2": _safe_round(f2),
        })

    df_summary = pd.DataFrame(summary_rows)
    if not df_summary.empty:
        df_summary = df_summary.sort_values(by=["repo", "scanner"]).reset_index(drop=True)
    df_summary.to_csv(METRICS_SUMMARY_FILE, index=False)

    # --------------------------------------------------------------------------
    # 2. Pooled Accuracy Table (results/pooled_accuracy.csv)
    # --------------------------------------------------------------------------
    pooled_rows: List[Dict[str, Any]] = []
    synth_scanners = sorted(synth_detection.keys())
    secret_types = list(SECRET_PATTERNS.keys())
    synth_repos_list = sorted({k[0] for k in synth_catalog})

    subsets_defs = [("global", "synthetic_pooled", lambda k, g: True)]
    for stype in secret_types:
        subsets_defs.append(("secret_type", stype, lambda k, g, s=stype: g.get("secret_type") == s))
    subsets_defs.append(("history_state", "head_present", lambda k, g: not is_history_only(g)))
    subsets_defs.append(("history_state", "history_only", lambda k, g: is_history_only(g)))
    for enc in ["plain", *ENCODINGS]:
        subsets_defs.append(("encoding", enc, lambda k, g, e=enc: g.get("encoding", "plain") == e))

    for scanner in synth_scanners:
        sc_map = synth_detection[scanner]
        synth_sub = df_summary[(df_summary["scanner"] == scanner) & (df_summary["tier"] != "real")]
        total_synth_fp = int(synth_sub["fp"].sum()) if not synth_sub.empty else 0
        cluster_cis = bootstrap_classification_ci_repos(synth_repo_counts.get(scanner, []), seed=SHUFFLE_SEED)

        for category, subset_name, predicate in subsets_defs:
            keys = [k for k, g in synth_catalog.items() if predicate(k, g)]
            n_gt = len(keys)
            if n_gt == 0:
                continue

            outcomes = [sc_map.get(k, False) for k in keys]
            tp = sum(1 for x in outcomes if x)
            fn = n_gt - tp
            r = compute_recall(tp, fn)

            if category == "global":
                fp: Any = total_synth_fp
                p = compute_precision(tp, total_synth_fp)
                p_lo, p_hi = cluster_cis["precision"]
                r_lo, r_hi = cluster_cis["recall"]
                f1 = compute_f_beta(p, r, beta=1.0)
                f2 = compute_f_beta(p, r, beta=2.0)
                f1_lo, f1_hi = cluster_cis["f1"]
                f2_lo, f2_hi = cluster_cis["f2"]
            else:
                fp = NAN
                p, p_lo, p_hi = NAN, NAN, NAN
                f1, f1_lo, f1_hi = NAN, NAN, NAN
                f2, f2_lo, f2_hi = NAN, NAN, NAN

                # Cluster-level (tp, fn) per repository for subset recall CI
                sub_repo_counts: List[Tuple[int, int]] = []
                for r_name in synth_repos_list:
                    r_keys = [k for k in keys if k[0] == r_name]
                    if r_keys:
                        r_tp = sum(1 for k in r_keys if sc_map.get(k, False))
                        sub_repo_counts.append((r_tp, len(r_keys) - r_tp))
                r_lo, r_hi = bootstrap_recall_ci_repos(sub_repo_counts, seed=SHUFFLE_SEED)

            pooled_rows.append({
                "dataset": "synthetic",
                "scanner": scanner,
                "category": category,
                "subset": subset_name,
                "n_ground_truth": n_gt,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": _safe_round(p),
                "precision_ci95_low": _safe_round(p_lo),
                "precision_ci95_high": _safe_round(p_hi),
                "recall": _safe_round(r),
                "recall_ci95_low": _safe_round(r_lo),
                "recall_ci95_high": _safe_round(r_hi),
                "f1": _safe_round(f1),
                "f1_ci95_low": _safe_round(f1_lo),
                "f1_ci95_high": _safe_round(f1_hi),
                "f2": _safe_round(f2),
                "f2_ci95_low": _safe_round(f2_lo),
                "f2_ci95_high": _safe_round(f2_hi),
            })

    # Real-world labeled benchmarks (single repository -> Wilson CI on P/R only; no fake Poisson F1/F2 CI)
    real_repos = sorted({k[0] for k in real_catalog})
    for r_repo in real_repos:
        r_keys = [k for k in real_catalog if k[0] == r_repo]
        for scanner in sorted(real_detection.keys()):
            sc_map = real_detection[scanner]
            if not any(k in sc_map for k in r_keys):
                continue
            outcomes = [sc_map.get(k, False) for k in r_keys]
            tp = sum(1 for x in outcomes if x)
            fn = len(r_keys) - tp
            row_match = df_summary[(df_summary["scanner"] == scanner) & (df_summary["repo"] == r_repo)]
            fp = int(row_match["fp"].iloc[0]) if not row_match.empty else 0

            p = compute_precision(tp, fp)
            r = compute_recall(tp, fn)
            f1 = compute_f_beta(p, r, beta=1.0)
            f2 = compute_f_beta(p, r, beta=2.0)
            p_lo, p_hi = wilson_ci(tp, tp + fp) if (tp + fp) > 0 else (NAN, NAN)
            r_lo, r_hi = wilson_ci(tp, tp + fn)

            pooled_rows.append({
                "dataset": "real_benchmark",
                "scanner": scanner,
                "category": "real_repo",
                "subset": r_repo,
                "n_ground_truth": len(r_keys),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": _safe_round(p),
                "precision_ci95_low": _safe_round(p_lo),
                "precision_ci95_high": _safe_round(p_hi),
                "recall": _safe_round(r),
                "recall_ci95_low": _safe_round(r_lo),
                "recall_ci95_high": _safe_round(r_hi),
                "f1": _safe_round(f1),
                "f1_ci95_low": NAN,
                "f1_ci95_high": NAN,
                "f2": _safe_round(f2),
                "f2_ci95_low": NAN,
                "f2_ci95_high": NAN,
            })

    df_pooled = pd.DataFrame(pooled_rows)
    df_pooled.to_csv(POOLED_ACCURACY_FILE, index=False)

    # --------------------------------------------------------------------------
    # 3. Per-Secret Outcomes, Discordant Secrets & False Positives
    # --------------------------------------------------------------------------
    per_secret_rows: List[Dict[str, Any]] = []
    for ds_name, catalog, det_map in [
        ("synthetic", synth_catalog, synth_detection),
        ("real_benchmark", real_catalog, real_detection),
    ]:
        g_map = det_map.get("gitleaks", {})
        t_map = det_map.get("trufflehog", {})
        for key, gt in sorted(catalog.items()):
            repo_name, gt_idx = key
            tier, seed = parse_repo_metadata(repo_name)
            g_hit = g_map.get(key)
            t_hit = t_map.get(key)
            if g_hit is True and t_hit is True:
                outcome = "both"
            elif g_hit is True and t_hit is False:
                outcome = "only_gitleaks"
            elif g_hit is False and t_hit is True:
                outcome = "only_trufflehog"
            elif g_hit is False and t_hit is False:
                outcome = "neither"
            else:
                outcome = "single_scanner"

            history_state = "history_only" if is_history_only(gt) else "head_present"
            per_secret_rows.append({
                "dataset": ds_name,
                "repo": repo_name,
                "tier": tier,
                "seed": seed,
                "gt_index": gt_idx,
                "file_path": normalize_path(gt.get("file_path", "")),
                "commit_hash": gt.get("commit_hash", ""),
                "secret_type": gt.get("secret_type", ""),
                "encoding": gt.get("encoding", "plain"),
                "history_state": history_state,
                "secret_preview": clean_secret_value(gt.get("secret_value", ""))[:40],
                "gitleaks_detected": g_hit,
                "trufflehog_detected": t_hit,
                "outcome": outcome,
            })

    df_per_secret = pd.DataFrame(per_secret_rows)
    df_per_secret.to_csv(PER_SECRET_FILE, index=False)

    if not df_per_secret.empty:
        df_discordant = df_per_secret[df_per_secret["outcome"].isin(["only_gitleaks", "only_trufflehog"])]
    else:
        df_discordant = df_per_secret
    df_discordant.to_csv(DISCORDANT_FILE, index=False)

    disagree_rows: List[Dict[str, Any]] = []
    if not df_per_secret.empty:
        for (ds_name, stype, enc, hstate), grp in df_per_secret.groupby(
            ["dataset", "secret_type", "encoding", "history_state"], dropna=False
        ):
            both = int((grp["outcome"] == "both").sum())
            b = int((grp["outcome"] == "only_gitleaks").sum())
            c = int((grp["outcome"] == "only_trufflehog").sum())
            neither = int((grp["outcome"] == "neither").sum())
            disagree_rows.append({
                "dataset": ds_name,
                "secret_type": stype,
                "encoding": enc,
                "history_state": hstate,
                "n_secrets": len(grp),
                "both": both,
                "only_gitleaks": b,
                "only_trufflehog": c,
                "neither": neither,
                "mcnemar_p": _round_p(mcnemar_exact(b, c)),
            })
    pd.DataFrame(disagree_rows).to_csv(DISAGREEMENT_SUMMARY_FILE, index=False)

    df_fp = pd.DataFrame(false_positive_rows)
    df_fp.to_csv(FALSE_POSITIVES_FILE, index=False)
    if not df_fp.empty:
        df_fp_break = (
            df_fp.groupby(["repo_group", "repo", "scanner", "secret_type"], dropna=False)
            .size()
            .reset_index(name="fp_count")
            .sort_values(by=["repo_group", "repo", "fp_count"], ascending=[True, True, False])
        )
    else:
        df_fp_break = pd.DataFrame(columns=["repo_group", "repo", "scanner", "secret_type", "fp_count"])
    df_fp_break.to_csv(FP_BREAKDOWN_FILE, index=False)

    # --------------------------------------------------------------------------
    # 4. Paired Tests & Effect Sizes (results/paired_tests.json)
    # --------------------------------------------------------------------------
    paired_data: Dict[str, Any] = {
        "synthetic_paired_metrics_overall": {},
        "synthetic_paired_metrics_by_tier": {},
        "mcnemar_tests": {},
    }

    synth_df = df_summary[df_summary["tier"] != "real"].copy() if not df_summary.empty else pd.DataFrame()
    if not synth_df.empty and {"gitleaks", "trufflehog"}.issubset(set(synth_df["scanner"].unique())):
        pivot = synth_df.pivot(index="repo", columns="scanner")

        def _pair_summary(g_vals: np.ndarray, t_vals: np.ndarray, include_ratio: bool, run_test: bool) -> Dict[str, Any]:
            diffs = t_vals - g_vals
            hl, hl_lo, hl_hi = hodges_lehmann_paired(diffs, seed=SHUFFLE_SEED)
            out: Dict[str, Any] = {
                "n_pairs": int(np.sum(~np.isnan(diffs))),
                "hodges_lehmann": _safe_round(hl),
                "hl_ci95_low": _safe_round(hl_lo),
                "hl_ci95_high": _safe_round(hl_hi),
            }
            if include_ratio:
                log_ratios = np.log(np.maximum(t_vals, 1e-6) / np.maximum(g_vals, 1e-6))
                r_hl, r_lo, r_hi = hodges_lehmann_paired(log_ratios, seed=SHUFFLE_SEED)
                if not np.isnan(r_hl):
                    out["ratio_hl"] = round(float(np.exp(r_hl)), 4)
                    out["ratio_ci95_low"] = round(float(np.exp(r_lo)), 4)
                    out["ratio_ci95_high"] = round(float(np.exp(r_hi)), 4)
            if run_test:
                out["wilcoxon_p"] = _round_p(wilcoxon_paired(diffs))
            return out

        # Single non-redundant Holm-Bonferroni family across 6 distinct metrics (m = 6)
        metric_specs = [
            ("net_time_median_s", "net_time_s", True),
            ("throughput_median_cps", "throughput_cps", True),
            ("peak_ram_median_mb", "peak_ram_mb", True),
            ("recall", "recall", False),
            ("f1", "f1", False),
            ("f2", "f2", False),
        ]

        overall_results: Dict[str, Any] = {}
        raw_p_values: List[float] = []
        labels_order: List[str] = []

        for col, label, include_ratio in metric_specs:
            sub_pair = pivot[col][["gitleaks", "trufflehog"]].dropna()
            g_vals = sub_pair["gitleaks"].to_numpy(dtype=float)
            t_vals = sub_pair["trufflehog"].to_numpy(dtype=float)
            entry = _pair_summary(g_vals, t_vals, include_ratio=include_ratio, run_test=True)
            overall_results[label] = entry
            raw_p_values.append(entry["wilcoxon_p"])
            labels_order.append(label)

        for label, p_adj in zip(labels_order, holm_bonferroni(raw_p_values)):
            overall_results[label]["wilcoxon_p_adjusted"] = _round_p(p_adj)

        paired_data["synthetic_paired_metrics_overall"] = overall_results

        # Per-tier paired summaries (n=5 -> descriptive Hodges-Lehmann only; no Wilcoxon p-values)
        tier_specs = [
            ("net_time_median_s", "net_time_s", True),
            ("throughput_median_cps", "throughput_cps", True),
            ("peak_ram_median_mb", "peak_ram_mb", True),
            ("recall", "recall", False),
            ("f1", "f1", False),
            ("f2", "f2", False),
        ]
        present_tiers = [t for t in COMMIT_DEPTH_TIERS if t in synth_df["tier"].values]
        for tier in present_tiers:
            sub_tier = synth_df[synth_df["tier"] == tier]
            if not {"gitleaks", "trufflehog"}.issubset(set(sub_tier["scanner"].unique())):
                continue
            tier_pivot = sub_tier.pivot(index="repo", columns="scanner")
            tier_dict: Dict[str, Any] = {}
            for col, label, include_ratio in tier_specs:
                sub_pair = tier_pivot[col][["gitleaks", "trufflehog"]].dropna()
                g_vals = sub_pair["gitleaks"].to_numpy(dtype=float)
                t_vals = sub_pair["trufflehog"].to_numpy(dtype=float)
                tier_dict[label] = _pair_summary(g_vals, t_vals, include_ratio=include_ratio, run_test=False)
            paired_data["synthetic_paired_metrics_by_tier"][str(tier)] = tier_dict

        # McNemar Tests (synthetic + separate real_benchmark)
        g_out = synth_detection.get("gitleaks", {})
        t_out = synth_detection.get("trufflehog", {})
        common_keys = [k for k in synth_catalog if k in g_out and k in t_out]

        def compute_mcnemar(keys: List[Tuple[str, int]], g_src: Dict, t_src: Dict) -> Dict[str, Any]:
            b = sum(1 for k in keys if g_src[k] and not t_src[k])
            c = sum(1 for k in keys if t_src[k] and not g_src[k])
            both = sum(1 for k in keys if g_src[k] and t_src[k])
            neither = len(keys) - b - c - both
            return {
                "n_secrets": len(keys),
                "both_detect": both,
                "only_gitleaks": b,
                "only_trufflehog": c,
                "neither": neither,
                "p_value": _round_p(mcnemar_exact(b, c)),
            }

        def _adjust_mcnemar_group(group_dict: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
            keys_order = list(group_dict.keys())
            p_raw = [group_dict[k]["p_value"] for k in keys_order]
            for k, p_adj in zip(keys_order, holm_bonferroni(p_raw)):
                group_dict[k]["p_value_adjusted"] = _round_p(p_adj)
            return group_dict

        paired_data["mcnemar_tests"]["overall"] = compute_mcnemar(common_keys, g_out, t_out)

        head_keys = [k for k in common_keys if not is_history_only(synth_catalog[k])]
        del_keys = [k for k in common_keys if is_history_only(synth_catalog[k])]
        paired_data["mcnemar_tests"]["by_history_state"] = _adjust_mcnemar_group({
            "head_present": compute_mcnemar(head_keys, g_out, t_out),
            "history_only": compute_mcnemar(del_keys, g_out, t_out),
        })

        paired_data["mcnemar_tests"]["by_secret_type"] = _adjust_mcnemar_group({
            stype: compute_mcnemar([k for k in common_keys if synth_catalog[k].get("secret_type") == stype], g_out, t_out)
            for stype in secret_types
        })

        paired_data["mcnemar_tests"]["by_encoding"] = _adjust_mcnemar_group({
            enc: compute_mcnemar([k for k in common_keys if synth_catalog[k].get("encoding", "plain") == enc], g_out, t_out)
            for enc in ["plain", *ENCODINGS]
        })

        rg_out = real_detection.get("gitleaks", {})
        rt_out = real_detection.get("trufflehog", {})
        real_common = [k for k in real_catalog if k in rg_out and k in rt_out]
        if real_common:
            paired_data["mcnemar_tests"]["real_benchmark"] = compute_mcnemar(real_common, rg_out, rt_out)

    with open(PAIRED_TESTS_FILE, "w", encoding="utf-8") as f:
        json.dump(paired_data, f, indent=2)

    # Console display
    print("\n" + "=" * 100)
    print("        METRICS SUMMARY (Sample: First 10 rows)")
    print("=" * 100)
    cols_disp = [
        "scanner", "repo", "tier", "commits", "raw_time_median_s",
        "net_time_median_s", "throughput_median_cps", "findings_count", "fp", "precision", "recall", "f2",
    ]
    if not df_summary.empty:
        print(tabulate(df_summary[cols_disp].head(10), headers="keys", tablefmt="grid", showindex=False))

    print("\n" + "=" * 100)
    print("        POOLED ACCURACY (Repo-Cluster Bootstrap 95% CIs on Synthetic; Wilson CI on Single-Repo Real)")
    print("=" * 100)
    pcols = ["dataset", "scanner", "category", "subset", "n_ground_truth", "tp", "fp", "fn", "precision", "recall", "f1", "f2"]
    if not df_pooled.empty:
        print(tabulate(df_pooled[pcols], headers="keys", tablefmt="grid", showindex=False))

    print("\n[OK] Evaluator completed.")
    print(f"Summary table:        {METRICS_SUMMARY_FILE}")
    print(f"Pooled accuracy:      {POOLED_ACCURACY_FILE}")
    print(f"Paired tests:         {PAIRED_TESTS_FILE}")
    print(f"Discordant secrets:   {DISCORDANT_FILE}")
    print(f"Disagreement summary: {DISAGREEMENT_SUMMARY_FILE}")
    print(f"False positives:      {FALSE_POSITIVES_FILE}")

    return df_summary, df_pooled, paired_data


def main():
    evaluate()


if __name__ == "__main__":
    main()