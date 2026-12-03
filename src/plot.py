import json
import sys
from typing import Any, Dict, List, Optional

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import scipy.stats as stats
import seaborn as sns

from config import (
    BENCHMARK_RUNS_FILE,
    ENCODINGS,
    FIGURES_DIR,
    METRICS_SUMMARY_FILE,
    PAIRED_TESTS_FILE,
    PLOT_CONFIG,
    POOLED_ACCURACY_FILE,
    SECRET_PATTERNS,
    SHUFFLE_SEED,
)
from src.evaluation.stats import bootstrap_ci

PALETTE = PLOT_CONFIG["palette"]

SC_STYLES = {
    "gitleaks": {"color": PALETTE.get("gitleaks", "#2b5c8f"), "marker": "o", "linestyle": "-", "label": "Gitleaks"},
    "trufflehog": {"color": PALETTE.get("trufflehog", "#d95f02"), "marker": "s", "linestyle": "--", "label": "TruffleHog"},
}

SECRET_TYPE_LABELS = {
    "aws_access_key": "AWS Access Key",
    "github_pat": "GitHub PAT",
    "slack_token": "Slack Token",
    "database_url": "Database URL",
    "generic_private_key": "Generic RSA Key",
}

ENCODING_LABELS = {
    "plain": "Plain",
    "base64": "Base64",
    "hex": "Hex",
    "urlencoded": "URL-Encoded",
}


def apply_plot_style():
    """Sets a publication-grade, colorblind and grayscale friendly visual style."""
    sns.set_theme(style="whitegrid", font=PLOT_CONFIG.get("font_family", "sans-serif"))
    plt.rcParams.update({
        "font.size": 11,
        "axes.labelsize": 11,
        "axes.titlesize": 13,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "legend.fontsize": 10,
        "figure.titlesize": 14,
        "grid.linestyle": ":",
        "grid.alpha": 0.35,
        "axes.edgecolor": "#333333",
        "axes.linewidth": 0.8,
    })


OLD_FIGURES_DIR = FIGURES_DIR / "old_fig"
OLD_FIGURES_DIR.mkdir(parents=True, exist_ok=True)


def _save(stem: str):
    # save figure in png and svg format into old_fig
    for ext in (".png", ".svg"):
        out_file = OLD_FIGURES_DIR / f"{stem}{ext}"
        plt.savefig(out_file, dpi=PLOT_CONFIG.get("dpi", 300), bbox_inches="tight")
    plt.close()
    print(f"    [OK] Saved {stem}.png & {stem}.svg in {OLD_FIGURES_DIR.name}/")


def p_to_stars(p: float) -> str:
    if p < 0.001:
        return "***"
    if p < 0.01:
        return "**"
    if p < 0.05:
        return "*"
    return "ns"


def _synth_counts(df: pd.DataFrame) -> Dict[str, int]:
    synth = df[df["tier"] != "real"]
    n_repos = int(synth["repo"].nunique())
    n_tiers = int(synth["tier"].nunique())
    n_seeds = int(synth["seed"].dropna().nunique()) if "seed" in synth else 0
    return {"n_repos": n_repos, "n_tiers": n_tiers, "n_seeds": n_seeds}


# ==============================================================================
# 1. Execution Time Scaling (Raw vs Net)
# ==============================================================================
def plot_execution_time_scaling(df: pd.DataFrame, meta: Dict[str, Any]):
    synth = df[df["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    synth = synth.sort_values("tier")
    baseline = meta.get("docker_baseline_sec", {})
    counts = _synth_counts(df)
    rng = np.random.default_rng(SHUFFLE_SEED)

    fig, axes = plt.subplots(1, 2, figsize=(14, 6), sharex=True)

    # Left: Raw Wall-Clock Time
    ax = axes[0]
    for sc, style in SC_STYLES.items():
        sub = synth[synth["scanner"] == sc]
        tiers = sorted(sub["tier"].unique())
        meds = [sub[sub["tier"] == t]["raw_time_median_s"].median() for t in tiers]
        q25 = [sub[sub["tier"] == t]["raw_time_median_s"].quantile(0.25) for t in tiers]
        q75 = [sub[sub["tier"] == t]["raw_time_median_s"].quantile(0.75) for t in tiers]

        ax.plot(tiers, meds, color=style["color"], marker=style["marker"],
                linestyle=style["linestyle"], linewidth=2.2, markersize=7, label=style["label"])
        ax.fill_between(tiers, q25, q75, color=style["color"], alpha=0.18)

        jitter = rng.uniform(-8, 8, len(sub))
        ax.scatter(sub["tier"] + jitter, sub["raw_time_median_s"],
                   color=style["color"], alpha=0.35, s=18, edgecolors="none")

        base_s = baseline.get(sc, 0.0)
        if base_s > 0:
            ax.axhline(base_s, color=style["color"], linestyle=":", alpha=0.7,
                       label=f"{style['label']} Startup Baseline ({base_s:.2f}s)")

    ax.set_title("(A) Raw Wall-Clock Time\n(incl. container startup overhead)", weight="bold")
    ax.set_xlabel("Repository Commit Depth")
    ax.set_ylabel("Raw Wall-Clock Duration (s)")
    ax.set_xticks(sorted(synth["tier"].unique()))
    ax.legend(loc="upper left", framealpha=0.9)
    sns.despine(ax=ax)

    # Right: Baseline-Subtracted (Net) Scan Time + Theil-Sen fit
    ax2 = axes[1]
    fit_texts: List[str] = []
    for sc, style in SC_STYLES.items():
        sub = synth[synth["scanner"] == sc]
        tiers = sorted(sub["tier"].unique())
        meds = [sub[sub["tier"] == t]["net_time_median_s"].median() for t in tiers]
        q25 = [sub[sub["tier"] == t]["net_time_median_s"].quantile(0.25) for t in tiers]
        q75 = [sub[sub["tier"] == t]["net_time_median_s"].quantile(0.75) for t in tiers]

        ax2.plot(tiers, meds, color=style["color"], marker=style["marker"],
                 linestyle=style["linestyle"], linewidth=2.2, markersize=7, label=style["label"])
        ax2.fill_between(tiers, q25, q75, color=style["color"], alpha=0.18)

        x_all = sub["tier"].to_numpy(dtype=float)
        y_all = sub["net_time_median_s"].to_numpy(dtype=float)
        res = stats.theilslopes(y_all, x_all, alpha=0.95)
        slope, intercept = res.slope, res.intercept
        r_val, _ = stats.pearsonr(x_all, y_all)
        r2 = r_val ** 2

        x_fit = np.linspace(min(tiers), max(tiers), 50)
        ax2.plot(x_fit, intercept + slope * x_fit, color=style["color"], linestyle=":", alpha=0.85, linewidth=1.5)

        beta_ms = slope * 1000.0
        fit_texts.append(f"{style['label']}: T(n) = {intercept:.3f} + {slope:.5f}n ({beta_ms:.2f} ms/commit, R²={r2:.2f})")

    ax2.set_title("(B) Baseline-Subtracted (Net) Scan Time\n(with Theil-Sen Robust Regression)", weight="bold")
    ax2.set_xlabel("Repository Commit Depth")
    ax2.set_ylabel("Net Scan Time (s)")
    ax2.set_xticks(sorted(synth["tier"].unique()))
    ax2.legend(loc="upper left", framealpha=0.9)
    sns.despine(ax=ax2)

    fig.text(
        0.5, 0.01,
        f"Note: Shaded band = IQR over N={counts['n_seeds']} seeds; points = seed medians. Fits: {'; '.join(fit_texts)}",
        ha="center", fontsize=8.5, style="italic",
    )
    plt.suptitle("Execution Time Scaling & Container Overhead Decomposition", weight="bold", y=1.02)
    plt.tight_layout()
    _save("execution_time_scaling")


# ==============================================================================
# 2. Throughput Comparison & Speedup Ratio
# ==============================================================================
def plot_throughput_comparison(df: pd.DataFrame, paired_tests: Dict[str, Any]):
    synth = df[df["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    tiers = sorted(synth["tier"].unique())
    rng = np.random.default_rng(SHUFFLE_SEED)

    fig, (ax_top, ax_bot) = plt.subplots(2, 1, figsize=(10, 8), sharex=True,
                                         gridspec_kw={"height_ratios": [3, 1.2]})

    for sc, style in SC_STYLES.items():
        sub = synth[synth["scanner"] == sc]
        meds = [sub[sub["tier"] == t]["throughput_median_cps"].median() for t in tiers]
        q25 = [sub[sub["tier"] == t]["throughput_median_cps"].quantile(0.25) for t in tiers]
        q75 = [sub[sub["tier"] == t]["throughput_median_cps"].quantile(0.75) for t in tiers]

        ax_top.plot(tiers, meds, color=style["color"], marker=style["marker"],
                    linestyle=style["linestyle"], linewidth=2.2, markersize=7, label=style["label"])
        ax_top.fill_between(tiers, q25, q75, color=style["color"], alpha=0.18)

        jitter = rng.uniform(-8, 8, len(sub))
        ax_top.scatter(sub["tier"] + jitter, sub["throughput_median_cps"],
                       color=style["color"], alpha=0.35, s=18, edgecolors="none")

    ax_top.set_title("Scanning Throughput by Repository Commit Depth", weight="bold", pad=12)
    ax_top.set_ylabel("Throughput (Commits / Second)")
    ax_top.legend(loc="upper right", framealpha=0.9)
    sns.despine(ax=ax_top)

    pivot = synth.pivot(index=["tier", "seed"], columns="scanner", values="throughput_median_cps").reset_index()
    pivot["speedup"] = pivot["gitleaks"] / np.maximum(pivot["trufflehog"], 0.01)

    speedup_meds, speedup_lo, speedup_hi = [], [], []
    tier_tests = paired_tests.get("synthetic_paired_metrics_by_tier", {})

    for t in tiers:
        s_vals = pivot[pivot["tier"] == t]["speedup"].dropna().to_numpy()
        med = float(np.median(s_vals))
        lo, hi = bootstrap_ci(s_vals, stat_fn=np.median, seed=SHUFFLE_SEED)
        speedup_meds.append(med)
        speedup_lo.append(lo)
        speedup_hi.append(hi)

    yerr = [
        np.maximum(np.array(speedup_meds) - np.array(speedup_lo), 0),
        np.maximum(np.array(speedup_hi) - np.array(speedup_meds), 0),
    ]

    ax_bot.errorbar(tiers, speedup_meds, yerr=yerr, fmt="o-", color="#1f77b4",
                    linewidth=2.0, markersize=6, capsize=4, label="Gitleaks Speedup Ratio")
    ax_bot.axhline(1.0, color="gray", linestyle="--", alpha=0.7, label="Parity (1.0x)")

    for t, med in zip(tiers, speedup_meds):
        t_stat = tier_tests.get(str(t), {}).get("throughput_cps", {})
        p_val = t_stat.get("wilcoxon_p_adjusted", t_stat.get("wilcoxon_p", 1.0))
        stars = p_to_stars(p_val)
        ann = f"{med:.1f}x ({stars})" if stars != "ns" else f"{med:.1f}x"
        ax_bot.annotate(ann, (t, med), xytext=(0, 9), textcoords="offset points",
                        ha="center", fontsize=9, weight="bold")

    ax_bot.set_ylabel("Speedup (x)")
    ax_bot.set_xlabel("Repository Commit Depth")
    ax_bot.set_xticks(tiers)
    ax_bot.legend(loc="upper right", framealpha=0.9)
    sns.despine(ax=ax_bot)

    fig.text(
        0.5, 0.01,
        "Top: Shaded ribbon = IQR; points = seed medians. Bottom: Error bars = 95% bootstrap CI on speedup ratio (per-tier n=5 Wilcoxon is descriptive; min exact p=0.0625).",
        ha="center", fontsize=8.5, style="italic",
    )
    plt.tight_layout()
    _save("throughput_comparison")


# ==============================================================================
# 3. Pooled Accuracy Forest Plot (Precision, Recall, F1, F2)
# ==============================================================================
def plot_accuracy_comparison(df_summary: pd.DataFrame, pooled_df: pd.DataFrame, paired_tests: Dict[str, Any]):
    global_acc = pooled_df[(pooled_df["dataset"] == "synthetic") & (pooled_df["category"] == "global")].copy()
    if global_acc.empty:
        return

    counts = _synth_counts(df_summary)
    metrics = [
        ("precision", "precision_ci95_low", "precision_ci95_high", "Precision\n(95% Wilson CI)"),
        ("recall", "recall_ci95_low", "recall_ci95_high", "Recall (Detection Rate)\n(95% Wilson CI)"),
        ("f1", "f1_ci95_low", "f1_ci95_high", "F1-Score\n(95% Cluster Bootstrap CI)"),
        ("f2", "f2_ci95_low", "f2_ci95_high", "F2-Score (β=2)\n(95% Cluster Bootstrap CI)"),
    ]

    fig, axes = plt.subplots(1, 4, figsize=(15, 5), sharey=True)
    mcnemar_p = paired_tests.get("mcnemar_tests", {}).get("overall", {}).get("p_value", 1.0)
    mcnemar_stars = p_to_stars(mcnemar_p)

    scanners = sorted(global_acc["scanner"].unique())
    y_pos = np.arange(len(scanners))

    for idx, (m_val, m_lo, m_hi, m_label) in enumerate(metrics):
        ax = axes[idx]
        for s_idx, sc in enumerate(scanners):
            row = global_acc[global_acc["scanner"] == sc].iloc[0]
            val, lo, hi = row[m_val], row[m_lo], row[m_hi]
            color = PALETTE.get(sc, "#333333")

            err_lo = max(val - lo, 0)
            err_hi = max(hi - val, 0)

            ax.errorbar(val, s_idx, xerr=[[err_lo], [err_hi]], fmt="o", color=color,
                        markersize=9, capsize=5, elinewidth=2.2, capthick=2.0)
            ax.annotate(f"{val:.3f}\n[{lo:.3f}, {hi:.3f}]", (val, s_idx), xytext=(0, 10),
                        textcoords="offset points", ha="center", fontsize=8.5, weight="bold", color=color)

        ax.set_title(m_label, weight="bold", fontsize=11, pad=12)
        ax.set_xlim(0.0, 1.08)
        ax.set_yticks(y_pos)
        ax.set_yticklabels([s.capitalize() for s in scanners], weight="bold" if idx == 0 else "normal")
        if idx > 0:
            ax.tick_params(left=False)

        if m_val == "recall":
            ax.text(0.5, -0.22, f"McNemar: p={mcnemar_p:.4f} ({mcnemar_stars})",
                    transform=ax.transAxes, ha="center", fontsize=9, weight="bold", color="#d95f02")

        sns.despine(ax=ax)

    n_gt = int(global_acc["n_ground_truth"].iloc[0])
    fig.text(
        0.5, 0.01,
        f"Pooled over N={n_gt} synthetic ground-truth secrets across {counts['n_repos']} repositories ({counts['n_seeds']} seeds × {counts['n_tiers']} tiers). P/R: Wilson 95% CI; F1/F2: repo-cluster bootstrap 95% CI.",
        ha="center", fontsize=9, style="italic",
    )
    plt.suptitle("Pooled Synthetic Classification Accuracy with 95% Confidence Intervals", weight="bold", y=1.03)
    plt.tight_layout()
    _save("accuracy_comparison")


# ==============================================================================
# 4. Recall Stratification (Secret Type, Git History State, Encoding)
# ==============================================================================
def _plot_recall_panel(ax, sub_df: pd.DataFrame, keys: List[str], labels: List[str], title: str):
    x = np.arange(len(keys))
    width = 0.35
    counts = [0] * len(keys)

    for s_idx, sc in enumerate(["gitleaks", "trufflehog"]):
        sub = sub_df[sub_df["scanner"] == sc].set_index("subset")
        vals, err_lo, err_hi = [], [], []
        for k_idx, key in enumerate(keys):
            if key in sub.index:
                row = sub.loc[key]
                v, lo, hi = row["recall"], row["recall_ci95_low"], row["recall_ci95_high"]
                vals.append(v)
                err_lo.append(max(v - lo, 0))
                err_hi.append(max(hi - v, 0))
                counts[k_idx] = int(row["n_ground_truth"])
            else:
                vals.append(0.0)
                err_lo.append(0.0)
                err_hi.append(0.0)

        pos = x + (s_idx - 0.5) * width
        ax.bar(pos, vals, width, yerr=[err_lo, err_hi], capsize=4,
               label=sc.capitalize(), color=PALETTE.get(sc), alpha=0.9)
        for p, v in zip(pos, vals):
            ax.annotate(f"{v:.2f}", (p, v), xytext=(0, 7), textcoords="offset points",
                        ha="center", fontsize=8, weight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels([f"{lbl}\n(n={cnt})" for lbl, cnt in zip(labels, counts)], fontsize=8.5)
    ax.set_ylim(0, 1.18)
    ax.set_title(title, weight="bold", fontsize=11)
    ax.legend(loc="lower right", fontsize=8.5)
    sns.despine(ax=ax)


def plot_recall_stratification(pooled_df: pd.DataFrame, paired_tests: Dict[str, Any]):
    synth_df = pooled_df[pooled_df["dataset"] == "synthetic"].copy()
    st_df = synth_df[synth_df["category"] == "secret_type"]
    hist_df = synth_df[synth_df["category"] == "history_state"]
    enc_df = synth_df[synth_df["category"] == "encoding"]
    if st_df.empty or hist_df.empty:
        return

    has_enc = not enc_df.empty
    ncols = 3 if has_enc else 2
    ratios = [1.5, 0.9, 1.1] if has_enc else [1.4, 1.0]
    fig, axes = plt.subplots(1, ncols, figsize=(18 if has_enc else 14, 5.5), gridspec_kw={"width_ratios": ratios})

    stypes = list(SECRET_PATTERNS.keys())
    st_labels = [SECRET_TYPE_LABELS.get(s, s) for s in stypes]
    _plot_recall_panel(axes[0], st_df, stypes, st_labels, "(A) Recall by Secret Type\n(95% Wilson CI)")
    axes[0].set_ylabel("Recall (Detection Rate)")

    states = ["head_present", "history_only"]
    state_labels = ["Present at HEAD", "History-Only\n(Deleted)"]
    _plot_recall_panel(axes[1], hist_df, states, state_labels, "(B) Recall by Git Lifecycle\n(95% Wilson CI)")
    hist_p = paired_tests.get("mcnemar_tests", {}).get("by_history_state", {}).get("history_only", {}).get("p_value", 1.0)
    axes[1].text(0.5, 0.90, f"History-Only McNemar: p={hist_p:.4f}",
                 transform=axes[1].transAxes, ha="center", fontsize=8.5, weight="bold", color="#d95f02")

    if has_enc:
        encs = ["plain", *ENCODINGS]
        enc_labels = [ENCODING_LABELS.get(e, e) for e in encs]
        _plot_recall_panel(axes[2], enc_df, encs, enc_labels, "(C) Recall by Encoding\n(95% Wilson CI)")

    plt.suptitle("Stratified Detection Recall Diagnostics (Recall-Only Breakdown)", weight="bold", y=1.03)
    plt.tight_layout()
    _save("recall_stratification")


# ==============================================================================
# 5. Paired Differences & Effect Size Diagnostics
# ==============================================================================
def _is_local_binary_run(meta: Optional[Dict[str, Any]]) -> bool:
    """True when benchmark_runs.json was recorded with the local-binary fallback (psutil RSS)."""
    images = (meta or {}).get("images", {})
    return any(
        str(info.get("digest", "")).startswith("local-binary:")
        for info in images.values()
        if isinstance(info, dict)
    )


def plot_paired_differences(df: pd.DataFrame, paired_tests: Dict[str, Any], meta: Optional[Dict[str, Any]] = None):
    synth = df[df["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    counts = _synth_counts(df)

    pivot = synth.pivot(index=["repo", "tier"], columns="scanner").reset_index()
    mem_label = "Δ Peak RSS Memory (MB)" if _is_local_binary_run(meta) else "Δ Peak cgroup Memory (MB)"

    panels = [
        ("net_time_median_s", "net_time_s", "Δ Net Scan Time (s)\n(TruffleHog - Gitleaks)"),
        ("peak_ram_median_mb", "peak_ram_mb", f"{mem_label}\n(TruffleHog - Gitleaks)"),
        ("f2", "f2", "Δ F2-Score (Recall Focus)\n(TruffleHog - Gitleaks)"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(15, 5))
    overall_tests = paired_tests.get("synthetic_paired_metrics_overall", {})
    rng = np.random.default_rng(SHUFFLE_SEED)

    for idx, (col, key, label) in enumerate(panels):
        ax = axes[idx]
        sub = pivot[[("tier", ""), (col, "gitleaks"), (col, "trufflehog")]].dropna()
        diffs = (sub[(col, "trufflehog")] - sub[(col, "gitleaks")]).to_numpy()
        tiers = sub[("tier", "")].to_numpy(dtype=int)

        ax.axhline(0.0, color="gray", linestyle="--", linewidth=1.2, alpha=0.8)
        # Box and per-repository points share x = 0 (seaborn's y-only boxplot and the
        # categorical stripplot used to land on different x slots, leaving the points
        # detached from the box and under the legend). Jitter is seeded for reproducibility.
        ax.boxplot(diffs, positions=[0], widths=0.35, showfliers=False, patch_artist=True,
                   boxprops={"facecolor": "#e0e0e0", "edgecolor": "#555555"},
                   medianprops={"color": "#333333", "linewidth": 1.6},
                   whiskerprops={"color": "#555555"}, capprops={"color": "#555555"})
        tier_levels = sorted(set(int(t) for t in tiers))
        cmap = plt.get_cmap("viridis", max(len(tier_levels), 1))
        jitter = rng.uniform(-0.12, 0.12, len(diffs))
        for t_idx, t_val in enumerate(tier_levels):
            sel = tiers == t_val
            ax.scatter(jitter[sel], diffs[sel], color=cmap(t_idx), s=40, alpha=0.85,
                       edgecolors="none", zorder=3, label=f"{t_val} commits")

        stat = overall_tests.get(key, {})
        hl = stat.get("hodges_lehmann", float(np.median(diffs)))
        hl_lo = stat.get("hl_ci95_low", hl)
        hl_hi = stat.get("hl_ci95_high", hl)

        ax.errorbar(0.35, hl, yerr=[[max(hl - hl_lo, 0)], [max(hl_hi - hl, 0)]],
                    fmt="D", color="#b2182b", markersize=9, capsize=5, elinewidth=2.5,
                    label=f"Hodges-Lehmann\n{hl:.2f} [{hl_lo:.2f}, {hl_hi:.2f}]")

        p_adj = stat.get("wilcoxon_p_adjusted", 1.0)
        r_bi = stat.get("rank_biserial_r", 0.0)
        stars = p_to_stars(p_adj)

        ax.set_title(label, weight="bold", fontsize=11, pad=12)
        ax.set_ylabel(label)
        ax.set_xticks([])
        ax.set_xlim(-0.45, 1.0)
        p_txt = "< 0.0001" if p_adj < 0.0001 else f"= {p_adj:.4f}"
        ax.annotate(f"Wilcoxon padj {p_txt} ({stars})\nRank-Biserial r: {r_bi:.2f}",
                    xy=(0.5, 0.04), xycoords="axes fraction", ha="center",
                    fontsize=9, weight="bold", bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="gray", alpha=0.8))

        ax.legend(loc="center right", fontsize=8.5)
        sns.despine(ax=ax)

    fig.text(
        0.5, 0.01,
        f"Paired differences Δ = TruffleHog - Gitleaks over N={counts['n_repos']} synthetic repositories. Diamonds = Hodges-Lehmann median difference with 95% bootstrap CI.",
        ha="center", fontsize=8.5, style="italic",
    )
    plt.suptitle("Paired Difference & Non-Parametric Effect Size Diagnostics", weight="bold", y=1.03)
    plt.tight_layout()
    _save("paired_differences")


# ==============================================================================
# 6. Peak Memory Consumption Distribution (Docker cgroup incl. page cache)
# ==============================================================================
def plot_memory_footprint(df: pd.DataFrame, meta: Optional[Dict] = None):
    synth = df[df["tier"] != "real"].copy()
    real = df[df["tier"] == "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)

    is_local = _is_local_binary_run(meta)
    mem_ylabel = "Peak RSS Memory (MB)" if is_local else "Peak Memory — cgroup incl. page cache (MB)"

    fig, (ax_left, ax_right) = plt.subplots(1, 2, figsize=(14, 5.5), gridspec_kw={"width_ratios": [1.4, 1.0]})

    sns.boxplot(data=synth, x="tier", y="peak_ram_median_mb", hue="scanner",
                palette=PALETTE, ax=ax_left, width=0.55, showfliers=False)
    sns.stripplot(data=synth, x="tier", y="peak_ram_median_mb", hue="scanner",
                  palette=PALETTE, dodge=True, jitter=0.15, size=6, alpha=0.7, ax=ax_left)

    handles, labels = ax_left.get_legend_handles_labels()
    ax_left.legend(handles[:2], [l.capitalize() for l in labels[:2]], loc="upper left", title="Scanner")

    ax_left.set_title("(A) Synthetic Repositories Memory Scaling", weight="bold")
    ax_left.set_xlabel("Repository Commit Depth")
    ax_left.set_ylabel(mem_ylabel)
    sns.despine(ax=ax_left)

    if not real.empty:
        scanners = sorted(real["scanner"].unique())
        repos = sorted(real["repo"].unique())
        x = np.arange(len(repos))
        width = 0.35

        for s_idx, sc in enumerate(scanners):
            sub = real[real["scanner"] == sc].set_index("repo")
            vals = [sub.loc[r]["peak_ram_median_mb"] if r in sub.index else 0.0 for r in repos]
            pos = x + (s_idx - 0.5) * width
            ax_right.bar(pos, vals, width, label=sc.capitalize(), color=PALETTE.get(sc), alpha=0.9)
            for p, v in zip(pos, vals):
                ax_right.annotate(f"{v:.1f}", (p, v), xytext=(0, 5), textcoords="offset points",
                                  ha="center", fontsize=8.5, weight="bold")

        ax_right.set_xticks(x)
        ax_right.set_xticklabels(repos, rotation=15, ha="right")
        ax_right.set_title("(B) Real-World Repositories Memory Footprint", weight="bold")
        ax_right.set_ylabel(mem_ylabel)
        ax_right.legend(loc="upper left", title="Scanner")
        sns.despine(ax=ax_right)

    fig.text(
        0.5, 0.01,
        "Note: Peak memory median per repo/scanner pair over dedicated monitored runs (process RSS via psutil in local-binary mode, or Docker cgroup).",
        ha="center", fontsize=8.5, style="italic",
    )
    plt.suptitle("Peak Memory Consumption Distribution", weight="bold", y=1.03)
    plt.tight_layout()
    _save("memory_footprint")


# ==============================================================================
# 7. CI/CD Overhead Sensitivity Analysis
# ==============================================================================
def plot_cicd_overhead(df: pd.DataFrame):
    synth = df[df["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    tiers = sorted(synth["tier"].unique())
    counts = _synth_counts(df)

    baselines_sec = [60.0, 120.0, 300.0]
    baseline_labels = ["60s Pipeline (Fast CI)", "120s Pipeline (Standard CI)", "300s Pipeline (Heavy CI)"]

    fig, axes = plt.subplots(1, 3, figsize=(15, 5), sharey=True)

    for idx, (b_sec, b_label) in enumerate(zip(baselines_sec, baseline_labels)):
        ax = axes[idx]
        for sc, style in SC_STYLES.items():
            sub = synth[synth["scanner"] == sc]
            overheads = (sub["raw_time_median_s"] / b_sec) * 100.0

            meds = [overheads[sub["tier"] == t].median() for t in tiers]
            q25 = [overheads[sub["tier"] == t].quantile(0.25) for t in tiers]
            q75 = [overheads[sub["tier"] == t].quantile(0.75) for t in tiers]

            ax.plot(tiers, meds, color=style["color"], marker=style["marker"],
                    linestyle=style["linestyle"], linewidth=2.0, markersize=6, label=style["label"])
            ax.fill_between(tiers, q25, q75, color=style["color"], alpha=0.18)

        ax.axhline(5.0, color="#d62728", linestyle=":", linewidth=1.5, label="5% DevSecOps Budget")

        ax.set_title(b_label, weight="bold", fontsize=11, pad=10)
        ax.set_xlabel("Repository Commit Depth")
        if idx == 0:
            ax.set_ylabel("Pipeline Latency Overhead (%)")
        ax.set_xticks(tiers)
        ax.legend(loc="upper left", fontsize=8.5)
        sns.despine(ax=ax)

    fig.text(
        0.5, 0.01,
        f"Overhead % = (Scanner Wall-Clock Time / Baseline Pipeline Duration) × 100. Shaded ribbon = IQR over N={counts['n_seeds']} seeds; dotted red = 5% latency budget.",
        ha="center", fontsize=8.5, style="italic",
    )
    plt.suptitle("DevSecOps CI/CD Latency Overhead Sensitivity Analysis", weight="bold", y=1.03)
    plt.tight_layout()
    _save("cicd_overhead")


# ==============================================================================
# Main Plot Pipeline
# ==============================================================================
def main():
    if not METRICS_SUMMARY_FILE.exists() or not POOLED_ACCURACY_FILE.exists():
        print("[!] Error: Metrics files not found. Run evaluation first.")
        sys.exit(1)

    df_summary = pd.read_csv(METRICS_SUMMARY_FILE)
    df_pooled = pd.read_csv(POOLED_ACCURACY_FILE)

    paired_tests = {}
    if PAIRED_TESTS_FILE.exists():
        with open(PAIRED_TESTS_FILE, "r", encoding="utf-8") as f:
            paired_tests = json.load(f)

    meta = {}
    if BENCHMARK_RUNS_FILE.exists():
        with open(BENCHMARK_RUNS_FILE, "r", encoding="utf-8") as f:
            runs_data = json.load(f)
            if isinstance(runs_data, dict):
                meta = runs_data.get("meta", {})

    apply_plot_style()
    print(f"Generating 7 publication-grade legacy figures in '{OLD_FIGURES_DIR}' (PNG + SVG)...")

    plot_execution_time_scaling(df_summary, meta)
    plot_throughput_comparison(df_summary, paired_tests)
    plot_accuracy_comparison(df_summary, df_pooled, paired_tests)
    plot_recall_stratification(df_pooled, paired_tests)
    plot_paired_differences(df_summary, paired_tests, meta)
    plot_memory_footprint(df_summary, meta)
    plot_cicd_overhead(df_summary)

    print(f"\n[OK] All 7 legacy figures generated successfully in '{OLD_FIGURES_DIR}'.\n")

    # generate the 7 pecsn diagnostic figures
    from src.plot_pecsn import plot_all_pecsn
    plot_all_pecsn()


if __name__ == "__main__":
    main()