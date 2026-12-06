"""Unified Benchmark Visualization Suite.

Generates the 8 primary figures in `figures/` (300 DPI PNG & SVG):
1. warmup_convergence: Normalized cold-start vs steady-state settling (Median + IQR)
2. empirical_cdf: Non-parametric eCDFs of Latency and Peak Memory (P50, P95, P99)
3. trade_off_frontier: Dual-axis Throughput vs Peak Memory frontier (Median + IQR)
4. secret_concordance: Secret detection agreement/disagreement breakdown (McNemar)
5. cicd_budget_contour: Parametric CI/CD latency overhead iso-budget curves
6. accuracy_table: Publication summary table reading cluster-bootstrap & Wilson CIs
7. execution_time_distribution: Log-scale boxplots with Max tail markers + CoV strip
8. risk_exposure_heatmap: Residual synthetic secrets missed by both default scanners
"""

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib.lines as mlines
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

from config import (
    BENCHMARK_RUNS_FILE,
    DISAGREEMENT_SUMMARY_FILE,
    FIGURES_DIR,
    METRICS_SUMMARY_FILE,
    PAIRED_TESTS_FILE,
    PLOT_CONFIG,
    POOLED_ACCURACY_FILE,
    SECRET_PATTERNS,
)

PALETTE = PLOT_CONFIG["palette"]

COLOR_GITLEAKS = PALETTE.get("gitleaks", "#2b5c8f")
COLOR_TRUFFLEHOG = PALETTE.get("trufflehog", "#d95f02")
NAVY_HEADER = "#2c3e50"
COLOR_MAX_DIAMOND = "#800080"
COLOR_BUDGET_LINE = "#c0392b"
COLOR_BUDGET_ZONE = "#27ae60"

SC_STYLES = {
    "gitleaks": {
        "color": COLOR_GITLEAKS,
        "marker": "o",
        "linestyle": "-",
        "label": "Gitleaks",
    },
    "trufflehog": {
        "color": COLOR_TRUFFLEHOG,
        "marker": "s",
        "linestyle": "--",
        "label": "TruffleHog",
    },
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


def apply_plot_style() -> None:
    """Sets publication-grade style with clear typography, fine grids, and clean borders."""
    sns.set_theme(style="whitegrid", font=PLOT_CONFIG.get("font_family", "sans-serif"))
    plt.rcParams.update({
        "font.size": 10.5,
        "axes.labelsize": 11,
        "axes.titlesize": 12.5,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "legend.fontsize": 9.5,
        "figure.titlesize": 13.5,
        "grid.linestyle": ":",
        "grid.alpha": 0.40,
        "axes.edgecolor": "#333333",
        "axes.linewidth": 0.85,
    })


def _save(stem: str, output_dir: Optional[Path] = None) -> None:
    """Saves the active figure in both 300 DPI PNG and vector SVG formats."""
    out_dir = output_dir or FIGURES_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in (".png", ".svg"):
        out_file = out_dir / f"{stem}{ext}"
        plt.savefig(out_file, dpi=PLOT_CONFIG.get("dpi", 300), bbox_inches="tight")
    plt.close()
    print(f"    [OK] Saved {stem}.png & {stem}.svg")


def p_to_stars(p: Optional[float]) -> str:
    if p is None or pd.isna(p):
        return "ns"
    if p < 0.001:
        return "***"
    if p < 0.01:
        return "**"
    if p < 0.05:
        return "*"
    return "ns"


def fmt_p_val(p: Optional[float]) -> str:
    if p is None or pd.isna(p):
        return "—"
    if p < 0.001:
        return "p < 0.001"
    return f"p={p:.3f}"


def _filter_timing_runs(runs_data: Dict[str, Any], include_warmup: bool = True) -> pd.DataFrame:
    """Extracts successful non-memory runs from benchmark_runs.json."""
    runs = runs_data.get("runs", [])
    if not runs:
        return pd.DataFrame()
    df = pd.DataFrame(runs)
    if df.empty:
        return df
    if "status" in df.columns:
        df = df[df["status"] == "SUCCESS"]
    if "phase" in df.columns:
        df = df[df["phase"] != "memory"]
    if not include_warmup and "warmup" in df.columns:
        df = df[~df["warmup"]]
    return df.copy()


def _memory_labels(runs_data: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    """Returns (axis_label, footnote_label) matching the actual memory backend used."""
    images = (runs_data or {}).get("meta", {}).get("images", {})
    is_local = any(
        str(info.get("digest", "")).startswith("local-binary:")
        for info in images.values()
        if isinstance(info, dict)
    )
    if is_local:
        return "Peak RSS Memory (MB)", "Peak process RSS (MB)"
    return "Peak Memory — cgroup incl. cache (MB)", "Peak container cgroup RAM (MB)"


# ==============================================================================
# 1. Warm-up Convergence & Cache Settling Analysis (Normalized per Repo)
# ==============================================================================
def plot_warmup_convergence(runs_data: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Plots per-repo normalized execution time (Run_i / steady-state median) with Median + IQR."""
    df_runs = _filter_timing_runs(runs_data, include_warmup=True)
    if df_runs.empty or "execution_time_sec" not in df_runs.columns or "scanner" not in df_runs.columns:
        return

    scanners = ["gitleaks", "trufflehog"]
    fig, axes = plt.subplots(1, 2, figsize=(14, 5.5), sharex=True)

    for idx, sc in enumerate(scanners):
        ax = axes[idx]
        style = SC_STYLES[sc]
        sc_df = df_runs[df_runs["scanner"] == sc].copy()

        # Normalize each repo by its own steady-state median (Runs > 0) so heterogeneous
        # repo sizes (50 commits vs 5,173 commits / WrongSecrets) are commensurable.
        steady_meds = (
            sc_df[sc_df["run_index"] > 0]
            .groupby("repo_name")["execution_time_sec"]
            .median()
            .rename("steady_median")
        )
        sc_df = sc_df.merge(steady_meds, on="repo_name", how="inner")
        sc_df["norm_time"] = sc_df["execution_time_sec"] / np.maximum(sc_df["steady_median"], 1e-6)

        repos = sorted(sc_df["repo_name"].unique())
        run_indices = sorted(sc_df["run_index"].unique())

        for repo in repos:
            repo_runs = sc_df[sc_df["repo_name"] == repo].sort_values("run_index")
            if len(repo_runs) == len(run_indices):
                ax.plot(
                    repo_runs["run_index"],
                    repo_runs["norm_time"],
                    color=style["color"],
                    alpha=0.18,
                    linewidth=1.1,
                    zorder=2,
                )

        meds, q25s, q75s = [], [], []
        for ri in run_indices:
            vals = sc_df[sc_df["run_index"] == ri]["norm_time"].to_numpy()
            if vals.size:
                p25, p50, p75 = np.percentile(vals, [25, 50, 75])
            else:
                p25, p50, p75 = 1.0, 1.0, 1.0
            q25s.append(float(p25))
            meds.append(float(p50))
            q75s.append(float(p75))

        meds_arr = np.array(meds)
        q25_arr = np.array(q25s)
        q75_arr = np.array(q75s)
        yerr = np.vstack([np.maximum(meds_arr - q25_arr, 0.0), np.maximum(q75_arr - meds_arr, 0.0)])

        ax.axhline(1.0, color="#666666", linestyle=":", linewidth=1.2, zorder=3, label="Steady-State Baseline (1.00x)")
        ax.plot(
            run_indices,
            meds_arr,
            color=style["color"],
            linewidth=2.6,
            marker=style["marker"],
            markersize=6.5,
            label="Ensemble Median",
            zorder=5,
        )
        ax.fill_between(
            run_indices,
            q25_arr,
            q75_arr,
            color=style["color"],
            alpha=0.22,
            label="IQR (25th–75th %ile)",
            zorder=4,
        )
        ax.errorbar(
            run_indices,
            meds_arr,
            yerr=yerr,
            fmt="none",
            ecolor=style["color"],
            elinewidth=1.5,
            capsize=4.5,
            capthick=1.3,
            zorder=6,
        )

        ax.axvline(0.5, color=COLOR_BUDGET_LINE, linestyle="--", linewidth=1.5, alpha=0.85, label="Transient Cut-off")
        ax.axvspan(-0.35, 0.5, color="#e74c3c", alpha=0.07, zorder=1)
        ax.axvspan(0.5, 5.35, color="#27ae60", alpha=0.06, zorder=1)

        cold_med = meds_arr[0] if len(meds_arr) > 0 else 1.0
        cold_q25 = q25_arr[0] if len(q25_arr) > 0 else 1.0
        cold_q75 = q75_arr[0] if len(q75_arr) > 0 else 1.0
        overhead_pct = (cold_med - 1.0) * 100.0

        badge_text = (
            f"Run 0 Median: {cold_med:.3f}x\n"
            f"Run 0 IQR: [{cold_q25:.3f}x, {cold_q75:.3f}x]\n"
            f"Median Cold Overhead: {overhead_pct:+.1f}%"
        )
        ax.text(
            0.96,
            0.94,
            badge_text,
            transform=ax.transAxes,
            ha="right",
            va="top",
            fontsize=8.8,
            weight="bold",
            bbox=dict(boxstyle="round,pad=0.4", fc="white", ec=style["color"], alpha=0.92),
            zorder=10,
        )

        min_ghost = float(sc_df["norm_time"].min()) if not sc_df.empty else 0.8
        max_ghost = float(sc_df["norm_time"].max()) if not sc_df.empty else 1.2
        ax.set_ylim(max(0.0, min(0.75, min_ghost * 0.90)), max(1.35, max_ghost * 1.15))

        if max_ghost > 2.0:
            label_y, label_va = 0.48, "center"
            cold_x, steady_x = 0.02, 0.56
        else:
            label_y, label_va = 0.05, "bottom"
            cold_x, steady_x = 0.08, 0.70

        ax.text(
            cold_x,
            label_y,
            "Cold Transient\n(Iteration 0)",
            transform=ax.transAxes,
            ha="left",
            va=label_va,
            fontsize=8.5,
            style="italic",
            color="#c0392b",
            weight="bold",
        )
        ax.text(
            steady_x,
            label_y,
            "Stationary Steady-State\n(Iterations 1–5)",
            transform=ax.transAxes,
            ha="center",
            va=label_va,
            fontsize=8.5,
            style="italic",
            color="#27ae60",
            weight="bold",
        )
        ax.set_xticks(run_indices)
        ax.set_xticklabels(["0 (Cold)" if ri == 0 else str(ri) for ri in run_indices])
        ax.set_xlabel("Benchmark Iteration (Run Index)")
        ax.set_ylabel("Normalized Duration (Run / Repo Steady-State Median)")
        ax.set_title(f"({chr(65 + idx)}) {style['label']} Normalized Warm-up Dynamics", weight="bold")
        ax.legend(loc="upper left", fontsize=8.3, framealpha=0.92)
        sns.despine(ax=ax)

    n_repos_total = df_runs["repo_name"].nunique()
    fig.text(
        0.5,
        0.01,
        f"Note: Each trajectory represents one of N={n_repos_total} repositories normalized by its steady-state median (Runs 1–5); solid line = ensemble median; ribbon & bars = IQR.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Transient Warm-up & Cache Settling Analysis (Normalized Cold vs. Steady-State)", weight="bold", y=1.02)
    plt.tight_layout()
    _save("warmup_convergence", output_dir)


# ==============================================================================
# 2. Empirical Cumulative Distribution Function (eCDF, descriptive only)
# ==============================================================================
def plot_empirical_cdf(runs_data: Dict[str, Any], df_summary: pd.DataFrame, output_dir: Optional[Path] = None) -> None:
    """Generates non-parametric eCDFs of Latency and Peak Memory with P50, P95, P99 markers."""
    measured_runs = _filter_timing_runs(runs_data, include_warmup=False)
    if (
        measured_runs.empty
        or df_summary.empty
        or "execution_time_sec" not in measured_runs.columns
        or "scanner" not in measured_runs.columns
        or "peak_ram_median_mb" not in df_summary.columns
    ):
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 5.5))
    scanners = ["gitleaks", "trufflehog"]

    p50_marker = mlines.Line2D([], [], color="#555555", marker="o", linestyle="None", markersize=6.5, label=r"$P_{50}$ (Median)")
    p95_marker = mlines.Line2D([], [], color="#555555", marker="s", linestyle="None", markersize=6.5, label=r"$P_{95}$ (95th %ile)")
    p99_marker = mlines.Line2D([], [], color="#555555", marker="^", linestyle="None", markersize=6.5, label=r"$P_{99}$ (99th %ile)")

    # Panel (A): Latency eCDF
    ax_lat = axes[0]
    lat_data: Dict[str, np.ndarray] = {}
    lat_lines = {}
    for sc in scanners:
        vals = measured_runs[measured_runs["scanner"] == sc]["execution_time_sec"].dropna().to_numpy()
        lat_data[sc] = np.sort(vals) if len(vals) > 0 else np.array([0.0])

    for sc in scanners:
        style = SC_STYLES[sc]
        vals = lat_data[sc]
        n = len(vals)
        x_step = np.insert(vals, 0, 0.0)
        y_step = np.insert(np.arange(1, n + 1) / n, 0, 0.0)

        (step_line,) = ax_lat.step(
            x_step,
            y_step,
            where="post",
            color=style["color"],
            linewidth=2.4,
            label=f"{style['label']} (N={n})",
        )
        lat_lines[sc] = step_line

        p50, p95, p99 = np.percentile(vals, [50, 95, 99])
        ax_lat.plot(p50, 0.50, marker="o", color=style["color"], markersize=7, zorder=8)
        ax_lat.plot(p95, 0.95, marker="s", color=style["color"], markersize=7, zorder=8)
        ax_lat.plot(p99, 0.99, marker="^", color=style["color"], markersize=7, zorder=8)

    for p_val, ls in [(0.50, ":"), (0.95, "--"), (0.99, "-.")]:
        ax_lat.axhline(p_val, color="#777777", linestyle=ls, linewidth=0.9, alpha=0.7)

    git_p = np.percentile(lat_data["gitleaks"], [50, 95, 99])
    truff_p = np.percentile(lat_data["trufflehog"], [50, 95, 99])
    stats_box = (
        f"Gitleaks:   P50={git_p[0]:.2f}s, P95={git_p[1]:.2f}s, P99={git_p[2]:.2f}s\n"
        f"TruffleHog: P50={truff_p[0]:.2f}s, P95={truff_p[1]:.2f}s, P99={truff_p[2]:.2f}s"
    )
    ax_lat.text(
        0.96,
        0.18,
        stats_box,
        transform=ax_lat.transAxes,
        ha="right",
        va="bottom",
        fontsize=8.5,
        bbox=dict(boxstyle="round,pad=0.4", fc="white", ec="gray", alpha=0.9),
    )

    ax_lat.legend(
        handles=[lat_lines["gitleaks"], lat_lines["trufflehog"], p50_marker, p95_marker, p99_marker],
        loc="center right",
        framealpha=0.92,
        fontsize=8.5,
    )
    ax_lat.set_title("(A) Execution Time Empirical CDF (Latency)", weight="bold")
    ax_lat.set_xlabel("Execution Duration (s)")
    ax_lat.set_ylabel(r"Empirical Cumulative Probability $P(X \leq x)$")
    ax_lat.set_ylim(-0.02, 1.05)
    sns.despine(ax=ax_lat)

    # Panel (B): Peak Memory eCDF
    ax_mem = axes[1]
    mem_data: Dict[str, np.ndarray] = {}
    mem_lines = {}
    for sc in scanners:
        vals = df_summary[df_summary["scanner"] == sc]["peak_ram_median_mb"].dropna().to_numpy()
        mem_data[sc] = np.sort(vals) if len(vals) > 0 else np.array([0.0])

    for sc in scanners:
        style = SC_STYLES[sc]
        vals = mem_data[sc]
        n = len(vals)
        x_step = np.insert(vals, 0, 0.0)
        y_step = np.insert(np.arange(1, n + 1) / n, 0, 0.0)

        (step_line,) = ax_mem.step(
            x_step,
            y_step,
            where="post",
            color=style["color"],
            linewidth=2.4,
            label=f"{style['label']} (N={n})",
        )
        mem_lines[sc] = step_line

        p50, p95, p99 = np.percentile(vals, [50, 95, 99])
        ax_mem.plot(p50, 0.50, marker="o", color=style["color"], markersize=7, zorder=8)
        ax_mem.plot(p95, 0.95, marker="s", color=style["color"], markersize=7, zorder=8)
        ax_mem.plot(p99, 0.99, marker="^", color=style["color"], markersize=7, zorder=8)

    for p_val, ls in [(0.50, ":"), (0.95, "--"), (0.99, "-.")]:
        ax_mem.axhline(p_val, color="#777777", linestyle=ls, linewidth=0.9, alpha=0.7)

    git_pm = np.percentile(mem_data["gitleaks"], [50, 95, 99])
    truff_pm = np.percentile(mem_data["trufflehog"], [50, 95, 99])
    stats_box_m = (
        f"Gitleaks:   P50={git_pm[0]:.1f}MB, P95={git_pm[1]:.1f}MB, P99={git_pm[2]:.1f}MB\n"
        f"TruffleHog: P50={truff_pm[0]:.1f}MB, P95={truff_pm[1]:.1f}MB, P99={truff_pm[2]:.1f}MB"
    )
    ax_mem.text(
        0.96,
        0.18,
        stats_box_m,
        transform=ax_mem.transAxes,
        ha="right",
        va="bottom",
        fontsize=8.5,
        bbox=dict(boxstyle="round,pad=0.4", fc="white", ec="gray", alpha=0.9),
    )

    mem_axis_label, _ = _memory_labels(runs_data)
    ax_mem.legend(
        handles=[mem_lines["gitleaks"], mem_lines["trufflehog"], p50_marker, p95_marker, p99_marker],
        loc="center right",
        framealpha=0.92,
        fontsize=8.5,
    )
    ax_mem.set_title("(B) Peak Memory Empirical CDF (RAM Footprint)", weight="bold")
    ax_mem.set_xlabel(mem_axis_label)
    ax_mem.set_ylabel(r"Empirical Cumulative Probability $P(X \leq x)$")
    ax_mem.set_ylim(-0.02, 1.05)
    sns.despine(ax=ax_mem)

    n_lat = len(lat_data["gitleaks"])
    n_mem = len(mem_data["gitleaks"])
    fig.text(
        0.5,
        0.01,
        f"Descriptive eCDFs across all benchmark targets (Latency: N={n_lat} measured runs per scanner; Memory: N={n_mem} repo medians). Markers denote P50, P95, and P99 percentiles.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Empirical CDF Distributions of Execution Latency and Peak Memory", weight="bold", y=1.02)
    plt.tight_layout()
    _save("empirical_cdf", output_dir)


# ==============================================================================
# 3. Throughput vs Memory Dual-Axis Frontier (Median + IQR)
# ==============================================================================
def plot_trade_off_frontier(
    df_summary: pd.DataFrame,
    runs_data: Optional[Dict[str, Any]] = None,
    output_dir: Optional[Path] = None,
) -> None:
    """Plots dual-axis operating frontiers (Throughput vs RAM) using Median + IQR across seeds."""
    if df_summary.empty or "tier" not in df_summary.columns or "scanner" not in df_summary.columns:
        return

    synth = df_summary[df_summary["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    tiers = sorted(synth["tier"].unique())
    if not tiers:
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 5.5))
    scanners = ["gitleaks", "trufflehog"]
    mem_axis_label, mem_note_label = _memory_labels(runs_data)

    for idx, sc in enumerate(scanners):
        ax1 = axes[idx]
        ax2 = ax1.twinx()
        sub = synth[synth["scanner"] == sc]

        tput_meds, tput_q25, tput_q75 = [], [], []
        ram_meds, ram_q25, ram_q75 = [], [], []

        for t in tiers:
            t_sub = sub[sub["tier"] == t]
            t_vals = t_sub["throughput_median_cps"].dropna().to_numpy()
            if t_vals.size:
                q25, med, q75 = np.percentile(t_vals, [25, 50, 75])
            else:
                q25, med, q75 = 0.0, 0.0, 0.0
            tput_q25.append(float(q25))
            tput_meds.append(float(med))
            tput_q75.append(float(q75))

            r_vals = t_sub["peak_ram_median_mb"].dropna().to_numpy()
            if r_vals.size:
                rq25, rmed, rq75 = np.percentile(r_vals, [25, 50, 75])
            else:
                rq25, rmed, rq75 = 0.0, 0.0, 0.0
            ram_q25.append(float(rq25))
            ram_meds.append(float(rmed))
            ram_q75.append(float(rq75))

        tput_meds_arr = np.array(tput_meds)
        tput_err = np.vstack([
            np.maximum(tput_meds_arr - np.array(tput_q25), 0.0),
            np.maximum(np.array(tput_q75) - tput_meds_arr, 0.0),
        ])
        ram_meds_arr = np.array(ram_meds)
        ram_err = np.vstack([
            np.maximum(ram_meds_arr - np.array(ram_q25), 0.0),
            np.maximum(np.array(ram_q75) - ram_meds_arr, 0.0),
        ])

        line1 = ax1.errorbar(
            tiers,
            tput_meds_arr,
            yerr=tput_err,
            fmt="-o",
            color="#1f77b4",
            linewidth=2.3,
            markersize=7,
            capsize=5,
            capthick=1.6,
            label="Throughput (commits/s)",
            zorder=5,
        )
        ax1.set_xlabel("Repository Commit Depth")
        ax1.set_ylabel("Commit Throughput (commits/s)", color="#1f77b4", weight="bold")
        ax1.tick_params(axis="y", labelcolor="#1f77b4")
        ax1.set_xticks(tiers)

        line2 = ax2.errorbar(
            tiers,
            ram_meds_arr,
            yerr=ram_err,
            fmt="--s",
            color="#d62728",
            linewidth=2.3,
            markersize=7,
            capsize=5,
            capthick=1.6,
            label="Peak Memory (MB)",
            zorder=4,
        )
        ax2.set_ylabel(mem_axis_label, color="#d62728", weight="bold")
        ax2.tick_params(axis="y", labelcolor="#d62728")
        ax2.grid(False)

        max_tput = float(np.max(tput_q75)) if len(tput_q75) > 0 else 100.0
        max_ram = float(np.max(ram_q75)) if len(ram_q75) > 0 else 100.0
        ax1.set_ylim(0, max(10.0, max_tput * 1.32))
        ax2.set_ylim(0, max(10.0, max_ram * 1.38))

        if 500 in tiers:
            knee_t = 500
            knee_idx = tiers.index(knee_t)
            knee_y = tput_meds_arr[knee_idx]
            knee_ram = ram_meds_arr[knee_idx]
            if sc == "gitleaks":
                ax1.annotate(
                    f"500c Median: {knee_y:.0f} c/s\n(RAM flat ~{knee_ram:.0f} MB)",
                    xy=(knee_t, knee_y),
                    xytext=(-80, 28),
                    textcoords="offset points",
                    ha="center",
                    arrowprops=dict(arrowstyle="->", color="#1f77b4", lw=1.5),
                    fontsize=8.5,
                    weight="bold",
                    bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="#1f77b4", alpha=0.95),
                    zorder=10,
                )
            else:
                ax1.annotate(
                    f"500c Median: {knee_y:.0f} c/s\n(RAM flat ~{knee_ram:.0f} MB)",
                    xy=(knee_t, knee_y),
                    xytext=(40, -38),
                    textcoords="offset points",
                    ha="center",
                    arrowprops=dict(arrowstyle="->", color="#1f77b4", lw=1.5),
                    fontsize=8.5,
                    weight="bold",
                    bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="#1f77b4", alpha=0.95),
                    zorder=10,
                )

        lines = [line1, line2]
        labels = [l.get_label() for l in lines]
        ax1.legend(lines, labels, loc="upper left", fontsize=8.5, framealpha=0.92)
        ax1.set_title(
            f"({chr(65 + idx)}) {SC_STYLES[sc]['label']} Frontier (Dual-Axis Scaling)",
            weight="bold",
        )
        sns.despine(ax=ax1, right=False)

    fig.text(
        0.5,
        0.01,
        f"Left Axis (Blue): Median commit throughput (commits/s); Right Axis (Red): {mem_note_label}. Error bars denote IQR across N=5 seeds per tier.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Dual-Axis Operating Frontier: Commit Throughput vs. Peak Memory Footprint", weight="bold", y=1.02)
    plt.tight_layout()
    _save("trade_off_frontier", output_dir)


# ==============================================================================
# 4. Secret Concordance & Discordance Contingency Matrix
# ==============================================================================
def plot_secret_concordance(df_disagreement: pd.DataFrame, paired_tests: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Stacked bar charts showing detection agreement/disagreement breakdown with McNemar test annotations."""
    if df_disagreement.empty or "dataset" not in df_disagreement.columns or "secret_type" not in df_disagreement.columns:
        return

    mcnemar_data = paired_tests.get("mcnemar_tests", {})
    fig, axes = plt.subplots(1, 2, figsize=(15, 6), gridspec_kw={"width_ratios": [1.3, 1.0]})

    colors = {
        "both": "#2b5c8f",
        "only_gitleaks": "#4a90e2",
        "only_trufflehog": "#e67e22",
        "neither": "#c0392b",
    }
    category_labels = ["Both Detected", "Gitleaks Only", "TruffleHog Only", "Missed by Both"]

    # Panel (A): Secret Pattern Category
    ax_st = axes[0]
    st_types = list(SECRET_PATTERNS.keys())
    st_labels = [SECRET_TYPE_LABELS.get(s, s) for s in st_types]

    st_df = df_disagreement[df_disagreement["dataset"] == "synthetic"].copy()
    st_grouped = st_df.groupby("secret_type")[["both", "only_gitleaks", "only_trufflehog", "neither", "n_secrets"]].sum()

    x = np.arange(len(st_types))
    bottoms = np.zeros(len(st_types))

    for cat in ["both", "only_gitleaks", "only_trufflehog", "neither"]:
        counts = np.array([st_grouped.loc[s, cat] if s in st_grouped.index else 0 for s in st_types], dtype=float)
        totals = np.array([st_grouped.loc[s, "n_secrets"] if s in st_grouped.index else 1 for s in st_types], dtype=float)
        pcts = (counts / np.maximum(totals, 1)) * 100.0

        bars = ax_st.bar(
            x,
            pcts,
            bottom=bottoms,
            color=colors[cat],
            width=0.55,
            edgecolor="white",
            linewidth=0.8,
            label=dict(zip(["both", "only_gitleaks", "only_trufflehog", "neither"], category_labels))[cat],
        )

        for i, (b, pct) in enumerate(zip(bars, pcts)):
            if pct >= 7.0:
                ax_st.text(
                    b.get_x() + b.get_width() / 2,
                    bottoms[i] + pct / 2,
                    f"{pct:.1f}%",
                    ha="center",
                    va="center",
                    color="white",
                    fontsize=8.5,
                    weight="bold",
                )
        bottoms += pcts

    st_mcnemar = mcnemar_data.get("by_secret_type", {})
    for i, s in enumerate(st_types):
        tot = int(st_grouped.loc[s, "n_secrets"]) if s in st_grouped.index else 0
        entry = st_mcnemar.get(s, {})
        p_val = entry.get("p_value_adjusted", entry.get("p_value", 1.0))
        stars = p_to_stars(p_val)
        p_str = fmt_p_val(p_val)
        ax_st.text(x[i], 102, f"N={tot}\n{p_str}\n({stars})", ha="center", va="bottom", fontsize=8, weight="bold")

    ax_st.set_xticks(x)
    ax_st.set_xticklabels(st_labels, fontsize=9.5)
    ax_st.set_ylabel("Share of Ground-Truth Secrets (%)")
    ax_st.set_ylim(0, 132)
    ax_st.set_title("(A) Concordance by Secret Pattern Category (N=1,622)", weight="bold")
    ax_st.legend(loc="lower right", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_st)

    # Panel (B): Encoding Scheme
    ax_enc = axes[1]
    enc_keys = ["plain", "base64", "hex", "urlencoded"]
    enc_labels = [ENCODING_LABELS.get(e, e) for e in enc_keys]

    enc_grouped = st_df.groupby("encoding")[["both", "only_gitleaks", "only_trufflehog", "neither", "n_secrets"]].sum()
    x_enc = np.arange(len(enc_keys))
    bottoms_enc = np.zeros(len(enc_keys))

    for cat in ["both", "only_gitleaks", "only_trufflehog", "neither"]:
        counts = np.array([enc_grouped.loc[e, cat] if e in enc_grouped.index else 0 for e in enc_keys], dtype=float)
        totals = np.array([enc_grouped.loc[e, "n_secrets"] if e in enc_grouped.index else 1 for e in enc_keys], dtype=float)
        pcts = (counts / np.maximum(totals, 1)) * 100.0

        bars = ax_enc.bar(
            x_enc,
            pcts,
            bottom=bottoms_enc,
            color=colors[cat],
            width=0.55,
            edgecolor="white",
            linewidth=0.8,
        )

        for i, (b, pct) in enumerate(zip(bars, pcts)):
            if pct >= 7.0:
                ax_enc.text(
                    b.get_x() + b.get_width() / 2,
                    bottoms_enc[i] + pct / 2,
                    f"{pct:.1f}%",
                    ha="center",
                    va="center",
                    color="white",
                    fontsize=8.5,
                    weight="bold",
                )
        bottoms_enc += pcts

    enc_mcnemar = mcnemar_data.get("by_encoding", {})
    for i, e in enumerate(enc_keys):
        tot = int(enc_grouped.loc[e, "n_secrets"]) if e in enc_grouped.index else 0
        entry = enc_mcnemar.get(e, {})
        p_val = entry.get("p_value_adjusted", entry.get("p_value", 1.0))
        stars = p_to_stars(p_val)
        p_str = fmt_p_val(p_val)
        ax_enc.text(x_enc[i], 102, f"N={tot}\n{p_str}\n({stars})", ha="center", va="bottom", fontsize=8, weight="bold")

    ax_enc.set_xticks(x_enc)
    ax_enc.set_xticklabels(enc_labels, fontsize=9.5)
    ax_enc.set_ylabel("Share of Ground-Truth Secrets (%)")
    ax_enc.set_ylim(0, 132)
    ax_enc.set_title("(B) Concordance by Encoding Transformation", weight="bold")
    sns.despine(ax=ax_enc)

    fig.text(
        0.5,
        0.01,
        "Stacked breakdown: Concordant detections (Navy), Gitleaks-only (Light Blue), TruffleHog-only (Orange), Missed by both (Crimson). Annotations show N and Holm-Bonferroni adjusted McNemar p-values (* p<0.05, ** p<0.01, *** p<0.001).",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Secret Detection Concordance & Discordance Contingency Breakdown", weight="bold", y=1.02)
    plt.tight_layout()
    _save("secret_concordance", output_dir)


# ==============================================================================
# 5. Parametric CI/CD Budget Iso-Overhead Contour
# ==============================================================================
def plot_cicd_budget_contour(df_summary: pd.DataFrame, output_dir: Optional[Path] = None) -> None:
    """Plots continuous parametric curves of scanner overhead % vs baseline CI/CD pipeline duration."""
    if df_summary.empty or "tier" not in df_summary.columns or "scanner" not in df_summary.columns:
        return

    synth = df_summary[df_summary["tier"] != "real"].copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    tiers = sorted(synth["tier"].unique())
    if not tiers:
        return

    fig, ax = plt.subplots(figsize=(12, 6.5))
    max_observed_overhead = 0.0
    target_tier = 1000 if 1000 in tiers else tiers[-1]

    g_target_sub = synth[(synth["scanner"] == "gitleaks") & (synth["tier"] == target_tier)]
    th_target_sub = synth[(synth["scanner"] == "trufflehog") & (synth["tier"] == target_tier)]
    g_target_t = float(g_target_sub["raw_time_median_s"].median()) if not g_target_sub.empty else 0.5
    th_target_t = float(th_target_sub["raw_time_median_s"].median()) if not th_target_sub.empty else 1.0
    max_crossing = max(g_target_t, th_target_t) / 0.05
    x_max = max(600.0, float(math.ceil((max_crossing + 60.0) / 60.0) * 60.0))
    pipe_durations = np.linspace(30.0, x_max, 500)

    ax.axhspan(0.0, 5.0, color=COLOR_BUDGET_ZONE, alpha=0.12, label="Permissible Budget Zone (≤ 5% Overhead)", zorder=1)
    ax.axhline(5.0, color=COLOR_BUDGET_LINE, linestyle=":", linewidth=2.0, label="DevSecOps Latency Budget (5%)", zorder=3)

    git_shades = ["#9ecae1", "#6baed6", "#3182bd", "#08519c"]
    truff_shades = ["#fdd0a2", "#fdae6b", "#e6550d", "#a63603"]

    for t_idx, t in enumerate(tiers):
        g_sub = synth[(synth["scanner"] == "gitleaks") & (synth["tier"] == t)]
        g_time = float(g_sub["raw_time_median_s"].median()) if not g_sub.empty else 0.5
        g_overhead = (g_time / pipe_durations) * 100.0
        max_observed_overhead = max(max_observed_overhead, float(g_overhead[0]))

        ax.plot(
            pipe_durations,
            g_overhead,
            color=git_shades[t_idx % len(git_shades)],
            linestyle="-",
            linewidth=2.2,
            label=f"Gitleaks ({t} commits, T={g_time:.2f}s)",
            zorder=6,
        )

        th_sub = synth[(synth["scanner"] == "trufflehog") & (synth["tier"] == t)]
        th_time = float(th_sub["raw_time_median_s"].median()) if not th_sub.empty else 1.0
        th_overhead = (th_time / pipe_durations) * 100.0
        max_observed_overhead = max(max_observed_overhead, float(th_overhead[0]))

        ax.plot(
            pipe_durations,
            th_overhead,
            color=truff_shades[t_idx % len(truff_shades)],
            linestyle="--",
            linewidth=2.2,
            label=f"TruffleHog ({t} commits, T={th_time:.2f}s)",
            zorder=5,
        )

        if t == target_tier:
            crossing_th = th_time / 0.05
            crossing_g = g_time / 0.05
            if crossing_th > 350.0:
                th_offset, g_offset = (-55, 88), (-105, 36)
            else:
                th_offset, g_offset = (24, 30), (24, 82)

            ax.plot(crossing_th, 5.0, marker="o", color=truff_shades[t_idx % len(truff_shades)], markersize=8, zorder=10)
            ax.annotate(
                f"TruffleHog ({t}c):\nNeeds ≥ {crossing_th:.1f}s pipeline\nfor ≤ 5% budget",
                xy=(crossing_th, 5.0),
                xytext=th_offset,
                textcoords="offset points",
                arrowprops=dict(arrowstyle="->", color=truff_shades[t_idx % len(truff_shades)], lw=1.5),
                fontsize=8.5,
                weight="bold",
                bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=truff_shades[t_idx % len(truff_shades)], alpha=0.95),
                zorder=10,
            )

            ax.plot(crossing_g, 5.0, marker="o", color=git_shades[t_idx % len(git_shades)], markersize=8, zorder=10)
            ax.annotate(
                f"Gitleaks ({t}c):\nNeeds ≥ {crossing_g:.1f}s pipeline\nfor ≤ 5% budget",
                xy=(crossing_g, 5.0),
                xytext=g_offset,
                textcoords="offset points",
                arrowprops=dict(arrowstyle="->", color=git_shades[t_idx % len(git_shades)], lw=1.5),
                fontsize=8.5,
                weight="bold",
                bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=git_shades[t_idx % len(git_shades)], alpha=0.95),
                zorder=10,
            )

    ax.text(
        x_max * 0.50,
        1.6,
        "Acceptable CI/CD Overhead Zone (≤ 5%)",
        ha="center",
        va="center",
        color="#1e7e34",
        weight="bold",
        fontsize=9.5,
        bbox=dict(boxstyle="round,pad=0.3", fc="#e8f5e9", ec="#28a745", alpha=0.9),
        zorder=8,
    )

    ax.set_xlim(25, x_max + 15)
    ax.set_ylim(0, max(16.5, max_observed_overhead * 1.30))
    ax.set_xticks([30, 60] + list(range(120, int(x_max) + 1, 60)))
    ax.set_xlabel("Baseline Pipeline Duration Before Secret Scan (seconds)")
    ax.set_ylabel("Pipeline Latency Overhead (%)")
    ax.set_title("Parametric CI/CD Budget Iso-Overhead Contour Analysis", weight="bold", pad=12)

    leg = ax.legend(
        loc="upper right",
        ncol=2,
        fontsize=8.5,
        framealpha=0.92,
        title="Scanner & Commit Depth Profiles",
        title_fontsize=9,
    )
    leg.get_frame().set_linewidth(0.8)
    sns.despine(ax=ax)

    fig.text(
        0.5,
        0.01,
        "Overhead % = (Scanner Raw Wall-Clock Latency / Baseline Pipeline Duration) × 100. Shaded green band = DevSecOps recommended budget threshold (≤ 5% overhead).",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.tight_layout()
    _save("cicd_budget_contour", output_dir)


# ==============================================================================
# 6. Formatted Matplotlib Publication Summary Table (reads CIs directly)
# ==============================================================================
def plot_accuracy_table(df_pooled: pd.DataFrame, paired_tests: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Generates a formatted Matplotlib summary table reading precomputed CIs from pooled_accuracy.csv."""
    if df_pooled.empty or "dataset" not in df_pooled.columns or "scanner" not in df_pooled.columns:
        return

    mcnemar_data = paired_tests.get("mcnemar_tests", {})

    fig = plt.figure(figsize=(16.5, 6.5))
    ax = fig.add_subplot(111)
    ax.axis("off")

    headers = [
        "Benchmark Target",
        "Scanner",
        "N (GT)",
        "TP",
        "FP",
        "FN",
        "Precision (95% CI)",
        "Recall (95% CI)",
        "F1-Score (95% CI)",
        "F2-Score (95% CI)",
        "McNemar Paired Test",
    ]

    def fmt_int(val: Any) -> str:
        if pd.isna(val):
            return "—"
        return f"{int(val):,}"

    def fmt_stat(val: Any, lo: Any, hi: Any) -> str:
        if pd.isna(val):
            return "—"
        if pd.isna(lo) or pd.isna(hi):
            return f"{float(val):.4f}"
        return f"{float(val):.4f}\n[{float(lo):.4f}, {float(hi):.4f}]"

    table_rows = []

    def _append_pair(target_label: str, sub_df: pd.DataFrame, mcnemar_entry: Dict[str, Any]) -> None:
        p_val = mcnemar_entry.get("p_value_adjusted", mcnemar_entry.get("p_value"))
        mcnemar_label = f"{fmt_p_val(p_val)} ({p_to_stars(p_val)})"
        for sc in ["gitleaks", "trufflehog"]:
            sub = sub_df[sub_df["scanner"] == sc]
            if sub.empty:
                continue
            row = sub.iloc[0]
            table_rows.append([
                target_label,
                sc.capitalize(),
                fmt_int(row.get("n_ground_truth")),
                fmt_int(row.get("tp")),
                fmt_int(row.get("fp")),
                fmt_int(row.get("fn")),
                fmt_stat(row.get("precision"), row.get("precision_ci95_low"), row.get("precision_ci95_high")),
                fmt_stat(row.get("recall"), row.get("recall_ci95_low"), row.get("recall_ci95_high")),
                fmt_stat(row.get("f1"), row.get("f1_ci95_low"), row.get("f1_ci95_high")),
                fmt_stat(row.get("f2"), row.get("f2_ci95_low"), row.get("f2_ci95_high")),
                mcnemar_label if sc == "gitleaks" else "Reference (Baseline)",
            ])

    _append_pair(
        "Synthetic: Global Pooled",
        df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("category", "") == "global")],
        mcnemar_data.get("overall", {}),
    )
    _append_pair(
        "Synthetic: History-Only (Deleted)",
        df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("subset", "") == "history_only")],
        mcnemar_data.get("by_history_state", {}).get("history_only", {}),
    )
    _append_pair(
        "Synthetic: Head-Present",
        df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("subset", "") == "head_present")],
        mcnemar_data.get("by_history_state", {}).get("head_present", {}),
    )

    real_df = df_pooled[df_pooled["dataset"] != "synthetic"]
    if not real_df.empty:
        _append_pair("Real: OWASP WrongSecrets", real_df, mcnemar_data.get("real_benchmark", {}))

    final_table_data = [headers] + table_rows
    col_widths = [0.175, 0.075, 0.055, 0.050, 0.045, 0.045, 0.110, 0.110, 0.110, 0.110, 0.115]

    table = ax.table(
        cellText=final_table_data,
        colWidths=col_widths,
        loc="center",
        cellLoc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8.8)
    table.scale(1.0, 2.05)

    for (row_idx, col_idx), cell in table.get_celld().items():
        cell.set_edgecolor("#cccccc")
        cell.set_linewidth(0.7)
        if row_idx == 0:
            cell.set_facecolor(NAVY_HEADER)
            cell.set_text_props(weight="bold", color="white", fontsize=9.0)
        else:
            data_row = row_idx - 1
            cell.set_facecolor("#f8f9fa" if (data_row // 2) % 2 == 0 else "#ffffff")
            if col_idx == 1:
                sc_name = table_rows[data_row][1].lower()
                cell.set_text_props(weight="bold", color=PALETTE.get(sc_name, "#333333"))
            if col_idx == 0:
                cell.set_text_props(weight="bold", ha="center")

    plt.title(
        "Secret Scanner Detection Accuracy & Statistical Significance Summary Table",
        weight="bold",
        fontsize=13.5,
        pad=18,
    )

    fig.text(
        0.5,
        0.03,
        "Note: Synthetic corpus reports 95% repository-cluster bootstrap CIs (B=10,000; Wilson fallback when zero errors across all clusters).\n"
        "Single-repo OWASP WrongSecrets reports exploratory 95% Wilson CIs on Precision/Recall and point estimates for F1/F2.\n"
        "McNemar exact paired test evaluates per-secret discordance (* p < 0.05, ** p < 0.01, *** p < 0.001).",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.tight_layout()
    _save("accuracy_table", output_dir)


# ==============================================================================
# 7. Log Boxplot with Max Tail Diamond Marker + Non-Parametric CoV Strip
# ==============================================================================
def plot_execution_time_distribution(runs_data: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Plots log-scale execution time boxplots with Max tail markers and within-repo CoV (Median + IQR)."""
    measured = _filter_timing_runs(runs_data, include_warmup=False)
    if measured.empty or "execution_time_sec" not in measured.columns or "scanner" not in measured.columns:
        return

    measured["tier"] = measured["repo_name"].str.extract(r"synthetic_repo_(\d+)_commits")
    synth = measured.dropna(subset=["tier"]).copy()
    if synth.empty:
        return
    synth["tier"] = synth["tier"].astype(int)
    tiers = sorted(synth["tier"].unique())
    if not tiers:
        return

    fig, (ax_top, ax_bot) = plt.subplots(
        2, 1, figsize=(12, 8.5), sharex=True, gridspec_kw={"height_ratios": [3.0, 1.25]}
    )

    scanners = ["gitleaks", "trufflehog"]
    width = 0.28
    offsets = {"gitleaks": -0.16, "trufflehog": 0.16}

    box_colors = {
        "gitleaks": {"face": "#a6c8e0", "edge": COLOR_GITLEAKS, "median": "#1a3b5c"},
        "trufflehog": {"face": "#f9be9b", "edge": COLOR_TRUFFLEHOG, "median": "#8c3800"},
    }

    # Top Panel: Log Boxplot + Max Tail Diamond
    for sc in scanners:
        sc_data = synth[synth["scanner"] == sc]
        b_colors = box_colors[sc]
        box_positions = [t_idx + 1 + offsets[sc] for t_idx in range(len(tiers))]
        tier_data = [sc_data[sc_data["tier"] == t]["execution_time_sec"].to_numpy() for t in tiers]

        bp = ax_top.boxplot(
            tier_data,
            positions=box_positions,
            widths=width,
            patch_artist=True,
            showfliers=False,
            zorder=4,
        )

        for patch in bp["boxes"]:
            patch.set_facecolor(b_colors["face"])
            patch.set_edgecolor(b_colors["edge"])
            patch.set_linewidth(1.4)
            patch.set_alpha(0.85)
        for median in bp["medians"]:
            median.set_color(b_colors["median"])
            median.set_linewidth(2.2)
        for whisker in bp["whiskers"]:
            whisker.set_color(b_colors["edge"])
            whisker.set_linewidth(1.2)
        for cap in bp["caps"]:
            cap.set_color(b_colors["edge"])
            cap.set_linewidth(1.2)

        max_vals = [float(np.max(vals)) if len(vals) > 0 else np.nan for vals in tier_data]
        ax_top.plot(
            box_positions,
            max_vals,
            marker="D",
            color=COLOR_MAX_DIAMOND,
            markersize=7.0,
            linestyle="None",
            zorder=15,
        )

    ax_top.set_yscale("log")
    ax_top.set_ylabel("Execution Time (s) [Log Scale]", weight="bold")
    ax_top.set_title(
        "(A) Execution Time Scaling Distribution (Log-Scale Boxplots & Absolute Max Markers)",
        weight="bold",
        pad=10,
    )
    ax_top.grid(True, linestyle=":", alpha=0.55, which="both")

    legend_elements = [
        mpatches.Patch(facecolor=box_colors["gitleaks"]["face"], edgecolor=COLOR_GITLEAKS, label="Gitleaks IQR Box & Median"),
        mpatches.Patch(facecolor=box_colors["trufflehog"]["face"], edgecolor=COLOR_TRUFFLEHOG, label="TruffleHog IQR Box & Median"),
        mlines.Line2D([], [], color=COLOR_MAX_DIAMOND, marker="D", linestyle="None", markersize=7, label="Absolute Worst-Case Max"),
    ]
    ax_top.legend(handles=legend_elements, loc="upper left", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_top)

    # Bottom Panel: Seed-Median CoV with IQR Error Bars
    cov_x = np.arange(1, len(tiers) + 1)
    all_cov_peaks = []

    for sc in scanners:
        sc_data = synth[synth["scanner"] == sc]
        style = SC_STYLES[sc]
        cov_meds, cov_lo, cov_hi = [], [], []

        for t in tiers:
            t_data = sc_data[sc_data["tier"] == t]
            seed_covs = []
            for _, r_df in t_data.groupby("repo_name"):
                v = r_df["execution_time_sec"].to_numpy()
                if len(v) > 1 and np.mean(v) > 0:
                    seed_covs.append(float(np.std(v, ddof=1) / np.mean(v)))

            if seed_covs:
                p25, p50, p75 = np.percentile(seed_covs, [25, 50, 75])
            else:
                p25, p50, p75 = 0.0, 0.0, 0.0

            cov_meds.append(float(p50))
            cov_lo.append(max(float(p50 - p25), 0.0))
            cov_hi.append(max(float(p75 - p50), 0.0))
            all_cov_peaks.append(float(p75))

        pos = cov_x + offsets[sc]
        ax_bot.bar(
            pos,
            cov_meds,
            yerr=[cov_lo, cov_hi],
            width=width,
            capsize=4.0,
            color=style["color"],
            alpha=0.88,
            label=f"{style['label']} Median CoV (IQR)",
            edgecolor="white",
            linewidth=0.8,
            zorder=4,
        )

        for p, cm, chi in zip(pos, cov_meds, cov_hi):
            ax_bot.text(
                p,
                cm + chi + 0.006,
                f"{cm:.3f}",
                ha="center",
                va="bottom",
                fontsize=8,
                weight="bold",
                color=style["color"],
            )

    max_cov_peak = max(all_cov_peaks) if all_cov_peaks else 0.15
    ax_bot.set_ylim(0, max(0.24, max_cov_peak * 1.35))
    ax_bot.set_xticks(cov_x)
    ax_bot.set_xticklabels([f"{t} Commits" for t in tiers])
    ax_bot.set_xlabel("Repository Commit Depth")
    ax_bot.set_ylabel(r"CoV ($\sigma / \mu$)", weight="bold")
    ax_bot.set_title(r"(B) Relative Execution Variability: Within-Repo CoV ($\sigma / \mu$, Median & IQR Across Seeds)", weight="bold")
    ax_bot.legend(loc="upper left", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_bot)

    fig.text(
        0.5,
        0.01,
        r"Top: Log-scale execution duration boxplots over N=25 measured runs per tier; diamonds denote worst-case maximum latency. Bottom: Median within-repo CoV across N=5 seeds with IQR error bars.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Execution Time Dispersion Diagnostics: Log Boxplots with Max-Tail Markers and CoV", weight="bold", y=1.02)
    plt.tight_layout()
    _save("execution_time_distribution", output_dir)


# ==============================================================================
# 8. Residual Exposure Heatmap (secrets missed by both default scanners)
# ==============================================================================
def plot_risk_exposure_heatmap(df_disagreement: pd.DataFrame, output_dir: Optional[Path] = None) -> None:
    """Heatmap of synthetic secrets missed by BOTH default scanners ('neither' outcome)."""
    print("  -> Generating Residual Exposure Heatmap...")
    required = {"dataset", "secret_type", "encoding", "history_state", "neither"}
    if df_disagreement.empty or not required.issubset(df_disagreement.columns):
        print("    [!] Skipping risk_exposure_heatmap: disagreement summary unavailable.")
        return

    synth = df_disagreement[df_disagreement["dataset"] == "synthetic"]
    missed = synth[synth["neither"] > 0]
    if missed.empty:
        print("    [!] Skipping risk_exposure_heatmap: no secret is missed by both scanners.")
        return

    states = ["head_present", "history_only"]
    state_labels = {"head_present": "Present at HEAD", "history_only": "History-only"}
    encoding_names = {"plain": "Plain", "base64": "Base64-encoded", "hex": "Hex-encoded", "urlencoded": "URL-encoded"}

    grid = (
        missed.pivot_table(index=["secret_type", "encoding"], columns="history_state", values="neither", aggfunc="sum", fill_value=0)
        .reindex(columns=states, fill_value=0)
    )
    secret_types = sorted({st for st, _ in grid.index})
    single_type = len(secret_types) == 1
    row_labels = [
        encoding_names.get(enc, enc) if single_type else f"{SECRET_TYPE_LABELS.get(st, st)}\n{encoding_names.get(enc, enc)}"
        for st, enc in grid.index
    ]
    total = int(grid.to_numpy().sum())
    subject = f"{SECRET_TYPE_LABELS.get(secret_types[0], secret_types[0])} secrets" if single_type else "secrets"

    fig, ax = plt.subplots(figsize=(7.5, 1.0 + 1.6 * len(grid)))
    sns.heatmap(
        grid,
        ax=ax,
        cmap="GnBu",
        vmin=0,
        vmax=max(20, int(grid.to_numpy().max())),
        annot=True,
        fmt="d",
        annot_kws={"fontsize": 18, "weight": "bold"},
        linewidths=2.0,
        linecolor="white",
        cbar_kws={"label": "Secrets missed by both (count)"},
    )
    ax.set_xticklabels([state_labels[s] for s in states], rotation=0)
    ax.set_yticklabels(row_labels, rotation=0)
    ax.set_xlabel("")
    ax.set_ylabel("")
    ax.tick_params(axis="both", length=0)
    ax.set_title(
        f"Residual {subject} missed by both scanners\nDefault scanner rules · {total} residual misses",
        weight="bold",
        color=NAVY_HEADER,
        pad=12,
    )
    plt.tight_layout()
    _save("risk_exposure_heatmap", output_dir)


# ==============================================================================
# Entry Point
# ==============================================================================
def plot_all(output_dir: Optional[Path] = None) -> None:
    """Generates all 8 benchmark figures."""
    if not METRICS_SUMMARY_FILE.exists() or not POOLED_ACCURACY_FILE.exists():
        print("[!] Error: Metrics files not found. Run evaluation first.")
        sys.exit(1)

    out_dir = output_dir or FIGURES_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    df_summary = pd.read_csv(METRICS_SUMMARY_FILE)
    df_pooled = pd.read_csv(POOLED_ACCURACY_FILE)

    paired_tests: Dict[str, Any] = {}
    if PAIRED_TESTS_FILE.exists():
        with open(PAIRED_TESTS_FILE, "r", encoding="utf-8") as f:
            paired_tests = json.load(f)

    runs_data: Dict[str, Any] = {}
    if BENCHMARK_RUNS_FILE.exists():
        with open(BENCHMARK_RUNS_FILE, "r", encoding="utf-8") as f:
            runs_data = json.load(f)

    df_disagreement = pd.DataFrame()
    if DISAGREEMENT_SUMMARY_FILE.exists():
        df_disagreement = pd.read_csv(DISAGREEMENT_SUMMARY_FILE)

    apply_plot_style()
    print(f"Generating 8 benchmark figures in '{out_dir}' (PNG + SVG)...")

    plot_warmup_convergence(runs_data, output_dir=out_dir)
    plot_empirical_cdf(runs_data, df_summary, output_dir=out_dir)
    plot_trade_off_frontier(df_summary, runs_data=runs_data, output_dir=out_dir)
    plot_secret_concordance(df_disagreement, paired_tests, output_dir=out_dir)
    plot_cicd_budget_contour(df_summary, output_dir=out_dir)
    plot_accuracy_table(df_pooled, paired_tests, output_dir=out_dir)
    plot_execution_time_distribution(runs_data, output_dir=out_dir)
    plot_risk_exposure_heatmap(df_disagreement, output_dir=out_dir)

    print(f"[OK] All 8 figures generated successfully in '{out_dir}'.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate benchmark figures.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=FIGURES_DIR,
        help="Directory to save generated figures (default: figures/)",
    )
    args = parser.parse_args()
    plot_all(output_dir=args.output_dir)


if __name__ == "__main__":
    main()