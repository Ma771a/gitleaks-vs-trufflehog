"""PECSN-Inspired Secret Scanner Benchmark Visualization Suite.

Implements specialized performance evaluation and statistical diagnostic charts
inspired by the Performance Evaluation of Computer Systems and Networks (PECSN)
methodology:
1. warmup_convergence.png: Transient Warm-up & Cache Settling Analysis
2. empirical_cdf.png: Non-parametric eCDF of Latency & Memory Distributions
3. trade_off_frontier.png: Throughput vs. Memory Dual-Axis Frontier with Knee-Points
4. secret_concordance.png: Secret Concordance & Discordance Contingency Matrix
5. cicd_budget_contour.png: Parametric CI/CD Budget Iso-Overhead Contour
6. accuracy_table.png: Publication Summary & Significance Table (Table_Export style)
7. execution_time_distribution.png: Log Boxplot with Max Tail Diamond Marker + CoV Strip
8. risk_exposure_heatmap.png: Residual Synthetic Secrets Missed by Both Default Scanners

All output figures are saved to `figures/` alongside existing legacy figures.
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
import scipy.stats as stats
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
    SHUFFLE_SEED,
)

PALETTE = PLOT_CONFIG["palette"]

# Standardized visual styling matching PECSN and publication standards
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


def apply_pecsn_style() -> None:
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
    """Formats a p-value into significance stars."""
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
    """Formats a p-value into scientific notation without raw 0.000e+00 artifacts."""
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
# 1. Warm-up Convergence & Cache Settling Analysis
# ==============================================================================
def plot_warmup_convergence(runs_data: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Plots transient warm-up trajectories vs steady-state settling with Student-t CI bands and error bars."""
    df_runs = _filter_timing_runs(runs_data, include_warmup=True)
    if df_runs.empty or "execution_time_sec" not in df_runs.columns or "scanner" not in df_runs.columns:
        return

    scanners = ["gitleaks", "trufflehog"]

    fig, axes = plt.subplots(1, 2, figsize=(14, 5.5), sharex=True)

    for idx, sc in enumerate(scanners):
        ax = axes[idx]
        style = SC_STYLES[sc]
        sc_df = df_runs[df_runs["scanner"] == sc].copy()

        repos = sorted(sc_df["repo_name"].unique())
        run_indices = sorted(sc_df["run_index"].unique())

        # 1. Plot individual multi-run ghost trajectories
        for repo in repos:
            repo_runs = sc_df[sc_df["repo_name"] == repo].sort_values("run_index")
            if len(repo_runs) == len(run_indices):
                ax.plot(
                    repo_runs["run_index"],
                    repo_runs["execution_time_sec"],
                    color=style["color"],
                    alpha=0.18,
                    linewidth=1.1,
                    zorder=2,
                )

        # 2. Ensemble Mean & 95% Student-t CI calculation across repositories
        means = []
        cis = []
        for ri in run_indices:
            vals = sc_df[sc_df["run_index"] == ri]["execution_time_sec"].to_numpy()
            n = len(vals)
            m = float(np.mean(vals))
            s = float(np.std(vals, ddof=1)) if n > 1 else 0.0
            t_crit = stats.t.ppf(0.975, df=n - 1) if n > 1 else 1.96
            margin = t_crit * (s / math.sqrt(n)) if n > 0 else 0.0
            means.append(m)
            cis.append(margin)

        means = np.array(means)
        cis = np.array(cis)

        # 3. Draw ensemble trajectory & shaded CI ribbon (PECSN Style)
        ax.plot(
            run_indices,
            means,
            color=style["color"],
            linewidth=2.6,
            marker=style["marker"],
            markersize=6.5,
            label="Ensemble Mean Curve",
            zorder=5,
        )
        ax.fill_between(
            run_indices,
            np.maximum(means - cis, 0),
            means + cis,
            color=style["color"],
            alpha=0.25,
            label="95% Student-$t$ CI Band",
            zorder=4,
        )
        # Discrete Student-t error bars matching PECSN OMNeT++ visualization
        ax.errorbar(
            run_indices,
            means,
            yerr=cis,
            fmt="none",
            ecolor=style["color"],
            elinewidth=1.6,
            capsize=4.5,
            capthick=1.4,
            zorder=6,
        )

        # 4. Cold Transient vs Steady-State Demarcation
        ax.axvline(0.5, color=COLOR_BUDGET_LINE, linestyle="--", linewidth=1.5, alpha=0.85, label="Transient Cut-off")
        ax.axvspan(-0.35, 0.5, color="#e74c3c", alpha=0.07, zorder=1)
        ax.axvspan(0.5, 5.35, color="#27ae60", alpha=0.06, zorder=1)

        # Annotations for Cold Startup Penalty
        cold_mean = means[0] if len(means) > 0 else 0.0
        steady_mean = float(np.mean(means[1:])) if len(means) > 1 else cold_mean
        overhead_pct = ((cold_mean - steady_mean) / steady_mean) * 100.0 if steady_mean > 0 else 0.0

        badge_text = (
            f"Run 0 (Cold): {cold_mean:.3f}s\n"
            f"Runs 1-5 (Steady): {steady_mean:.3f}s\n"
            f"Cold Overhead: +{overhead_pct:.1f}%"
        )
        ax.text(
            0.96,
            0.94,
            badge_text,
            transform=ax.transAxes,
            ha="right",
            va="top",
            fontsize=9,
            weight="bold",
            bbox=dict(boxstyle="round,pad=0.4", fc="white", ec=style["color"], alpha=0.9),
            zorder=10,
        )

        ax.text(
            0.08,
            0.05,
            "Cold Transient\n(Iteration 0)",
            transform=ax.transAxes,
            ha="left",
            va="bottom",
            fontsize=8.5,
            style="italic",
            color="#c0392b",
            weight="bold",
        )
        ax.text(
            0.70,
            0.05,
            "Stationary Steady-State\n(Iterations 1-5)",
            transform=ax.transAxes,
            ha="center",
            va="bottom",
            fontsize=8.5,
            style="italic",
            color="#27ae60",
            weight="bold",
        )

        # Labels, Ticks & Headroom: accommodate ALL ghost trajectories without clipping
        max_ghost = float(sc_df["execution_time_sec"].max()) if not sc_df.empty else 1.0
        max_mean_ci = float(np.max(means + cis)) if len(means) > 0 else 1.0
        max_y = max(max_ghost, max_mean_ci)
        ax.set_ylim(0, max_y * 1.28)
        ax.set_xticks(run_indices)
        ax.set_xticklabels(["0 (Cold)" if ri == 0 else str(ri) for ri in run_indices])
        ax.set_xlabel("Benchmark Iteration (Run Index)")
        ax.set_ylabel("Raw Wall-Clock Duration (s)")
        ax.set_title(f"({chr(65 + idx)}) {style['label']} Transient Warm-up Dynamics", weight="bold")
        ax.legend(loc="upper left", fontsize=8.5, framealpha=0.92)
        sns.despine(ax=ax)

    n_repos_total = df_runs["repo_name"].nunique()
    fig.text(
        0.5,
        0.01,
        f"Note: Ghost trajectories represent N={n_repos_total} individual repositories; solid line = ensemble mean; shaded ribbon & bars = Student-$t$ 95% CI. Run 0 (cold initialization & page cache fill) is excluded from steady-state benchmarks.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Transient Warm-up & Cache Settling Analysis (Cold vs. Steady-State Convergence)", weight="bold", y=1.02)
    plt.tight_layout()
    _save("warmup_convergence", output_dir)


# ==============================================================================
# 2. Empirical Cumulative Distribution Function (eCDF)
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

    # -------------------------------------------------------------------------
    # Panel (A): Latency eCDF
    # -------------------------------------------------------------------------
    ax_lat = axes[0]
    lat_data = {}
    lat_lines = {}
    for sc in scanners:
        vals = measured_runs[measured_runs["scanner"] == sc]["execution_time_sec"].dropna().to_numpy()
        lat_data[sc] = np.sort(vals) if len(vals) > 0 else np.array([0.0])

    for sc in scanners:
        style = SC_STYLES[sc]
        vals = lat_data[sc]
        n = len(vals)
        # Proper eCDF starts at probability 0 at x < min(vals)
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

        # Percentiles P50, P95, P99
        p50, p95, p99 = np.percentile(vals, [50, 95, 99])
        ax_lat.plot(p50, 0.50, marker="o", color=style["color"], markersize=7, zorder=8)
        ax_lat.plot(p95, 0.95, marker="s", color=style["color"], markersize=7, zorder=8)
        ax_lat.plot(p99, 0.99, marker="^", color=style["color"], markersize=7, zorder=8)

    # Reference lines
    for p_val, ls in [(0.50, ":"), (0.95, "--"), (0.99, "-.")]:
        ax_lat.axhline(p_val, color="#777777", linestyle=ls, linewidth=0.9, alpha=0.7)

    # Two-sample Kolmogorov-Smirnov test for Latency
    ks_stat, ks_p = stats.ks_2samp(lat_data["gitleaks"], lat_data["trufflehog"])
    ks_stars = p_to_stars(ks_p)
    ks_p_str = fmt_p_val(ks_p)

    git_p = np.percentile(lat_data["gitleaks"], [50, 95, 99])
    truff_p = np.percentile(lat_data["trufflehog"], [50, 95, 99])

    stats_box = (
        f"Two-Sample KS Test: D={ks_stat:.3f}, {ks_p_str} ({ks_stars})\n"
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

    # Explicit Legend with Line styles and Marker shapes
    p50_marker = mlines.Line2D([], [], color="#555555", marker="o", linestyle="None", markersize=6.5, label=r"$P_{50}$ (Median)")
    p95_marker = mlines.Line2D([], [], color="#555555", marker="s", linestyle="None", markersize=6.5, label=r"$P_{95}$ (95th %ile)")
    p99_marker = mlines.Line2D([], [], color="#555555", marker="^", linestyle="None", markersize=6.5, label=r"$P_{99}$ (99th %ile)")

    handles_lat = [lat_lines["gitleaks"], lat_lines["trufflehog"], p50_marker, p95_marker, p99_marker]
    ax_lat.legend(handles=handles_lat, loc="upper left", framealpha=0.92, fontsize=8.5)

    ax_lat.set_title("(A) Execution Time Empirical CDF (Latency)", weight="bold")
    ax_lat.set_xlabel("Execution Duration (s)")
    ax_lat.set_ylabel(r"Empirical Cumulative Probability $P(X \leq x)$")
    ax_lat.set_ylim(-0.02, 1.05)
    sns.despine(ax=ax_lat)

    # -------------------------------------------------------------------------
    # Panel (B): Peak Memory eCDF
    # -------------------------------------------------------------------------
    ax_mem = axes[1]
    mem_data = {}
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

    ks_stat_m, ks_p_m = stats.ks_2samp(mem_data["gitleaks"], mem_data["trufflehog"])
    ks_stars_m = p_to_stars(ks_p_m)
    ks_p_str_m = fmt_p_val(ks_p_m)

    git_pm = np.percentile(mem_data["gitleaks"], [50, 95, 99])
    truff_pm = np.percentile(mem_data["trufflehog"], [50, 95, 99])

    stats_box_m = (
        f"Two-Sample KS Test: D={ks_stat_m:.3f}, {ks_p_str_m} ({ks_stars_m})\n"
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

    handles_mem = [mem_lines["gitleaks"], mem_lines["trufflehog"], p50_marker, p95_marker, p99_marker]
    ax_mem.legend(handles=handles_mem, loc="upper left", framealpha=0.92, fontsize=8.5)

    mem_axis_label, _ = _memory_labels(runs_data)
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
        f"Markers denote non-parametric percentiles: Circle = $P_{{50}}$ (Median), Square = $P_{{95}}$, Triangle = $P_{{99}}$. Latency evaluated over N={n_lat} measured runs per scanner; Memory evaluated as per-repository medians over N={n_mem} unique repositories.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.suptitle("Non-Parametric Empirical CDF Distributions of Latency and Peak Memory", weight="bold", y=1.02)
    plt.tight_layout()
    _save("empirical_cdf", output_dir)


# ==============================================================================
# 3. Throughput vs Memory Dual-Axis Frontier
# ==============================================================================
def plot_trade_off_frontier(
    df_summary: pd.DataFrame,
    runs_data: Optional[Dict[str, Any]] = None,
    output_dir: Optional[Path] = None,
) -> None:
    """Plots dual-axis operating frontiers (Throughput vs RAM) across commit depth tiers."""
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

    for idx, sc in enumerate(scanners):
        ax1 = axes[idx]
        ax2 = ax1.twinx()
        sub = synth[synth["scanner"] == sc]

        # Calculate Mean and Student-t 95% CI across seeds (N=5 per tier)
        tput_means, tput_cis = [], []
        ram_means, ram_cis = [], []

        for t in tiers:
            t_sub = sub[sub["tier"] == t]
            # Throughput
            t_vals = t_sub["throughput_median_cps"].dropna().to_numpy()
            n_t = len(t_vals)
            t_m = float(np.mean(t_vals)) if n_t > 0 else 0.0
            t_s = float(np.std(t_vals, ddof=1)) if n_t > 1 else 0.0
            t_crit = stats.t.ppf(0.975, df=n_t - 1) if n_t > 1 else 1.96
            tput_means.append(t_m)
            tput_cis.append(t_crit * (t_s / math.sqrt(n_t)) if n_t > 0 else 0.0)

            # RAM
            r_vals = t_sub["peak_ram_median_mb"].dropna().to_numpy()
            n_r = len(r_vals)
            r_m = float(np.mean(r_vals)) if n_r > 0 else 0.0
            r_s = float(np.std(r_vals, ddof=1)) if n_r > 1 else 0.0
            r_crit = stats.t.ppf(0.975, df=n_r - 1) if n_r > 1 else 1.96
            ram_means.append(r_m)
            ram_cis.append(r_crit * (r_s / math.sqrt(n_r)) if n_r > 0 else 0.0)

        tput_means = np.array(tput_means)
        tput_cis = np.array(tput_cis)
        ram_means = np.array(ram_means)
        ram_cis = np.array(ram_cis)

        # Plot Left Axis: Throughput (Blue)
        line1 = ax1.errorbar(
            tiers,
            tput_means,
            yerr=tput_cis,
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

        # Plot Right Axis: Peak Memory (Red)
        line2 = ax2.errorbar(
            tiers,
            ram_means,
            yerr=ram_cis,
            fmt="--s",
            color="#d62728",
            linewidth=2.3,
            markersize=7,
            capsize=5,
            capthick=1.6,
            label="Peak Memory (MB)",
            zorder=4,
        )
        mem_axis_label, mem_note_label = _memory_labels(runs_data)
        ax2.set_ylabel(mem_axis_label, color="#d62728", weight="bold")
        ax2.tick_params(axis="y", labelcolor="#d62728")
        ax2.grid(False)  # Avoid conflicting grid lines from twin axis

        # Ceiling Headroom Expansion
        max_tput = float(np.max(tput_means + tput_cis)) if len(tput_means) > 0 else 100.0
        max_ram = float(np.max(ram_means + ram_cis)) if len(ram_means) > 0 else 100.0
        ax1.set_ylim(0, max_tput * 1.30)
        ax2.set_ylim(0, max_ram * 1.35)

        # Knee-point annotations with dynamically formatted metric values
        if 500 in tiers:
            knee_t = 500
            knee_idx = tiers.index(knee_t)
            knee_y = tput_means[knee_idx]
            knee_ram = ram_means[knee_idx]
            if sc == "gitleaks":
                ax1.annotate(
                    f"Knee Point: {knee_y:.0f} cps\n(RAM remains flat ~{knee_ram:.0f}MB)",
                    xy=(knee_t, knee_y),
                    xytext=(knee_t - 220, knee_y + 110),
                    arrowprops=dict(arrowstyle="->", color="#1f77b4", lw=1.5),
                    fontsize=8.5,
                    weight="bold",
                    bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="#1f77b4", alpha=0.95),
                    zorder=10,
                )
            else:
                ax1.annotate(
                    f"Continued Growth: {knee_y:.0f} cps\n(no saturation @ {knee_ram:.0f}MB RAM)",
                    xy=(knee_t, knee_y),
                    xytext=(knee_t + 30, knee_y - 55),
                    arrowprops=dict(arrowstyle="->", color="#1f77b4", lw=1.5),
                    fontsize=8.5,
                    weight="bold",
                    bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="#1f77b4", alpha=0.95),
                    zorder=10,
                )

        # Combined Legend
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
        f"Left Axis (Blue): Commit scanning throughput (commits/s); Right Axis (Red): {mem_note_label}. Error bars represent Student-$t$ 95% confidence intervals over N=5 seeds per tier.",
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
        "both": "#2b5c8f",          # Concordant Hits (Navy Blue)
        "only_gitleaks": "#4a90e2", # Gitleaks Specific (Light Blue)
        "only_trufflehog": "#e67e22", # TruffleHog Specific (Orange)
        "neither": "#c0392b",       # Missed by Both (Crimson)
    }
    category_labels = ["Both Detected", "Gitleaks Only", "TruffleHog Only", "Missed by Both"]

    # -------------------------------------------------------------------------
    # Panel (A): Breakdown by Secret Type
    # -------------------------------------------------------------------------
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

        # Annotate percentages inside segment if height >= 7%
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

    # Annotate total N and McNemar p-value above bars (cleanly formatted without 0.000e+00)
    st_mcnemar = mcnemar_data.get("by_secret_type", {})
    for i, s in enumerate(st_types):
        tot = int(st_grouped.loc[s, "n_secrets"]) if s in st_grouped.index else 0
        p_val = st_mcnemar.get(s, {}).get("p_value", 1.0)
        stars = p_to_stars(p_val)
        p_str = fmt_p_val(p_val)
        ann_text = f"N={tot}\n{p_str}\n({stars})"
        ax_st.text(x[i], 102, ann_text, ha="center", va="bottom", fontsize=8, weight="bold")

    ax_st.set_xticks(x)
    ax_st.set_xticklabels(st_labels, fontsize=9.5)
    ax_st.set_ylabel("Share of Ground-Truth Secrets (%)")
    ax_st.set_ylim(0, 132)  # Expanded headroom for 3-line annotations
    ax_st.set_title("(A) Concordance by Secret Pattern Category (N=1,622)", weight="bold")
    ax_st.legend(loc="lower right", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_st)

    # -------------------------------------------------------------------------
    # Panel (B): Breakdown by Encoding Scheme
    # -------------------------------------------------------------------------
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
        p_val = enc_mcnemar.get(e, {}).get("p_value", 1.0)
        stars = p_to_stars(p_val)
        p_str = fmt_p_val(p_val)
        ann_text = f"N={tot}\n{p_str}\n({stars})"
        ax_enc.text(x_enc[i], 102, ann_text, ha="center", va="bottom", fontsize=8, weight="bold")

    ax_enc.set_xticks(x_enc)
    ax_enc.set_xticklabels(enc_labels, fontsize=9.5)
    ax_enc.set_ylabel("Share of Ground-Truth Secrets (%)")
    ax_enc.set_ylim(0, 132)  # Expanded headroom for annotations
    ax_enc.set_title("(B) Concordance by Encoding Transformation", weight="bold")
    sns.despine(ax=ax_enc)

    fig.text(
        0.5,
        0.01,
        "Stacked breakdown: Concordant detections (Navy), Gitleaks-only (Light Blue), TruffleHog-only (Orange), Missed by both (Crimson). Annotations above bars show total secret count N and McNemar exact paired test p-value (* p < 0.05, ** p < 0.01, *** p < 0.001).",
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

    pipe_durations = np.linspace(30.0, 600.0, 400)

    # 1. Shaded Permissible DevSecOps Budget Zone (<= 5% Overhead)
    ax.axhspan(0.0, 5.0, color=COLOR_BUDGET_ZONE, alpha=0.12, label="Permissible Budget Zone (≤ 5% Overhead)", zorder=1)
    ax.axhline(5.0, color=COLOR_BUDGET_LINE, linestyle=":", linewidth=2.0, label="DevSecOps Latency Budget (5%)", zorder=3)

    # Palette shades for commit depth curves
    git_shades = ["#9ecae1", "#6baed6", "#3182bd", "#08519c"]
    truff_shades = ["#fdd0a2", "#fdae6b", "#e6550d", "#a63603"]

    git_lines = []
    truff_lines = []
    max_observed_overhead = 0.0
    target_tier = 1000 if 1000 in tiers else tiers[-1]

    # 2. Plot parametric curves for each scanner and tier
    for t_idx, t in enumerate(tiers):
        # Gitleaks median wall-clock time
        g_sub = synth[(synth["scanner"] == "gitleaks") & (synth["tier"] == t)]
        g_time = float(g_sub["raw_time_median_s"].median()) if not g_sub.empty else 0.5
        g_overhead = (g_time / pipe_durations) * 100.0
        max_observed_overhead = max(max_observed_overhead, float(g_overhead[0]))

        (line_g,) = ax.plot(
            pipe_durations,
            g_overhead,
            color=git_shades[t_idx % len(git_shades)],
            linestyle="-",
            linewidth=2.2,
            label=f"Gitleaks ({t} commits, T={g_time:.2f}s)",
            zorder=6,
        )
        git_lines.append(line_g)

        # TruffleHog median wall-clock time
        th_sub = synth[(synth["scanner"] == "trufflehog") & (synth["tier"] == t)]
        th_time = float(th_sub["raw_time_median_s"].median()) if not th_sub.empty else 1.0
        th_overhead = (th_time / pipe_durations) * 100.0
        max_observed_overhead = max(max_observed_overhead, float(th_overhead[0]))

        (line_th,) = ax.plot(
            pipe_durations,
            th_overhead,
            color=truff_shades[t_idx % len(truff_shades)],
            linestyle="--",
            linewidth=2.2,
            label=f"TruffleHog ({t} commits, T={th_time:.2f}s)",
            zorder=5,
        )
        truff_lines.append(line_th)

        # Knee-point budget crossing annotation for extreme tier
        if t == target_tier:
            crossing_th = th_time / 0.05
            ax.plot(crossing_th, 5.0, marker="o", color=truff_shades[t_idx % len(truff_shades)], markersize=8, zorder=10)
            ax.annotate(
                f"TruffleHog ({t}c):\nNeeds ≥ {crossing_th:.1f}s pipeline\nfor ≤ 5% budget",
                xy=(crossing_th, 5.0),
                xytext=(crossing_th + 30, 7.5),
                arrowprops=dict(arrowstyle="->", color=truff_shades[t_idx % len(truff_shades)], lw=1.5),
                fontsize=8.5,
                weight="bold",
                bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=truff_shades[t_idx % len(truff_shades)], alpha=0.95),
                zorder=10,
            )

            crossing_g = g_time / 0.05
            ax.plot(crossing_g, 5.0, marker="o", color=git_shades[t_idx % len(git_shades)], markersize=8, zorder=10)
            ax.annotate(
                f"Gitleaks ({t}c):\nNeeds ≥ {crossing_g:.1f}s pipeline\nfor ≤ 5% budget",
                xy=(crossing_g, 5.0),
                xytext=(crossing_g + 20, 2.2),
                arrowprops=dict(arrowstyle="->", color=git_shades[t_idx % len(git_shades)], lw=1.5),
                fontsize=8.5,
                weight="bold",
                bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=git_shades[t_idx % len(git_shades)], alpha=0.95),
                zorder=10,
            )

    # Formatting and Ceiling Headroom Expansion
    ax.text(
        480,
        1.8,
        "Acceptable CI/CD Overhead Zone (≤ 5%)",
        color="#1e7e34",
        weight="bold",
        fontsize=10.0,
        bbox=dict(boxstyle="round,pad=0.3", fc="#e8f5e9", ec="#28a745", alpha=0.9),
    )

    ax.set_xlim(25, 610)
    ax.set_ylim(0, max(16.5, max_observed_overhead * 1.30))
    ax.set_xticks([30, 60, 120, 180, 240, 300, 360, 420, 480, 540, 600])
    ax.set_xlabel("Baseline Pipeline Duration Before Secret Scan (seconds)")
    ax.set_ylabel("Pipeline Latency Overhead (%)")
    ax.set_title("Parametric CI/CD Budget Iso-Overhead Contour Analysis", weight="bold", pad=12)

    # Double-column formatted legend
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
        "Overhead % = (Scanner Raw Wall-Clock Latency / Baseline Pipeline Duration) × 100. Shaded green band = DevSecOps recommended budget threshold (≤ 5% overhead). Circular markers denote operating points where scanners satisfy budget.",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.tight_layout()
    _save("cicd_budget_contour", output_dir)


# ==============================================================================
# 6. Formatted Matplotlib Publication Summary Table (Table_Export style)
# ==============================================================================
def plot_accuracy_table(df_pooled: pd.DataFrame, paired_tests: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Generates a formatted Matplotlib summary table with navy headers and alternating zebra stripes."""
    if df_pooled.empty or "dataset" not in df_pooled.columns or "scanner" not in df_pooled.columns:
        return

    mcnemar_data = paired_tests.get("mcnemar_tests", {})

    fig = plt.figure(figsize=(16.5, 6.5))
    ax = fig.add_subplot(111)
    ax.axis("off")

    from src.evaluation.stats import wilson_ci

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
        if pd.isna(val) or pd.isna(lo) or pd.isna(hi):
            return "—"
        return f"{float(val):.3f}\n[{float(lo):.3f}, {float(hi):.3f}]"

    def fmt_wilson_prec(row: pd.Series) -> str:
        tp, fp = row.get("tp"), row.get("fp")
        if not pd.isna(tp) and not pd.isna(fp) and (int(tp) + int(fp)) > 0:
            tp_i, fp_i = int(tp), int(fp)
            val = tp_i / (tp_i + fp_i)
            lo, hi = wilson_ci(tp_i, tp_i + fp_i)
            return fmt_stat(val, lo, hi)
        return fmt_stat(row.get("precision"), row.get("precision_ci95_low"), row.get("precision_ci95_high"))

    def fmt_wilson_rec(row: pd.Series) -> str:
        tp, fn = row.get("tp"), row.get("fn")
        if not pd.isna(tp) and not pd.isna(fn) and (int(tp) + int(fn)) > 0:
            tp_i, fn_i = int(tp), int(fn)
            val = tp_i / (tp_i + fn_i)
            lo, hi = wilson_ci(tp_i, tp_i + fn_i)
            return fmt_stat(val, lo, hi)
        return fmt_stat(row.get("recall"), row.get("recall_ci95_low"), row.get("recall_ci95_high"))

    table_rows = []

    # 1. Synthetic Global
    synth_g = df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("category", "") == "global")]
    p_mcnemar_synth = mcnemar_data.get("overall", {}).get("p_value")
    stars_synth = p_to_stars(p_mcnemar_synth)
    synth_mcnemar_label = f"{fmt_p_val(p_mcnemar_synth)} ({stars_synth})"

    for sc in ["gitleaks", "trufflehog"]:
        sub = synth_g[synth_g["scanner"] == sc]
        if sub.empty:
            continue
        row = sub.iloc[0]
        mcnemar_label = synth_mcnemar_label if sc == "gitleaks" else "Reference (Baseline)"
        table_rows.append([
            "Synthetic: Global Pooled",
            sc.capitalize(),
            fmt_int(row.get("n_ground_truth")),
            fmt_int(row.get("tp")),
            fmt_int(row.get("fp")),
            fmt_int(row.get("fn")),
            fmt_wilson_prec(row),
            fmt_wilson_rec(row),
            fmt_stat(row.get("f1"), row.get("f1_ci95_low"), row.get("f1_ci95_high")),
            fmt_stat(row.get("f2"), row.get("f2_ci95_low"), row.get("f2_ci95_high")),
            mcnemar_label,
        ])

    # 2. Synthetic History-Only (Deleted Secrets)
    synth_hist = df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("subset", "") == "history_only")]
    p_mcnemar_hist = mcnemar_data.get("by_history_state", {}).get("history_only", {}).get("p_value")
    stars_hist = p_to_stars(p_mcnemar_hist)
    hist_mcnemar_label = f"{fmt_p_val(p_mcnemar_hist)} ({stars_hist})"

    for sc in ["gitleaks", "trufflehog"]:
        sub = synth_hist[synth_hist["scanner"] == sc]
        if sub.empty:
            continue
        row = sub.iloc[0]
        mcnemar_label = hist_mcnemar_label if sc == "gitleaks" else "Reference (Baseline)"
        table_rows.append([
            "Synthetic: History-Only (Deleted)",
            sc.capitalize(),
            fmt_int(row.get("n_ground_truth")),
            fmt_int(row.get("tp")),
            fmt_int(row.get("fp")),
            fmt_int(row.get("fn")),
            fmt_wilson_prec(row),
            fmt_wilson_rec(row),
            fmt_stat(row.get("f1"), row.get("f1_ci95_low"), row.get("f1_ci95_high")),
            fmt_stat(row.get("f2"), row.get("f2_ci95_low"), row.get("f2_ci95_high")),
            mcnemar_label,
        ])

    # 3. Synthetic Head-Present
    synth_head = df_pooled[(df_pooled["dataset"] == "synthetic") & (df_pooled.get("subset", "") == "head_present")]
    p_mcnemar_head = mcnemar_data.get("by_history_state", {}).get("head_present", {}).get("p_value")
    stars_head = p_to_stars(p_mcnemar_head)
    head_mcnemar_label = f"{fmt_p_val(p_mcnemar_head)} ({stars_head})"

    for sc in ["gitleaks", "trufflehog"]:
        sub = synth_head[synth_head["scanner"] == sc]
        if sub.empty:
            continue
        row = sub.iloc[0]
        mcnemar_label = head_mcnemar_label if sc == "gitleaks" else "Reference (Baseline)"
        table_rows.append([
            "Synthetic: Head-Present",
            sc.capitalize(),
            fmt_int(row.get("n_ground_truth")),
            fmt_int(row.get("tp")),
            fmt_int(row.get("fp")),
            fmt_int(row.get("fn")),
            fmt_wilson_prec(row),
            fmt_wilson_rec(row),
            fmt_stat(row.get("f1"), row.get("f1_ci95_low"), row.get("f1_ci95_high")),
            fmt_stat(row.get("f2"), row.get("f2_ci95_low"), row.get("f2_ci95_high")),
            mcnemar_label,
        ])

    # 4. Real-World Benchmark (OWASP WrongSecrets)
    real_df = df_pooled[df_pooled["dataset"] != "synthetic"]
    p_mcnemar_real = mcnemar_data.get("real_benchmark", {}).get("p_value")
    stars_real = p_to_stars(p_mcnemar_real)
    real_mcnemar_label = f"{fmt_p_val(p_mcnemar_real)} ({stars_real})"

    if not real_df.empty:
        for sc in ["gitleaks", "trufflehog"]:
            sub = real_df[real_df["scanner"] == sc]
            if not sub.empty:
                row = sub.iloc[0]
                mcnemar_label = real_mcnemar_label if sc == "gitleaks" else "Reference (Baseline)"
                table_rows.append([
                    "Real: OWASP WrongSecrets",
                    sc.capitalize(),
                    fmt_int(row.get("n_ground_truth")),
                    fmt_int(row.get("tp")),
                    fmt_int(row.get("fp")),
                    fmt_int(row.get("fn")),
                    fmt_wilson_prec(row),
                    fmt_wilson_rec(row),
                    fmt_stat(row.get("f1"), row.get("f1_ci95_low"), row.get("f1_ci95_high")),
                    fmt_stat(row.get("f2"), row.get("f2_ci95_low"), row.get("f2_ci95_high")),
                    mcnemar_label,
                ])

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

    # Style header and alternating zebra stripes
    for (row_idx, col_idx), cell in table.get_celld().items():
        cell.set_edgecolor("#cccccc")
        cell.set_linewidth(0.7)

        if row_idx == 0:
            # Header Row (PECSN Navy Header)
            cell.set_facecolor(NAVY_HEADER)
            cell.set_text_props(weight="bold", color="white", fontsize=9.0)
        else:
            # Body Rows
            data_row = row_idx - 1
            if (data_row // 2) % 2 == 0:
                cell.set_facecolor("#f8f9fa")
            else:
                cell.set_facecolor("#ffffff")

            # Scanner Name styling
            if col_idx == 1:
                sc_name = table_rows[data_row][1].lower()
                cell.set_text_props(weight="bold", color=PALETTE.get(sc_name, "#333333"))

            # Target styling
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
        "Note: Precision and Recall reported with 95% Wilson score confidence intervals; F1 and F2 with percentile bootstrap 95% CIs (B=10,000 resamples):\n"
        "repo-clustered for the synthetic corpus; per-secret outcome resampling with Poisson-modelled FPs for the single WrongSecrets repository.\n"
        "McNemar paired exact test evaluates discordance between matched findings across scanners (* p < 0.05, ** p < 0.01, *** p < 0.001).",
        ha="center",
        fontsize=8.5,
        style="italic",
    )
    plt.tight_layout()
    _save("accuracy_table", output_dir)


# ==============================================================================
# 7. Log Boxplot with Max Tail Diamond Marker + CoV Strip
# ==============================================================================
def plot_execution_time_distribution(runs_data: Dict[str, Any], output_dir: Optional[Path] = None) -> None:
    """Plots log-scale execution time distributions with worst-case Max markers and a bottom CoV strip."""
    measured = _filter_timing_runs(runs_data, include_warmup=False)
    if measured.empty or "execution_time_sec" not in measured.columns or "scanner" not in measured.columns:
        return

    # Extract tier from repo_name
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

    # -------------------------------------------------------------------------
    # Top Panel: Log Boxplot with Mean +/- CI and Max Tail Diamond Marker
    # -------------------------------------------------------------------------
    for sc in scanners:
        sc_data = synth[synth["scanner"] == sc]
        b_colors = box_colors[sc]
        style = SC_STYLES[sc]

        box_positions = [t_idx + 1 + offsets[sc] for t_idx in range(len(tiers))]
        tier_data = [sc_data[sc_data["tier"] == t]["execution_time_sec"].to_numpy() for t in tiers]

        # 1. Clean boxplot without fliers cloud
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

        # 2. Mean +/- 95% Student-t CI
        means, cis, max_vals = [], [], []
        for vals in tier_data:
            n = len(vals)
            m = float(np.mean(vals)) if n > 0 else 0.0
            s = float(np.std(vals, ddof=1)) if n > 1 else 0.0
            t_crit = stats.t.ppf(0.975, df=n - 1) if n > 1 else 1.96
            margin = t_crit * (s / math.sqrt(n)) if n > 0 else 0.0
            means.append(m)
            cis.append(margin)
            max_vals.append(float(np.max(vals)) if len(vals) > 0 else np.nan)

        ax_top.errorbar(
            box_positions,
            means,
            yerr=cis,
            fmt="o",
            color=b_colors["median"],
            ecolor="#b2182b",
            capsize=4.5,
            capthick=1.5,
            markersize=5.5,
            zorder=10,
        )

        # 3. Absolute Worst-Case / Maximum Marker (Purple Diamond)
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
        "(A) Execution Time Scaling Distribution (Log Scale with Mean ± 95% CI & Absolute Max Markers)",
        weight="bold",
        pad=10,
    )
    ax_top.grid(True, linestyle=":", alpha=0.55, which="both")

    # Custom Legend for Top Panel
    legend_elements = [
        mpatches.Patch(facecolor=box_colors["gitleaks"]["face"], edgecolor=COLOR_GITLEAKS, label="Gitleaks IQR Box"),
        mpatches.Patch(facecolor=box_colors["trufflehog"]["face"], edgecolor=COLOR_TRUFFLEHOG, label="TruffleHog IQR Box"),
        mlines.Line2D([], [], color="#b2182b", marker="o", markersize=5.5, label="Mean ± 95% Student-$t$ CI"),
        mlines.Line2D([], [], color=COLOR_MAX_DIAMOND, marker="D", linestyle="None", markersize=7, label="Absolute Worst-Case Max"),
    ]
    ax_top.legend(handles=legend_elements, loc="upper left", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_top)

    # -------------------------------------------------------------------------
    # Bottom Panel: Coefficient of Variation (CoV = sigma / mu) Strip with CI
    # -------------------------------------------------------------------------
    cov_x = np.arange(1, len(tiers) + 1)
    all_cov_peaks = []

    for sc in scanners:
        sc_data = synth[synth["scanner"] == sc]
        style = SC_STYLES[sc]
        cov_means, cov_margins = [], []

        # Calculate CoV across seeds: CoV_seed = std_seed / mean_seed
        for t in tiers:
            t_data = sc_data[sc_data["tier"] == t]
            seed_covs = []
            for repo, r_df in t_data.groupby("repo_name"):
                v = r_df["execution_time_sec"].to_numpy()
                if len(v) > 1 and np.mean(v) > 0:
                    seed_covs.append(np.std(v, ddof=1) / np.mean(v))

            n_s = len(seed_covs)
            if n_s > 0:
                m_cov = float(np.mean(seed_covs))
                s_cov = float(np.std(seed_covs, ddof=1)) if n_s > 1 else 0.0
                t_crit = stats.t.ppf(0.975, df=n_s - 1) if n_s > 1 else 1.96
                margin_cov = t_crit * (s_cov / math.sqrt(n_s)) if n_s > 0 else 0.0
            else:
                m_cov, margin_cov = 0.0, 0.0

            cov_means.append(m_cov)
            cov_margins.append(margin_cov)
            all_cov_peaks.append(m_cov + margin_cov)

        pos = cov_x + offsets[sc]
        bars = ax_bot.bar(
            pos,
            cov_means,
            yerr=cov_margins,
            width=width,
            capsize=4.0,
            color=style["color"],
            alpha=0.88,
            label=f"{style['label']} CoV",
            edgecolor="white",
            linewidth=0.8,
            zorder=4,
        )

        for p, cm, cmar in zip(pos, cov_means, cov_margins):
            ax_bot.text(
                p,
                cm + cmar + 0.006,
                f"{cm:.3f}",
                ha="center",
                va="bottom",
                fontsize=8,
                weight="bold",
                color=style["color"],
            )

    # Dynamic headroom calculation to avoid any collision between bar labels and ceiling
    max_cov_peak = max(all_cov_peaks) if all_cov_peaks else 0.15
    ax_bot.set_ylim(0, max(0.24, max_cov_peak * 1.35))

    ax_bot.set_xticks(cov_x)
    ax_bot.set_xticklabels([f"{t} Commits" for t in tiers])
    ax_bot.set_xlabel("Repository Commit Depth")
    ax_bot.set_ylabel(r"CoV ($\sigma / \mu$)", weight="bold")
    ax_bot.set_title(r"(B) Relative Execution Variability: Coefficient of Variation ($CoV = \sigma / \mu$) with 95% Student-$t$ CI", weight="bold")
    ax_bot.legend(loc="upper left", fontsize=8.5, framealpha=0.92)
    sns.despine(ax=ax_bot)

    fig.text(
        0.5,
        0.01,
        r"Top: Log-scale execution duration boxplots over N=25 measured runs per tier; diamonds denote worst-case maximum latency tail. Bottom: Coefficient of variation ($CoV = \sigma / \mu$) evaluating within-seed run dispersion.",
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
    """
    Heatmap of synthetic secrets missed by BOTH default scanners ('neither' outcome
    in results/disagreement_summary.csv), with one row per (secret class, encoding)
    that has at least one dual miss and one column per Git lifecycle state.
    """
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
        annot_kws={"fontsize": 18, "weight": "bold", "color": NAVY_HEADER},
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
# Pipeline Entry Point
# ==============================================================================
def plot_all_pecsn(output_dir: Optional[Path] = None) -> None:
    """Master generator invoking all 8 primary benchmark figures (7 PECSN-inspired + residual exposure heatmap)."""
    if not METRICS_SUMMARY_FILE.exists() or not POOLED_ACCURACY_FILE.exists():
        print("[!] Error: Metrics files not found. Run evaluation first.")
        sys.exit(1)

    out_dir = output_dir or FIGURES_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    df_summary = pd.read_csv(METRICS_SUMMARY_FILE)
    df_pooled = pd.read_csv(POOLED_ACCURACY_FILE)

    paired_tests = {}
    if PAIRED_TESTS_FILE.exists():
        with open(PAIRED_TESTS_FILE, "r", encoding="utf-8") as f:
            paired_tests = json.load(f)

    runs_data = {}
    if BENCHMARK_RUNS_FILE.exists():
        with open(BENCHMARK_RUNS_FILE, "r", encoding="utf-8") as f:
            runs_data = json.load(f)

    df_disagreement = pd.DataFrame()
    if DISAGREEMENT_SUMMARY_FILE.exists():
        df_disagreement = pd.read_csv(DISAGREEMENT_SUMMARY_FILE)

    apply_pecsn_style()
    print(f"Generating 8 primary benchmark figures in '{out_dir}' (PNG + SVG)...")

    plot_warmup_convergence(runs_data, output_dir=out_dir)
    plot_empirical_cdf(runs_data, df_summary, output_dir=out_dir)
    plot_trade_off_frontier(df_summary, runs_data=runs_data, output_dir=out_dir)
    plot_secret_concordance(df_disagreement, paired_tests, output_dir=out_dir)
    plot_cicd_budget_contour(df_summary, output_dir=out_dir)
    plot_accuracy_table(df_pooled, paired_tests, output_dir=out_dir)
    plot_execution_time_distribution(runs_data, output_dir=out_dir)
    plot_risk_exposure_heatmap(df_disagreement, output_dir=out_dir)

    print(f"[OK] All 8 primary figures generated successfully in '{out_dir}'.\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate PECSN-inspired benchmark diagnostic figures.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=FIGURES_DIR,
        help="Directory to save generated figures (default: figures/)",
    )
    args = parser.parse_args()
    plot_all_pecsn(output_dir=args.output_dir)
