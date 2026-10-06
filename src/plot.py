import sys
from typing import List

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

from config import (
    FIGURES_DIR,
    METRICS_SUMMARY_FILE,
    PLOT_CONFIG,
    POOLED_ACCURACY_FILE,
)

PALETTE = PLOT_CONFIG["palette"]


def apply_plot_style():
    """Sets a clean, publication-ready visual style."""
    sns.set_theme(style="whitegrid", font=PLOT_CONFIG.get("font_family", "sans-serif"))
    plt.rcParams.update({
        "font.size": 11,
        "axes.labelsize": 12,
        "axes.titlesize": 13,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "legend.fontsize": 11,
        "figure.titlesize": 14,
    })


def _save(name: str, **kwargs) -> None:
    out_file = FIGURES_DIR / name
    plt.savefig(out_file, **kwargs)
    plt.close()
    print(f"    Generated: {out_file.name}")


def _synthetic(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["repository"].str.startswith("synthetic_repo")].copy()


def _group_order(df: pd.DataFrame) -> List[str]:
    groups = list(df["plot_group"].unique())
    synth = sorted((g for g in groups if g.startswith("synthetic_")), key=lambda g: int(g.split("_")[1]))
    others = sorted(g for g in groups if not g.startswith("synthetic_"))
    return synth + others


# ------------------------------------------------------------------------------
# Performance (each synthetic point = median of repeats for one seed's repo;
# the line/bar = median over seeds with a bootstrap 95% CI)
# ------------------------------------------------------------------------------
def plot_execution_time(df: pd.DataFrame):
    synth = _synthetic(df)
    if synth.empty:
        return
    synth = synth.sort_values("total_commits")

    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = sns.lineplot(
        data=synth, x="total_commits", y="execution_time_sec", hue="scanner",
        estimator="median", errorbar=("ci", 95),
        marker="o", linewidth=2.5, markersize=8, palette=PALETTE,
    )
    ax.set_title("Execution Time vs Commit History (median over seeds, 95% CI)", weight="bold", pad=15)
    ax.set_xlabel("Number of Commits in History")
    ax.set_ylabel("Wall-clock time incl. Docker startup (s)")
    plt.legend(title="Scanner")
    plt.tight_layout()
    _save("execution_time_scaling.png")


def plot_scaling_loglog(df: pd.DataFrame):
    """Fits log10(net time) = a + b*log10(commits); b is the scaling exponent.
    Net time = median time minus empty-container startup. Synthetic repos are tiny,
    so net time can sit near the noise floor: treat exponents as indicative only
    and prefer the full-history real repo for strong claims."""
    synth = _synthetic(df)
    if synth["total_commits"].nunique() < 3:
        return
    synth["y"] = synth["net_time_sec"].clip(lower=1e-3)

    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = plt.gca()
    for scanner, g in synth.groupby("scanner"):
        x = g["total_commits"].to_numpy(float)
        y = g["y"].to_numpy(float)
        slope, intercept = np.polyfit(np.log10(x), np.log10(y), 1)
        color = PALETTE.get(scanner)
        ax.scatter(x, y, alpha=0.45, color=color)
        xs = np.linspace(x.min(), x.max(), 50)
        ax.plot(xs, 10 ** (intercept + slope * np.log10(xs)), color=color, linewidth=2.2,
                label=f"{scanner} (exponent {slope:.2f})")
        print(f"    Scaling exponent {scanner}: {slope:.2f}")

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_title("Scaling Fit (log-log, net of container startup)", weight="bold", pad=15)
    ax.set_xlabel("Commits (log)")
    ax.set_ylabel("Net scan time (s, log)")
    plt.legend(title="Scanner")
    plt.tight_layout()
    _save("scaling_loglog.png")


def _tier_bar(df: pd.DataFrame, y: str, title: str, ylabel: str, fname: str):
    synth = _synthetic(df).sort_values("total_commits")
    if synth.empty:
        return
    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=synth, x="total_commits", y=y, hue="scanner",
        estimator="median", errorbar=("ci", 95), palette=PALETTE,
        order=sorted(synth["total_commits"].unique()),
    )
    ax.set_title(title, weight="bold", pad=15)
    ax.set_xlabel("Repository Commit Depth")
    ax.set_ylabel(ylabel)
    plt.legend(title="Scanner")
    plt.tight_layout()
    _save(fname)


def plot_throughput(df: pd.DataFrame):
    _tier_bar(df, "throughput_commits_sec", "Scanning Throughput by Commit Depth (median, 95% CI)",
              "Throughput (Commits / Second)", "throughput_comparison.png")


def plot_cicd_overhead(df: pd.DataFrame):
    _tier_bar(df, "cicd_overhead_pct", "CI/CD Pipeline Latency Overhead (120 s baseline pipeline)",
              "Pipeline Overhead Added (%)", "cicd_overhead.png")


def plot_peak_memory(df: pd.DataFrame):
    valid = df[df["peak_memory_mb"] > 0]
    dropped = len(df) - len(valid)
    if dropped:
        print(f"    Note: {dropped} row(s) with 0 MB memory (monitor missed the run) excluded from memory plot.")
    if valid.empty:
        return
    plt.figure(figsize=(11, 5), dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=valid, x="plot_group", y="peak_memory_mb", hue="scanner",
        estimator="median", errorbar=("ci", 95), palette=PALETTE,
        order=_group_order(valid),
    )
    ax.set_title("Peak cgroup Memory (includes page cache)", weight="bold", pad=15)
    ax.set_xlabel("Repository / Synthetic Tier")
    ax.set_ylabel("Peak memory (MB)")
    plt.xticks(rotation=20, ha="right")
    plt.legend(title="Scanner")
    plt.tight_layout()
    _save("peak_memory_comparison.png")


# ------------------------------------------------------------------------------
# Accuracy (pooled / micro-averaged, Wilson 95% intervals on precision & recall)
# ------------------------------------------------------------------------------
def plot_accuracy_metrics(pooled: pd.DataFrame):
    valid = pooled.dropna(subset=["recall"])
    if valid.empty:
        return
    groups = list(valid["group"].unique())
    metrics = ["precision", "recall", "f1_score", "f2_score"]
    labels = ["Precision", "Recall", "F1", "F2"]

    fig, axes = plt.subplots(1, len(groups), figsize=(6.5 * len(groups), 6),
                             dpi=PLOT_CONFIG["dpi"], squeeze=False, sharey=True)
    for ax, grp in zip(axes[0], groups):
        sub = valid[valid["group"] == grp].reset_index(drop=True)
        n = len(sub)
        width = 0.8 / max(n, 1)
        x = np.arange(len(metrics))
        for i, r in sub.iterrows():
            vals = np.array([0.0 if pd.isna(r[m]) else r[m] for m in metrics])
            err = np.zeros((2, len(metrics)))
            for j, m in enumerate(metrics):
                if m in ("precision", "recall") and not pd.isna(r[f"{m}_ci_low"]):
                    err[0, j] = max(vals[j] - r[f"{m}_ci_low"], 0.0)
                    err[1, j] = max(r[f"{m}_ci_high"] - vals[j], 0.0)
            pos = x + (i - (n - 1) / 2) * width
            ax.bar(pos, vals, width, yerr=err, capsize=4, label=r["scanner"], color=PALETTE.get(r["scanner"]))
            for p, v in zip(pos, vals):
                ax.annotate(f"{v:.2f}", (p, v), ha="center", va="bottom", fontsize=9,
                            xytext=(0, 12), textcoords="offset points")
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_ylim(0, 1.2)
        gt = int(sub["ground_truth_secrets"].iloc[0])
        ax.set_title(f"{grp}\n(n={gt} secrets)", weight="bold")
        ax.legend(title="Scanner")
    axes[0][0].set_ylabel("Score (0.0 - 1.0); whiskers = Wilson 95% CI")
    plt.suptitle("Accuracy Metrics (pooled TP/FP/FN)", y=1.02, weight="bold")
    plt.tight_layout()
    _save("accuracy_comparison.png", bbox_inches="tight")


def plot_findings_breakdown(pooled: pd.DataFrame):
    if pooled.empty:
        return
    melted = pd.melt(pooled, id_vars=["scanner", "group"], value_vars=["tp", "fp", "fn"],
                     var_name="outcome", value_name="count")
    melted["outcome"] = melted["outcome"].str.upper()
    melted["label"] = melted["scanner"].str.capitalize() + "\n(" + melted["group"] + ")"

    plt.figure(figsize=(13, 6), dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(data=melted, x="label", y="count", hue="outcome",
                     palette={"TP": "#2ca02c", "FP": "#d62728", "FN": "#7f7f7f"})
    ax.set_title("Findings Breakdown (TP vs. FP vs. FN, pooled)", weight="bold", pad=15)
    ax.set_xlabel("Scanner & Target")
    ax.set_ylabel("Count")
    plt.xticks(rotation=20, ha="right")
    plt.legend(title="Outcome Category")
    plt.tight_layout()
    _save("findings_breakdown.png")


def plot_confusion_matrices(pooled: pd.DataFrame, target_group: str = "owasp-wrongsecrets"):
    repo_df = pooled[pooled["group"] == target_group]
    if repo_df.empty:
        return

    fig, axes = plt.subplots(1, 2, figsize=(12, 5), dpi=PLOT_CONFIG["dpi"])
    for idx, scanner in enumerate(["gitleaks", "trufflehog"]):
        row = repo_df[repo_df["scanner"] == scanner]
        if row.empty:
            continue
        tp, fp, fn = (int(row[c].values[0]) for c in ("tp", "fp", "fn"))
        matrix_data = np.array([[tp, fn], [fp, 0]])
        annot = np.array([[f"TP\n{tp}", f"FN\n{fn}"], [f"FP\n{fp}", "TN\nN/A*"]])
        sns.heatmap(matrix_data, annot=annot, fmt="", cmap="Blues" if scanner == "gitleaks" else "Oranges",
                    cbar=False, ax=axes[idx], linewidths=2, linecolor="white",
                    annot_kws={"size": 13, "weight": "bold"})
        axes[idx].set_title(f"{scanner.upper()} ({target_group})", weight="bold", pad=12)
        axes[idx].set_xticklabels(["Alert (Positive)", "No Alert (Negative)"], weight="semibold")
        axes[idx].set_yticklabels(["Actual Secret", "Actual Non-Secret"], rotation=0, weight="semibold")
        axes[idx].set_xlabel("Scanner Output")
        axes[idx].set_ylabel("Ground Truth")

    plt.suptitle(f"Confusion Matrix Comparison: {target_group}\n(*TN omitted due to non-secret search space size)",
                 fontsize=12, y=1.03, style="italic")
    plt.tight_layout()
    _save(f"confusion_matrix_{target_group}.png", bbox_inches="tight")


def plot_precision_recall_scatter(pooled: pd.DataFrame):
    valid = pooled.dropna(subset=["precision", "recall"])
    if valid.empty:
        return
    plt.figure(figsize=(9, 6), dpi=PLOT_CONFIG["dpi"])
    ax = sns.scatterplot(data=valid, x="precision", y="recall", hue="scanner", style="group",
                         s=160, palette=PALETTE)
    pad = 0.05
    ax.set_xlim(max(0.0, valid["precision"].min() - pad), 1.0 + pad)
    ax.set_ylim(max(0.0, valid["recall"].min() - pad), 1.0 + pad)
    ax.set_title("Precision vs. Recall Trade-Off (pooled)", weight="bold", pad=15)
    ax.set_xlabel("Precision (Lower False Positives →)")
    ax.set_ylabel("Recall / Detection Rate (Lower Misses →)")
    ax.axline((0, 0), slope=1, color="grey", linestyle="--", alpha=0.4)
    plt.legend(bbox_to_anchor=(1.03, 1), loc="upper left")
    plt.tight_layout()
    _save("precision_vs_recall_scatter.png", bbox_inches="tight")


def main():
    if not METRICS_SUMMARY_FILE.exists() or not POOLED_ACCURACY_FILE.exists():
        print("Cannot generate plots: metrics files not found.")
        print("Please run: 'make evaluate' first.")
        sys.exit(1)

    df = pd.read_csv(METRICS_SUMMARY_FILE)
    pooled = pd.read_csv(POOLED_ACCURACY_FILE)
    if df.empty:
        print("Metrics summary is empty. No data to plot.")
        sys.exit(1)

    apply_plot_style()
    print(f"Generating report figures in '{FIGURES_DIR}'...")

    plot_execution_time(df)
    plot_scaling_loglog(df)
    plot_throughput(df)
    plot_peak_memory(df)
    plot_cicd_overhead(df)

    plot_accuracy_metrics(pooled)
    plot_findings_breakdown(pooled)
    plot_precision_recall_scatter(pooled)
    plot_confusion_matrices(pooled, target_group="owasp-wrongsecrets")

    print(f"\nAll figures successfully saved to '{FIGURES_DIR}'.")


if __name__ == "__main__":
    main()