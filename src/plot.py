import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

from config import FIGURES_DIR, METRICS_SUMMARY_FILE, PLOT_CONFIG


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


def plot_execution_time(df: pd.DataFrame):
    """Plots Execution Time vs Commit Count across repositories."""
    synthetic_df = df[df["repository"].str.startswith("synthetic_repo")].copy()
    if synthetic_df.empty:
        return

    synthetic_df = synthetic_df.sort_values(by="total_commits")

    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = sns.lineplot(
        data=synthetic_df,
        x="total_commits",
        y="execution_time_sec",
        hue="scanner",
        marker="o",
        linewidth=2.5,
        markersize=8,
        palette=PLOT_CONFIG["palette"],
    )

    ax.set_title("Execution Time Scaling Across Commit History", weight="bold", pad=15)
    ax.set_xlabel("Number of Commits in History")
    ax.set_ylabel("Execution Time (seconds)")
    plt.legend(title="Scanner")
    plt.tight_layout()

    out_file = FIGURES_DIR / "execution_time_scaling.png"
    plt.savefig(out_file)
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


def plot_throughput(df: pd.DataFrame):
    """Plots Commit Throughput (Commits/sec) by Scanner."""
    df = df[df["repository"].str.startswith("synthetic_repo")]
    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    
    ax = sns.barplot(
        data=df,
        x="repository",
        y="throughput_commits_sec",
        hue="scanner",
        palette=PLOT_CONFIG["palette"],
    )

    ax.set_title("Scanning Throughput by Repository", weight="bold", pad=15)
    ax.set_xlabel("Repository")
    ax.set_ylabel("Throughput (Commits / Second)")
    plt.xticks(rotation=20, ha="right")
    plt.legend(title="Scanner")
    plt.tight_layout()

    out_file = FIGURES_DIR / "throughput_comparison.png"
    plt.savefig(out_file)
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


def plot_accuracy_metrics(df: pd.DataFrame):
    """Plots Precision, Recall, and F1-score side-by-side."""
    df = df[df["ground_truth_secrets"] > 0]
    metric_cols = ["precision", "recall", "f1_score", "f2_score"]
    melted = pd.melt(
        df,
        id_vars=["scanner", "repository"],
        value_vars=metric_cols,
        var_name="metric",
        value_name="score",
    )

    melted["metric"] = melted["metric"].str.replace("_", " ").str.title()

    plt.figure(figsize=(12, 6), dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=melted,
        x="metric",
        y="score",
        hue="scanner",
        palette=PLOT_CONFIG["palette"],
        errorbar=None,
    )

    ax.set_title("Accuracy Metrics Comparison (Precision, Recall, F1, F2)", weight="bold", pad=15)
    ax.set_xlabel("Evaluation Metric")
    ax.set_ylabel("Score (0.0 - 1.0)")
    ax.set_ylim(0, 1.1)

    # Annotate bar heights
    for p in ax.patches:
        height = p.get_height()
        if not np.isnan(height) and height > 0:
            ax.annotate(
                f"{height:.2f}",
                (p.get_x() + p.get_width() / 2.0, height),
                ha="center",
                va="bottom",
                fontsize=10,
                xytext=(0, 3),
                textcoords="offset points",
            )

    plt.legend(title="Scanner")
    plt.tight_layout()

    out_file = FIGURES_DIR / "accuracy_comparison.png"
    plt.savefig(out_file)
    plt.close()
    print(f"     Generated: {out_file.name}")


def plot_cicd_overhead(df: pd.DataFrame):
    """Plots CI/CD latency overhead percentage."""
    synthetic_df = df[df["repository"].str.startswith("synthetic_repo")].copy()
    if synthetic_df.empty:
        return

    synthetic_df = synthetic_df.sort_values(by="total_commits")

    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=synthetic_df,
        x="total_commits",
        y="cicd_overhead_pct",
        hue="scanner",
        palette=PLOT_CONFIG["palette"],
    )

    ax.set_title("CI/CD Pipeline Latency Overhead (%)", weight="bold", pad=15)
    ax.set_xlabel("Repository Commit Depth")
    ax.set_ylabel("Pipeline Overhead Added (%)")
    plt.legend(title="Scanner")
    plt.tight_layout()

    out_file = FIGURES_DIR / "cicd_overhead.png"
    plt.savefig(out_file)
    plt.close()
    print(f"     Generated: {out_file.name}")


def main():
    if not METRICS_SUMMARY_FILE.exists():
        print(f"Cannot generate plots: '{METRICS_SUMMARY_FILE}' not found.")
        print("Please run: 'make evaluate' first.")
        sys.exit(1)

    df = pd.read_csv(METRICS_SUMMARY_FILE)
    if df.empty:
        print("Metrics summary is empty. No data to plot.")
        sys.exit(1)

    apply_plot_style()
    print(f"Generating report figures in '{FIGURES_DIR}'...")

    plot_execution_time(df)
    plot_throughput(df)
    plot_accuracy_metrics(df)
    plot_cicd_overhead(df)

    print(f"\nAll figures successfully saved to '{FIGURES_DIR}'.")


if __name__ == "__main__":
    main()