import sys
from pathlib import Path
from typing import Optional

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
    synth_df = df[df["repository"].str.startswith("synthetic_repo")].copy()
    if synth_df.empty:
        return

    plt.figure(figsize=PLOT_CONFIG["figure_size"], dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=synth_df,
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


def plot_peak_memory(df: pd.DataFrame):
    """Plots Peak Memory (cgroup RSS) across all repositories."""
    plt.figure(figsize=(11, 5), dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=df,
        x="repository",
        y="peak_memory_mb",
        hue="scanner",
        palette=PLOT_CONFIG["palette"],
    )

    ax.set_title("Peak Memory Consumption (cgroup RSS)", weight="bold", pad=15)
    ax.set_xlabel("Repository")
    ax.set_ylabel("Peak RAM (MB)")
    plt.xticks(rotation=20, ha="right")
    plt.legend(title="Scanner")
    plt.tight_layout()

    out_file = FIGURES_DIR / "peak_memory_comparison.png"
    plt.savefig(out_file)
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


def plot_accuracy_metrics(df: pd.DataFrame):
    """Plots Precision, Recall, F1, and F2 scores side-by-side."""
    valid_df = df[df["ground_truth_secrets"] > 0].copy()
    if valid_df.empty:
        return

    metric_cols = ["precision", "recall", "f1_score", "f2_score"]
    melted = pd.melt(
        valid_df,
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
    ax.set_ylim(0, 1.15)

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
    print(f"    [✓] Generated: {out_file.name}")


def plot_findings_breakdown(df: pd.DataFrame):
    """Plots absolute True Positives, False Positives, and False Negatives counts."""
    # Prioritize benchmark repos and sample synthetic tiers
    selected_repos = [
        "owasp-wrongsecrets",
        "flask-sample",
        "synthetic_repo_1000_commits",
        "synthetic_repo_200_commits",
    ]
    subset = df[df["repository"].isin(selected_repos)].copy()
    if subset.empty:
        subset = df.copy()

    melted = pd.melt(
        subset,
        id_vars=["scanner", "repository"],
        value_vars=["true_positives (TP)", "false_positives (FP)", "false_negatives (FN)"],
        var_name="outcome",
        value_name="count",
    )
    melted["outcome"] = melted["outcome"].str.replace(r"\s*\(.*\)", "", regex=True).str.title()
    melted["label"] = melted["scanner"].str.capitalize() + "\n(" + melted["repository"] + ")"

    palette_outcomes = {
        "True_Positives": "#2ca02c",   # Green
        "False_Positives": "#d62728",  # Red
        "False_Negatives": "#7f7f7f",  # Gray
    }

    plt.figure(figsize=(13, 6), dpi=PLOT_CONFIG["dpi"])
    ax = sns.barplot(
        data=melted,
        x="label",
        y="count",
        hue="outcome",
        palette=palette_outcomes,
    )

    ax.set_title("Findings Breakdown (TP vs. FP vs. FN)", weight="bold", pad=15)
    ax.set_xlabel("Scanner & Target Repository")
    ax.set_ylabel("Count")
    plt.xticks(rotation=20, ha="right")
    plt.legend(title="Outcome Category")
    plt.tight_layout()

    out_file = FIGURES_DIR / "findings_breakdown.png"
    plt.savefig(out_file)
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


def plot_confusion_matrices(df: pd.DataFrame, target_repo: str = "owasp-wrongsecrets"):
    """Plots side-by-side 2x2 confusion matrix heatmaps for Gitleaks and TruffleHog."""
    repo_df = df[df["repository"] == target_repo].copy()
    if repo_df.empty:
        return

    scanners = ["gitleaks", "trufflehog"]
    fig, axes = plt.subplots(1, 2, figsize=(12, 5), dpi=PLOT_CONFIG["dpi"])

    for idx, scanner in enumerate(scanners):
        row = repo_df[repo_df["scanner"] == scanner]
        if row.empty:
            continue

        tp = int(row["true_positives (TP)"].values[0])
        fp = int(row["false_positives (FP)"].values[0])
        fn = int(row["false_negatives (FN)"].values[0])

        matrix_data = np.array([
            [tp, fn],
            [fp, 0],
        ])

        annot = np.array([
            [f"TP\n{tp}", f"FN\n{fn}"],
            [f"FP\n{fp}", "TN\nN/A*"],
        ])

        cmap = "Blues" if scanner == "gitleaks" else "Oranges"

        sns.heatmap(
            matrix_data,
            annot=annot,
            fmt="",
            cmap=cmap,
            cbar=False,
            ax=axes[idx],
            linewidths=2,
            linecolor="white",
            annot_kws={"size": 13, "weight": "bold"},
        )

        axes[idx].set_title(f"{scanner.upper()} ({target_repo})", weight="bold", pad=12)
        axes[idx].set_xticklabels(["Alert (Positive)", "No Alert (Negative)"], weight="semibold")
        axes[idx].set_yticklabels(["Actual Secret", "Actual Non-Secret"], rotation=0, weight="semibold")
        axes[idx].set_xlabel("Scanner Output")
        axes[idx].set_ylabel("Ground Truth")

    plt.suptitle(
        f"Confusion Matrix Comparison: {target_repo}\n(*TN omitted due to non-secret search space size)",
        fontsize=12,
        y=1.03,
        style="italic",
    )
    plt.tight_layout()

    out_file = FIGURES_DIR / f"confusion_matrix_{target_repo}.png"
    plt.savefig(out_file, bbox_inches="tight")
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


def plot_precision_recall_scatter(df: pd.DataFrame):
    """Plots Precision vs. Recall across all evaluated repositories."""
    valid_df = df.dropna(subset=["precision", "recall"]).copy()
    if valid_df.empty:
        return

    plt.figure(figsize=(9, 6), dpi=PLOT_CONFIG["dpi"])
    ax = sns.scatterplot(
        data=valid_df,
        x="precision",
        y="recall",
        hue="scanner",
        style="repository",
        s=160,
        palette=PLOT_CONFIG["palette"],
    )

    ax.set_xlim(0.25, 1.05)
    ax.set_ylim(0.20, 1.05)
    ax.set_title("Precision vs. Recall Trade-Off", weight="bold", pad=15)
    ax.set_xlabel("Precision (Lower False Positives →)")
    ax.set_ylabel("Recall / Detection Rate (Lower Misses →)")
    ax.axline((0, 0), slope=1, color="grey", linestyle="--", alpha=0.4)
    plt.legend(bbox_to_anchor=(1.03, 1), loc="upper left")
    plt.tight_layout()

    out_file = FIGURES_DIR / "precision_vs_recall_scatter.png"
    plt.savefig(out_file, bbox_inches="tight")
    plt.close()
    print(f"    [✓] Generated: {out_file.name}")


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
    print(f"    [✓] Generated: {out_file.name}")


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

    # Scaling & Performance
    plot_execution_time(df)
    plot_throughput(df)
    plot_peak_memory(df)
    plot_cicd_overhead(df)

    # Accuracy & Error Analysis
    plot_accuracy_metrics(df)
    plot_findings_breakdown(df)
    plot_precision_recall_scatter(df)
    plot_confusion_matrices(df, target_repo="owasp-wrongsecrets")

    print(f"\nAll figures successfully saved to '{FIGURES_DIR}'.")


if __name__ == "__main__":
    main()