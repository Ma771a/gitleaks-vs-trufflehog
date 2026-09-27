import json
from pathlib import Path
from typing import List

from config import BENCHMARK_DATA_DIR, RESULTS_DIR, SYNTHETIC_DATA_DIR
from src.scanners.base import BaseScanner
from src.scanners.gitleaks import GitleaksScanner
from src.scanners.trufflehog import TrufflehogScanner


def discover_target_repositories() -> List[Path]:
    """Finds all synthetic and real-world benchmark Git repositories to scan."""
    target_repos: List[Path] = []

    # 1. Discover synthetic repos
    if SYNTHETIC_DATA_DIR.exists():
        for path in sorted(SYNTHETIC_DATA_DIR.iterdir()):
            if path.is_dir() and (path / ".git").exists():
                target_repos.append(path)

    # 2. Discover real-world benchmark repos
    if BENCHMARK_DATA_DIR.exists():
        for path in sorted(BENCHMARK_DATA_DIR.iterdir()):
            if path.is_dir() and (path / ".git").exists():
                target_repos.append(path)

    return target_repos


def run_benchmarks():
    """Executes all configured scanners against discovered repositories."""
    repos = discover_target_repositories()

    if not repos:
        print("No git repositories found to scan.")
        print("Please run dataset generation first: 'make data'")
        return

    # Instantiate scanners
    scanners: List[BaseScanner] = [
        GitleaksScanner(),
        TrufflehogScanner(),
    ]

    print("=" * 80)
    print(f"Starting benchmark suite on {len(repos)} repositories across {len(scanners)} scanners")
    print("=" * 80)

    all_run_metadata = []

    for repo_path in repos:
        print(f"\n---> Target Repository: {repo_path.name}")
        
        for scanner in scanners:
            try:
                meta = scanner.scan(repo_path)
                all_run_metadata.append(meta)
                print(
                    f"      {scanner.name.capitalize()}: "
                    f"{meta['execution_time_sec']}s | "
                    f"{meta['throughput_commits_per_sec']} commits/s | "
                    f"Findings: {meta['findings_count']}"
                )
            except Exception as e:
                print(f"       Failed to run {scanner.name} on {repo_path.name}: {e}")

    # Save aggregated execution run metadata for the evaluator
    benchmark_runs_file = RESULTS_DIR / "benchmark_runs.json"
    with open(benchmark_runs_file, "w", encoding="utf-8") as f:
        json.dump(all_run_metadata, f, indent=2)

    print("\n" + "=" * 80)
    print(f"Benchmark execution finished.")
    print(f"Run metadata saved to: {benchmark_runs_file}")
    print("    Next step: run 'make evaluate' or 'python -m src.evaluation.evaluator'")
    print("=" * 80)


def main():
    run_benchmarks()


if __name__ == "__main__":
    main()