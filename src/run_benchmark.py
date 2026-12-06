import json
import os
import platform
import random
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from config import (
    BASELINE_RUNS,
    BENCHMARK_DATA_DIR,
    BENCHMARK_RUNS_FILE,
    DOCKER_CPU_LIMIT,
    MEASURED_RUNS,
    MEMORY_RUNS,
    SHUFFLE_SEED,
    SYNTHETIC_DATA_DIR,
    WARMUP_RUNS,
)
from src.scanners.base import BaseScanner
from src.scanners.gitleaks import GitleaksScanner
from src.scanners.trufflehog import TrufflehogScanner


def discover_target_repositories() -> List[Path]:
    """Finds all synthetic and real-world benchmark Git repositories to scan."""
    target_repos: List[Path] = []
    for root in (SYNTHETIC_DATA_DIR, BENCHMARK_DATA_DIR):
        if root.exists():
            for path in sorted(root.iterdir()):
                if path.is_dir() and (path / ".git").exists():
                    target_repos.append(path)
    return target_repos


def run_benchmarks():
    """Executes all scanners against all repositories using a repeat protocol:
    WARMUP_RUNS discarded runs + MEASURED_RUNS unmonitored timed runs +
    MEMORY_RUNS dedicated post-timing memory runs, with scanner order shuffled
    on every repeat."""
    repos = discover_target_repositories()
    if not repos:
        print("No git repositories found to scan.")
        print("Please run dataset generation first: 'make data'")
        return

    scanners: List[BaseScanner] = [GitleaksScanner(), TrufflehogScanner()]
    rng = random.Random(SHUFFLE_SEED)
    total_per_pair = WARMUP_RUNS + MEASURED_RUNS

    print("=" * 80)
    print(f"Benchmark: {len(repos)} repos x {len(scanners)} scanners x "
          f"({WARMUP_RUNS} warm-up + {MEASURED_RUNS} measured + {MEMORY_RUNS} memory) runs")
    print("=" * 80)

    print("\n---> Measuring empty-process/container startup baseline...")
    baseline: Dict[str, float] = {}
    for sc in scanners:
        times = sc.measure_baseline(BASELINE_RUNS)
        baseline[sc.name] = round(statistics.median(times), 3) if times else 0.0
        print(f"      {sc.name}: median startup {baseline[sc.name]}s over {len(times)} runs")

    meta: Dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {"platform": platform.platform(), "cpu_count": os.cpu_count()},
        "docker_cpu_limit": DOCKER_CPU_LIMIT,
        "warmup_runs": WARMUP_RUNS,
        "measured_runs": MEASURED_RUNS,
        "memory_runs": MEMORY_RUNS,
        "shuffle_seed": SHUFFLE_SEED,
        "images": {sc.name: sc.image_info() for sc in scanners},
        "docker_baseline_sec": baseline,
    }

    all_runs: List[Dict[str, Any]] = []
    failed_pairs: Set[Tuple[str, str]] = set()

    for repo_path in repos:
        print(f"\n---> Target Repository: {repo_path.name}")
        for rep in range(total_per_pair):
            warm = rep < WARMUP_RUNS
            order = scanners[:]
            rng.shuffle(order)  # avoid fixed-order cache effects
            for scanner in order:
                pair = (scanner.name, repo_path.name)
                if pair in failed_pairs:
                    continue  # no point repeating a timeout / crash
                try:
                    # Run 0 and Runs 1-5 stay unmonitored so the memory thread never
                    # confounds cold-start or steady-state latency measurements.
                    meta_run = scanner.scan(repo_path, monitor_memory=False)
                except Exception as e:
                    print(f"       Failed to run {scanner.name} on {repo_path.name}: {e}")
                    failed_pairs.add(pair)
                    continue
                meta_run["run_index"] = rep
                meta_run["warmup"] = warm
                meta_run["phase"] = "warmup" if warm else "timed"
                all_runs.append(meta_run)
                tag = "warm-up" if warm else f"run {rep - WARMUP_RUNS + 1}/{MEASURED_RUNS}"
                print(f"      {scanner.name.capitalize()} [{tag}]: "
                      f"{meta_run['execution_time_sec']}s | Findings: {meta_run['findings_count']}")
                if meta_run["status"] != "SUCCESS":
                    failed_pairs.add(pair)

        # Dedicated post-timing memory pass: excluded from all timing statistics.
        for rep in range(MEMORY_RUNS):
            order = scanners[:]
            rng.shuffle(order)
            for scanner in order:
                pair = (scanner.name, repo_path.name)
                if pair in failed_pairs:
                    continue
                try:
                    meta_run = scanner.scan(repo_path, monitor_memory=True)
                except Exception as e:
                    print(f"       Failed memory run for {scanner.name} on {repo_path.name}: {e}")
                    failed_pairs.add(pair)
                    continue
                meta_run["run_index"] = -1 - rep
                meta_run["warmup"] = False
                meta_run["phase"] = "memory"
                all_runs.append(meta_run)
                print(f"      {scanner.name.capitalize()} [mem {rep + 1}/{MEMORY_RUNS}]: "
                      f"{meta_run['peak_memory_mb']} MB | {meta_run['execution_time_sec']}s")

    payload = {"meta": meta, "runs": all_runs}
    with open(BENCHMARK_RUNS_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print("\n" + "=" * 80)
    print("Benchmark execution finished.")
    print(f"Run metadata saved to: {BENCHMARK_RUNS_FILE}")
    print("    Next step: run 'make evaluate' or 'python -m src.evaluation.evaluator'")
    print("=" * 80)


def main():
    run_benchmarks()


if __name__ == "__main__":
    main()