import json
import os
import shutil
from pathlib import Path
from typing import Dict, List

import git
from git import RemoteProgress
from tqdm import tqdm

from config import BENCHMARK_DATA_DIR, DATA_DIR
from src.dataset.benchmark_manifest import BENCHMARK_GROUND_TRUTH

BENCHMARK_REPOSITORIES: List[Dict[str, str]] = [
    {
        "name": "owasp-wrongsecrets",
        "url": "https://github.com/OWASP/wrongsecrets.git",
        "branch": "master",
        "description": "OWASP vulnerable application with deliberate secret leaks",
    },
    {
        "name": "flask-sample",
        "url": "https://github.com/pallets/flask.git",
        "branch": "3.0.0",
        "description": "Clean production Python codebase (False Positive baseline)",
    },
]


class CloneProgress(RemoteProgress):
    """Hooks Git clone events to a tqdm progress bar for real-time % visibility."""

    def __init__(self, desc: str = "Downloading"):
        super().__init__()
        self.pbar = tqdm(total=100, unit="%", desc=desc, leave=True)

    def update(self, op_code, cur_count, max_count=None, message=""):
        if max_count:
            pct = int((cur_count / max_count) * 100)
            self.pbar.n = pct
            self.pbar.set_postfix_str(f"{message or 'Receiving objects'}")
            self.pbar.refresh()


def get_repo_size_mb(repo_path: Path) -> float:
    """Calculates total disk size of the repository in MB."""
    total_bytes = sum(f.stat().st_size for f in repo_path.rglob("*") if f.is_file())
    return round(total_bytes / (1024 * 1024), 2)


def fetch_repository(repo_info: Dict[str, str]) -> None:
    """Fast shallow clones repo at depth=1 with a live % progress bar."""
    repo_name = repo_info["name"]
    repo_url = repo_info["url"]
    branch = repo_info.get("branch", "master")
    target_dir = BENCHMARK_DATA_DIR / repo_name

    if target_dir.exists() and (target_dir / ".git").exists():
        print(f"[-] '{repo_name}' already exists in '{target_dir}'. Skipping.")
        return
    elif target_dir.exists():
        shutil.rmtree(target_dir)

    print(f"\n[+] Cloning '{repo_name}' ({branch} @ depth=1)...")

    progress = CloneProgress(desc=f"    {repo_name}")
    try:
        # Shallow clone directly to target tag/branch with live % progress bar
        repo = git.Repo.clone_from(
            repo_url,
            target_dir,
            branch=branch,
            depth=1,
            progress=progress,
        )
        progress.pbar.n = 100
        progress.pbar.refresh()
        progress.pbar.close()

        commit_count = len(list(repo.iter_commits()))
        size_mb = get_repo_size_mb(target_dir)

        print(f"    [✓] Ready: {repo.head.commit.hexsha[:8]} | Commits: {commit_count} | Size: {size_mb} MB")

    except Exception as e:
        progress.pbar.close()
        print(f"[!] Error fetching repository '{repo_name}': {e}")
        if target_dir.exists():
            shutil.rmtree(target_dir)


def main():
    BENCHMARK_DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[*] Preparing {len(BENCHMARK_REPOSITORIES)} benchmark repositories in '{BENCHMARK_DATA_DIR}'...")

    for repo_info in BENCHMARK_REPOSITORIES:
        fetch_repository(repo_info)

    # Save Ground Truth Manifest
    manifest_file = DATA_DIR / "benchmark_ground_truth.json"
    with open(manifest_file, "w", encoding="utf-8") as f:
        json.dump(BENCHMARK_GROUND_TRUTH, f, indent=2)

    print(f"\n[✓] Benchmark ground truth saved to '{manifest_file}' ({len(BENCHMARK_GROUND_TRUTH)} secrets recorded)")
    print("All benchmark repositories ready.")


if __name__ == "__main__":
    main()