import json
import os
import shutil
from pathlib import Path
from typing import Dict, List, Optional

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
        # FIX: the ground truth secret values in benchmark_manifest.py were recorded
        # against this exact commit. wrongsecrets is an actively maintained repo --
        # cloning "master" without pinning fetches whatever is currently at HEAD,
        # which drifts over time and stops matching the hardcoded ground truth
        # (symptom: scanners find real secrets, but 0 of them match, because the
        # actual secret strings/paths have changed upstream). Pinning here and
        # actually checking it out keeps the benchmark reproducible.
        # This commit must exist and be reachable on the remote -- verify with
        # `git ls-remote https://github.com/OWASP/wrongsecrets.git <sha>` before
        # changing it. The previous pin was unreachable (likely rewritten/squashed
        # upstream history) and ground truth had already drifted from it -- see
        # benchmark_manifest.py for the corrected values matching THIS commit.
        "commit": "0beb10edef918533dd7a6b01045e163d53caa701",
        "description": "OWASP vulnerable application with deliberate secret leaks",
    },
    {
        "name": "flask-sample",
        "url": "https://github.com/pallets/flask.git",
        "branch": "3.0.0",  # a tag, effectively immutable -- no pinning needed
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


def _clone_pinned_commit(repo_url: str, target_dir: Path, commit_sha: str, progress: CloneProgress) -> git.Repo:
    """
    Shallow-fetches and checks out a specific commit SHA rather than a moving branch
    tip. Requires the remote to allow fetching arbitrary reachable SHAs (GitHub does).
    """
    repo = git.Repo.init(target_dir)
    origin = repo.create_remote("origin", repo_url)
    origin.fetch(commit_sha, depth=1, progress=progress)
    repo.git.checkout(commit_sha)
    return repo


def fetch_repository(repo_info: Dict[str, str]) -> None:
    """Fast shallow clones repo at depth=1 with a live % progress bar."""
    repo_name = repo_info["name"]
    repo_url = repo_info["url"]
    branch = repo_info.get("branch", "master")
    pinned_commit: Optional[str] = repo_info.get("commit")
    target_dir = BENCHMARK_DATA_DIR / repo_name

    if target_dir.exists() and (target_dir / ".git").exists():
        # Even if already cloned, verify it's actually at the commit we expect --
        # otherwise a stale local clone from before pinning was added would silently
        # keep producing mismatched ground truth.
        if pinned_commit:
            try:
                existing_repo = git.Repo(target_dir)
                current_sha = existing_repo.head.commit.hexsha
                if current_sha != pinned_commit:
                    print(
                        f"[!] '{repo_name}' exists but is at {current_sha[:8]}, "
                        f"expected pinned commit {pinned_commit[:8]}. Re-cloning."
                    )
                    shutil.rmtree(target_dir)
                else:
                    print(f"[-] '{repo_name}' already exists at pinned commit {pinned_commit[:8]}. Skipping.")
                    return
            except Exception:
                print(f"[!] '{repo_name}' exists but could not be verified. Re-cloning.")
                shutil.rmtree(target_dir)
        else:
            print(f"[-] '{repo_name}' already exists in '{target_dir}'. Skipping.")
            return
    elif target_dir.exists():
        shutil.rmtree(target_dir)

    target_dir.mkdir(parents=True, exist_ok=True)

    label = f"{branch} @ depth=1" if not pinned_commit else f"pinned {pinned_commit[:8]} @ depth=1"
    print(f"\n[+] Cloning '{repo_name}' ({label})...")

    progress = CloneProgress(desc=f"    {repo_name}")
    try:
        if pinned_commit:
            repo = _clone_pinned_commit(repo_url, target_dir, pinned_commit, progress)
        else:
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

        actual_sha = repo.head.commit.hexsha
        if pinned_commit and actual_sha != pinned_commit:
            print(f"    [!] WARNING: expected {pinned_commit[:8]} but got {actual_sha[:8]}")

        commit_count = len(list(repo.iter_commits()))
        size_mb = get_repo_size_mb(target_dir)

        print(f"    [✓] Ready: {actual_sha[:8]} | Commits: {commit_count} | Size: {size_mb} MB")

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