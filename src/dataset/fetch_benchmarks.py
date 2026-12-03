import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import git
from git import RemoteProgress
from tqdm import tqdm

from config import BENCHMARK_DATA_DIR, DATA_DIR
from src.dataset.benchmark_manifest import BENCHMARK_GROUND_TRUTH
# Clears read-only flags on .git/objects before deleting (plain shutil.rmtree raises
# PermissionError on Windows when a stale clone has to be removed and re-cloned).
from src.dataset.generate_synthetic import safe_rmtree

# depth=1 -> shallow snapshot (accuracy benchmarks: ground truth is per-snapshot)
# depth=None -> full history (performance/scaling only; see PERFORMANCE_ONLY_REPOS)
BENCHMARK_REPOSITORIES: List[Dict[str, Any]] = [
    {
        "name": "owasp-wrongsecrets",
        "url": "https://github.com/OWASP/wrongsecrets.git",
        "branch": "master",
        "commit": "0beb10edef918533dd7a6b01045e163d53caa701",
        "depth": 1,
        "description": "OWASP vulnerable application with deliberate secret leaks",
    },
    {
        "name": "flask-sample",
        "url": "https://github.com/pallets/flask.git",
        "branch": "3.0.0",  # a tag, effectively immutable -- no pinning needed
        "depth": 1,
        "description": "Clean production Python codebase (False Positive baseline)",
    },
    {
        "name": "flask-history",
        "url": "https://github.com/pallets/flask.git",
        "branch": "3.0.0",
        "depth": None,
        "description": "Flask with FULL commit history (real-history throughput; no accuracy GT)",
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
    """Shallow-fetches and checks out a specific commit SHA rather than a moving
    branch tip. Requires the remote to allow fetching reachable SHAs (GitHub does)."""
    repo = git.Repo.init(target_dir)
    origin = repo.create_remote("origin", repo_url)
    origin.fetch(commit_sha, depth=1, progress=progress)
    repo.git.checkout(commit_sha)
    return repo


def _can_reuse(target_dir: Path, repo_name: str, pinned_commit: Optional[str], depth: Optional[int]) -> bool:
    """An existing clone is reused only if it matches the pinned commit and the
    requested history depth; otherwise stale data would silently skew results."""
    try:
        existing = git.Repo(target_dir)
        if pinned_commit and existing.head.commit.hexsha != pinned_commit:
            print(f"'{repo_name}' is at {existing.head.commit.hexsha[:8]}, "
                  f"expected pinned {pinned_commit[:8]}. Re-cloning.")
            return False
        if depth is None and (target_dir / ".git" / "shallow").exists():
            print(f"'{repo_name}' is a shallow clone but full history is required. Re-cloning.")
            return False
        return True
    except Exception:
        print(f"'{repo_name}' exists but could not be verified. Re-cloning.")
        return False


def fetch_repository(repo_info: Dict[str, Any]) -> None:
    """Clones a repo (shallow or full history) with a live % progress bar."""
    repo_name = repo_info["name"]
    repo_url = repo_info["url"]
    branch = repo_info.get("branch", "master")
    depth: Optional[int] = repo_info.get("depth", 1)
    pinned_commit: Optional[str] = repo_info.get("commit")
    target_dir = BENCHMARK_DATA_DIR / repo_name

    if target_dir.exists() and (target_dir / ".git").exists():
        if _can_reuse(target_dir, repo_name, pinned_commit, depth):
            print(f"[-] '{repo_name}' already present and valid. Skipping.")
            return
        safe_rmtree(target_dir)
    elif target_dir.exists():
        safe_rmtree(target_dir)

    target_dir.mkdir(parents=True, exist_ok=True)

    depth_label = "full history" if depth is None else f"depth={depth}"
    label = f"pinned {pinned_commit[:8]} @ {depth_label}" if pinned_commit else f"{branch} @ {depth_label}"
    print(f"\nCloning '{repo_name}' ({label})...")

    progress = CloneProgress(desc=f"    {repo_name}")
    try:
        if pinned_commit:
            repo = _clone_pinned_commit(repo_url, target_dir, pinned_commit, progress)
        else:
            kwargs: Dict[str, Any] = {"branch": branch, "progress": progress}
            if depth is not None:
                kwargs["depth"] = depth
            repo = git.Repo.clone_from(repo_url, target_dir, **kwargs)

        progress.pbar.n = 100
        progress.pbar.refresh()
        progress.pbar.close()

        actual_sha = repo.head.commit.hexsha
        if pinned_commit and actual_sha != pinned_commit:
            print(f"    WARNING: expected {pinned_commit[:8]} but got {actual_sha[:8]}")

        commit_count = len(list(repo.iter_commits()))
        size_mb = get_repo_size_mb(target_dir)
        print(f"    Ready: {actual_sha[:8]} | Commits: {commit_count} | Size: {size_mb} MB")

    except Exception as e:
        progress.pbar.close()
        print(f"Error fetching repository '{repo_name}': {e}")
        if target_dir.exists():
            safe_rmtree(target_dir)
        raise RuntimeError(f"Failed to clone required benchmark repository '{repo_name}': {e}") from e


def main():
    BENCHMARK_DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Preparing {len(BENCHMARK_REPOSITORIES)} benchmark repositories in '{BENCHMARK_DATA_DIR}'...")

    for repo_info in BENCHMARK_REPOSITORIES:
        fetch_repository(repo_info)

    manifest_file = DATA_DIR / "benchmark_ground_truth.json"
    with open(manifest_file, "w", encoding="utf-8") as f:
        json.dump(BENCHMARK_GROUND_TRUTH, f, indent=2)

    print(f"\nBenchmark ground truth saved to '{manifest_file}' ({len(BENCHMARK_GROUND_TRUTH)} secrets recorded)")
    print("All benchmark repositories ready.")


if __name__ == "__main__":
    main()