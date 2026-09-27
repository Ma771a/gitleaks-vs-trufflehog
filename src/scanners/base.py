import abc
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import git

from config import (
    CONTAINER_TARGET_MOUNT,
    PARSED_RESULTS_DIR,
    RAW_RESULTS_DIR,
    SCANNER_TIMEOUT_SECONDS,
)


def parse_docker_memory_to_mb(raw_mem_str: str) -> float:
    """Parses a Docker memory string (e.g. '45.2MiB / 7.67GiB') into MB."""
    if not raw_mem_str or "/" not in raw_mem_str:
        return 0.0

    used_part = raw_mem_str.split("/")[0].strip()
    match = re.match(r"^([\d.]+)\s*([a-zA-Z]+)$", used_part)
    if not match:
        return 0.0

    val = float(match.group(1))
    unit = match.group(2).lower()

    unit_multipliers = {
        "b": 1 / (1024 * 1024),
        "kib": 1 / 1024,
        "kb": 1 / 1000,
        "mib": 1.0,
        "mb": 1.0,
        "gib": 1024.0,
        "gb": 1000.0,
        "tib": 1024.0 * 1024.0,
        "tb": 1000.0 * 1000.0,
    }

    return round(val * unit_multipliers.get(unit, 1.0), 2)


class DockerMemoryMonitor:
    """
    Tracks container peak RSS memory using cgroups (v2 memory.peak / v1 memory.max_usage_in_bytes)
    with safe direct path resolution and docker stats fallback.
    """

    def __init__(self, container_name: str):
        self.container_name = container_name
        self.container_id: Optional[str] = None
        self.cgroup_dir: Optional[Path] = None
        self.peak_memory_mb: float = 0.0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _resolve_container_info(self) -> bool:
        if self.container_id and self.cgroup_dir and self.cgroup_dir.exists():
            return True

        try:
            res = subprocess.run(
                ["docker", "inspect", "-f", "{{.Id}}", self.container_name],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if res.returncode == 0 and res.stdout.strip():
                cid = res.stdout.strip()
                self.container_id = cid

                # 1. Fast O(1) direct candidate paths across common Docker & systemd layouts
                direct_candidates = [
                    # cgroup v2 systemd / docker slice
                    Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope"),
                    Path(f"/sys/fs/cgroup/docker.slice/docker-{cid}.scope"),
                    Path(f"/sys/fs/cgroup/docker/{cid}"),
                    Path(f"/sys/fs/cgroup/{cid}"),
                    # cgroup v1
                    Path(f"/sys/fs/cgroup/memory/system.slice/docker-{cid}.scope"),
                    Path(f"/sys/fs/cgroup/memory/docker.slice/docker-{cid}.scope"),
                    Path(f"/sys/fs/cgroup/memory/docker/{cid}"),
                    Path(f"/sys/fs/cgroup/memory/{cid}"),
                ]
                for cand in direct_candidates:
                    if cand.exists():
                        self.cgroup_dir = cand
                        return True

                # 2. Safe recursive fallback (safely ignoring unreadable slices)
                cgroup_base = Path("/sys/fs/cgroup")
                if cgroup_base.exists():
                    for root, dirs, _ in os.walk(cgroup_base, followlinks=False):
                        if cid in root:
                            self.cgroup_dir = Path(root)
                            return True
        except Exception:
            pass

        return False

    def read_current_or_peak_cgroup_mb(self) -> float:
        """Reads current usage or kernel-recorded peak from cgroup, with docker stats fallback."""
        if self._resolve_container_info() and self.cgroup_dir:
            # 1. Check cgroup v2 peak / current
            for fname in ["memory.peak", "memory.current"]:
                fpath = self.cgroup_dir / fname
                if fpath.exists():
                    try:
                        val = fpath.read_text().strip()
                        if val.isdigit():
                            return round(int(val) / (1024 * 1024), 2)
                    except Exception:
                        pass

            # 2. Check cgroup v1 max / current usage
            for fname in ["memory.max_usage_in_bytes", "memory.usage_in_bytes"]:
                fpath = self.cgroup_dir / fname
                if fpath.exists():
                    try:
                        val = fpath.read_text().strip()
                        if val.isdigit():
                            return round(int(val) / (1024 * 1024), 2)
                    except Exception:
                        pass

        # 3. Fallback to docker stats query if cgroups are inaccessible
        return self._poll_docker_stats_fallback() or 0.0

    def _poll_docker_stats_fallback(self) -> Optional[float]:
        try:
            res = subprocess.run(
                ["docker", "stats", self.container_name, "--no-stream", "--no-trunc", "--format", "{{.MemUsage}}"],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if res.returncode == 0 and res.stdout.strip():
                return parse_docker_memory_to_mb(res.stdout.strip())
        except Exception:
            pass
        return None

    def _monitor(self):
        deadline = time.time() + 2.0
        while time.time() < deadline and not self._stop_event.is_set():
            if self._resolve_container_info():
                break
            time.sleep(0.01)

        while not self._stop_event.is_set():
            mem_mb = self.read_current_or_peak_cgroup_mb()
            if mem_mb > self.peak_memory_mb:
                self.peak_memory_mb = mem_mb
            time.sleep(0.01)

    def start(self):
        self._thread = threading.Thread(target=self._monitor, daemon=True)
        self._thread.start()

    def stop(self) -> float:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=1.0)

        # Final post-execution check: read kernel peak before container deletion
        final_peak = self.read_current_or_peak_cgroup_mb()
        if final_peak > self.peak_memory_mb:
            self.peak_memory_mb = final_peak

        return self.peak_memory_mb


class BaseScanner(abc.ABC):
    """Abstract Scanner interface for TruffleHog and Gitleaks Docker execution."""

    def __init__(self, name: str, docker_image: str):
        self.name = name
        self.docker_image = docker_image

    @abc.abstractmethod
    def build_command(self, host_repo_path: Path, report_dir: Path) -> List[str]:
        pass

    @abc.abstractmethod
    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        pass

    def get_repo_stats(self, repo_path: Path) -> Tuple[int, float]:
        """Calculates total commit count and repository size in Megabytes."""
        try:
            repo = git.Repo(repo_path)
            commit_count = len(list(repo.iter_commits()))
        except Exception:
            commit_count = 0

        total_bytes = sum(f.stat().st_size for f in repo_path.rglob("*") if f.is_file())
        size_mb = round(total_bytes / (1024 * 1024), 3)
        return commit_count, size_mb

    def _inject_container_name(self, cmd: List[str], container_name: str) -> List[str]:
        """Injects `--name <container_name>` into the `docker run` command."""
        modified_cmd = list(cmd)
        if "run" in modified_cmd:
            run_idx = modified_cmd.index("run")
            modified_cmd.insert(run_idx + 1, f"--name={container_name}")
        return modified_cmd

    def scan(self, repo_path: Path) -> Dict[str, Any]:
        repo_name = repo_path.name
        abs_repo_path = repo_path.resolve()
        commit_count, size_mb = self.get_repo_stats(abs_repo_path)

        unique_id = uuid.uuid4().hex[:8]
        container_name = f"bench_{self.name}_{unique_id}"

        report_dir = RAW_RESULTS_DIR / f"_report_{container_name}"
        report_dir.mkdir(parents=True, exist_ok=True)

        base_cmd = self.build_command(abs_repo_path, report_dir)
        cmd = self._inject_container_name(base_cmd, container_name)

        print(f"[{self.name.upper()}] Scanning '{repo_name}' ({commit_count} commits, {size_mb} MB)...")

        start_time = time.perf_counter()
        raw_stdout = ""
        raw_stderr = ""
        exit_code = 0
        status = "SUCCESS"

        mem_monitor = DockerMemoryMonitor(container_name)

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            mem_monitor.start()

            raw_stdout, raw_stderr = proc.communicate(timeout=SCANNER_TIMEOUT_SECONDS)
            exit_code = proc.returncode

        except subprocess.TimeoutExpired:
            proc.kill()
            raw_stdout, raw_stderr = proc.communicate()
            status = "TIMEOUT"
            print(f"[!] Timeout reached ({SCANNER_TIMEOUT_SECONDS}s) for {self.name} on {repo_name}")
        except Exception as e:
            status = "ERROR"
            raw_stderr = str(e)
            print(f"[!] Error running {self.name}: {e}")
        finally:
            peak_memory_mb = mem_monitor.stop()
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)

        execution_time_seconds = time.perf_counter() - start_time

        if status == "SUCCESS":
            allowed_exit_codes = {0, 1} if self.name == "gitleaks" else {0}
            if exit_code not in allowed_exit_codes:
                status = "ERROR"
                print(
                    f"[!] {self.name} exited with unexpected code {exit_code} on {repo_name}. "
                    f"stderr: {raw_stderr[:300]!r}"
                )

        throughput_commits_per_sec = (
            round(commit_count / execution_time_seconds, 2) if execution_time_seconds > 0 else 0.0
        )
        throughput_mb_per_sec = (
            round(size_mb / execution_time_seconds, 3) if execution_time_seconds > 0 else 0.0
        )

        report_file = report_dir / "report.json"
        if report_file.exists() and report_file.stat().st_size > 0:
            try:
                raw_stdout = report_file.read_text(encoding="utf-8")
            except Exception as e:
                print(f"[!] Failed to read report file for {self.name} on {repo_name}: {e}")

        raw_output_file = RAW_RESULTS_DIR / f"{self.name}_{repo_name}_raw.txt"
        with open(raw_output_file, "w", encoding="utf-8") as f:
            f.write(raw_stdout if raw_stdout else raw_stderr)

        findings = []
        if status == "SUCCESS" and raw_stdout:
            findings = self.parse_findings(raw_stdout, repo_name)

        parsed_output_file = PARSED_RESULTS_DIR / f"{self.name}_{repo_name}_findings.json"
        with open(parsed_output_file, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)

        shutil.rmtree(report_dir, ignore_errors=True)

        return {
            "scanner": self.name,
            "repo_name": repo_name,
            "status": status,
            "exit_code": exit_code,
            "total_commits": commit_count,
            "repo_size_mb": size_mb,
            "execution_time_sec": round(execution_time_seconds, 3),
            "throughput_commits_per_sec": throughput_commits_per_sec,
            "throughput_mb_per_sec": throughput_mb_per_sec,
            "peak_memory_mb": peak_memory_mb,
            "findings_count": len(findings),
            "raw_output_path": str(raw_output_file),
            "parsed_output_path": str(parsed_output_file),
        }