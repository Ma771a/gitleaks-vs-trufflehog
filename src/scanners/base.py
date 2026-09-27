import abc
import json
import os
import re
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
    """
    Parses a Docker memory string (e.g., '45.2MiB / 7.67GiB' or '1.2GB') into Megabytes (MB).
    Takes only the used memory part before the slash.
    """
    if not raw_mem_str or "/" not in raw_mem_str:
        return 0.0

    # Extract the used memory part before '/'
    used_part = raw_mem_str.split("/")[0].strip()

    # Match numeric value and unit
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

    multiplier = unit_multipliers.get(unit, 1.0)
    return round(val * multiplier, 2)


class DockerMemoryMonitor:
    """
    Background worker streaming `docker stats` for a specific container
    to capture peak memory consumption (RSS/working set).
    """

    def __init__(self, container_name: str):
        self.container_name = container_name
        self.peak_memory_mb: float = 0.0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stats_proc: Optional[subprocess.Popen] = None

    def _monitor(self):
        # Stream container stats without disabling live stream
        cmd = [
            "docker", "stats", self.container_name,
            "--no-trunc",
            "--format", "{{.MemUsage}}"
        ]

        try:
            self._stats_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )

            if self._stats_proc.stdout:
                for line in self._stats_proc.stdout:
                    if self._stop_event.is_set():
                        break
                    line = line.strip()
                    if line:
                        mem_mb = parse_docker_memory_to_mb(line)
                        if mem_mb > self.peak_memory_mb:
                            self.peak_memory_mb = mem_mb

        except Exception:
            pass
        finally:
            if self._stats_proc:
                try:
                    self._stats_proc.terminate()
                    self._stats_proc.wait(timeout=1.0)
                except Exception:
                    self._stats_proc.kill()

    def start(self):
        self._thread = threading.Thread(target=self._monitor, daemon=True)
        self._thread.start()

    def stop(self) -> float:
        self._stop_event.set()
        if self._stats_proc:
            try:
                self._stats_proc.terminate()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
        return self.peak_memory_mb


class BaseScanner(abc.ABC):
    """Abstract Scanner interface for TruffleHog and Gitleaks Docker execution."""

    def __init__(self, name: str, docker_image: str):
        self.name = name
        self.docker_image = docker_image

    @abc.abstractmethod
    def build_command(self, host_repo_path: Path) -> List[str]:
        """Constructs the Docker CLI command list to execute the scan."""
        pass

    @abc.abstractmethod
    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        """Parses raw scanner output into standardized finding schema."""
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
        """
        Executes scanner on target repository, tracks container memory,
        and saves raw & normalized outputs.
        """
        repo_name = repo_path.name
        abs_repo_path = repo_path.resolve()
        commit_count, size_mb = self.get_repo_stats(abs_repo_path)

        # Generate a unique container name for isolated docker stats tracking
        unique_id = uuid.uuid4().hex[:8]
        container_name = f"bench_{self.name}_{unique_id}"

        base_cmd = self.build_command(abs_repo_path)
        cmd = self._inject_container_name(base_cmd, container_name)

        print(f"[{self.name.upper()}] Scanning '{repo_name}' ({commit_count} commits, {size_mb} MB)...")

        start_time = time.perf_counter()
        raw_stdout = ""
        raw_stderr = ""
        exit_code = 0
        status = "SUCCESS"

        # Initialize the container memory tracker
        mem_monitor = DockerMemoryMonitor(container_name)

        try:
            # Start scanner process
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            # Start memory tracking thread once container starts
            mem_monitor.start()

            raw_stdout, raw_stderr = proc.communicate(timeout=SCANNER_TIMEOUT_SECONDS)
            exit_code = proc.returncode

        except subprocess.TimeoutExpired:
            proc.kill()
            raw_stdout, raw_stderr = proc.communicate()
            status = "TIMEOUT"
            # Force remove container in case of timeout
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
            print(f"[!] Timeout reached ({SCANNER_TIMEOUT_SECONDS}s) for {self.name} on {repo_name}")
        except Exception as e:
            status = "ERROR"
            raw_stderr = str(e)
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
            print(f"[!] Error running {self.name}: {e}")
        finally:
            peak_memory_mb = mem_monitor.stop()

        execution_time_seconds = time.perf_counter() - start_time

        # Calculate Throughput Metrics
        throughput_commits_per_sec = round(commit_count / execution_time_seconds, 2) if execution_time_seconds > 0 else 0.0
        throughput_mb_per_sec = round(size_mb / execution_time_seconds, 3) if execution_time_seconds > 0 else 0.0

        # Save raw output
        raw_output_file = RAW_RESULTS_DIR / f"{self.name}_{repo_name}_raw.txt"
        with open(raw_output_file, "w", encoding="utf-8") as f:
            f.write(raw_stdout if raw_stdout else raw_stderr)

        # Parse normalized findings
        findings = []
        if status == "SUCCESS" and raw_stdout:
            findings = self.parse_findings(raw_stdout, repo_name)

        # Save parsed findings
        parsed_output_file = PARSED_RESULTS_DIR / f"{self.name}_{repo_name}_findings.json"
        with open(parsed_output_file, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)

        benchmark_metadata = {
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

        return benchmark_metadata