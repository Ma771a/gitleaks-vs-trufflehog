import abc
import json
import re
import shutil
import statistics
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Dict, FrozenSet, List, Optional, Tuple

import git

from config import (
    CONTAINER_TARGET_MOUNT,
    DOCKER_CPU_LIMIT,
    PARSED_RESULTS_DIR,
    RAW_RESULTS_DIR,
    SCANNER_TIMEOUT_SECONDS,
)
from src.evaluation.metrics import compute_throughput

_UNIT_MB = {
    "b": 1 / (1024 * 1024), "kib": 1 / 1024, "kb": 1 / 1000,
    "mib": 1.0, "mb": 1.0, "gib": 1024.0, "gb": 1000.0,
    "tib": 1024.0 * 1024.0, "tb": 1000.0 * 1000.0,
}


def parse_docker_memory_to_mb(raw_mem_str: str) -> float:
    """Parses '45.2MiB / 7.67GiB' into MB."""
    if not raw_mem_str or "/" not in raw_mem_str:
        return 0.0
    match = re.match(r"^([\d.]+)\s*([a-zA-Z]+)$", raw_mem_str.split("/")[0].strip())
    if not match:
        return 0.0
    return round(float(match.group(1)) * _UNIT_MB.get(match.group(2).lower(), 1.0), 2)


class DockerMemoryMonitor:
    """
    Tracks peak container memory.

    Note: cgroup memory.peak / memory.current INCLUDE page cache, so this is
    "cgroup memory", not strict RSS. Label it that way in reports.

    memory.peak is monotonic, so the last poll before the container exits carries
    the peak. The cgroup directory disappears on exit, so any read after the
    process ends is best-effort only.

    Fast path: resolve the cgroup directory once, then read a file every
    CGROUP_POLL_SEC. Slow path (cgroup not readable, e.g. Docker Desktop):
    `docker stats` every STATS_POLL_SEC.
    """

    CGROUP_POLL_SEC = 0.05
    STATS_POLL_SEC = 0.5
    RESOLVE_DEADLINE_SEC = 2.0

    def __init__(self, container_name: str):
        self.container_name = container_name
        self.cgroup_dir: Optional[Path] = None
        self.peak_memory_mb = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _resolve_cgroup_dir(self) -> Optional[Path]:
        try:
            res = subprocess.run(
                ["docker", "inspect", "-f", "{{.Id}}", self.container_name],
                capture_output=True, text=True, timeout=2.0,
            )
        except Exception:
            return None
        cid = res.stdout.strip() if res.returncode == 0 else ""
        if not cid:
            return None

        base = Path("/sys/fs/cgroup")
        candidates = [
            base / "system.slice" / f"docker-{cid}.scope",   # v2, systemd
            base / "docker.slice" / f"docker-{cid}.scope",
            base / "docker" / cid,                            # v2, cgroupfs
            base / "memory" / "system.slice" / f"docker-{cid}.scope",  # v1
            base / "memory" / "docker" / cid,
        ]
        return next((c for c in candidates if c.exists()), None)

    def _read_cgroup_mb(self) -> float:
        if not self.cgroup_dir:
            return 0.0
        for fname in ("memory.peak", "memory.max_usage_in_bytes",
                      "memory.current", "memory.usage_in_bytes"):
            fpath = self.cgroup_dir / fname
            try:
                val = fpath.read_text().strip()
            except OSError:
                continue
            if val.isdigit():
                return round(int(val) / (1024 * 1024), 2)
        return 0.0

    def _read_stats_mb(self) -> float:
        try:
            res = subprocess.run(
                ["docker", "stats", self.container_name, "--no-stream",
                 "--format", "{{.MemUsage}}"],
                capture_output=True, text=True, timeout=2.0,
            )
            if res.returncode == 0:
                return parse_docker_memory_to_mb(res.stdout.strip())
        except Exception:
            pass
        return 0.0

    def _record(self, mb: float) -> None:
        self.peak_memory_mb = max(self.peak_memory_mb, mb)

    def _monitor(self) -> None:
        deadline = time.time() + self.RESOLVE_DEADLINE_SEC
        while self.cgroup_dir is None and time.time() < deadline and not self._stop.is_set():
            self.cgroup_dir = self._resolve_cgroup_dir()
            if self.cgroup_dir is None:
                time.sleep(0.05)

        if self.cgroup_dir is not None:
            while not self._stop.wait(self.CGROUP_POLL_SEC):
                self._record(self._read_cgroup_mb())
        else:
            while not self._stop.wait(self.STATS_POLL_SEC):
                self._record(self._read_stats_mb())

    def start(self) -> None:
        self._thread = threading.Thread(target=self._monitor, daemon=True)
        self._thread.start()

    def stop(self) -> float:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        self._record(self._read_cgroup_mb())  # best effort; usually 0 after exit
        return self.peak_memory_mb


@dataclass
class RunResult:
    status: str            # SUCCESS | TIMEOUT | ERROR
    exit_code: int
    stdout: str
    stderr: str
    duration_sec: float
    peak_memory_mb: float


class BaseScanner(abc.ABC):
    """Abstract scanner: subclasses only describe their image args and parsing."""

    allowed_exit_codes: ClassVar[FrozenSet[int]] = frozenset({0})

    def __init__(self, name: str, docker_image: str):
        self.name = name
        self.docker_image = docker_image

    # ---- subclass hooks -------------------------------------------------
    def extra_docker_args(self, report_dir: Path) -> List[str]:
        """Extra `docker run` flags (env vars, mounts). Optional."""
        return []

    @abc.abstractmethod
    def scanner_args(self, report_dir: Path) -> List[str]:
        """Arguments passed to the scanner image (after the image name)."""

    @abc.abstractmethod
    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        ...

    def baseline_args(self) -> List[str]:
        """Cheap invocation used to estimate fixed container startup cost."""
        return ["--version"]

    # ---- helpers --------------------------------------------------------
    @staticmethod
    def _cpu_flags() -> List[str]:
        return [f"--cpus={DOCKER_CPU_LIMIT}"] if DOCKER_CPU_LIMIT else []

    def build_command(self, repo_path: Path, report_dir: Path, container_name: str) -> List[str]:
        return [
            "docker", "run", f"--name={container_name}",
            *self._cpu_flags(),
            "-e", "GIT_CONFIG_COUNT=1",
            "-e", "GIT_CONFIG_KEY_0=safe.directory",
            "-e", "GIT_CONFIG_VALUE_0=*",
            "-v", f"{repo_path}:{CONTAINER_TARGET_MOUNT}:ro",
            *self.extra_docker_args(report_dir),
            self.docker_image,
            *self.scanner_args(report_dir),
        ]

    @staticmethod
    def get_repo_stats(repo_path: Path) -> Tuple[int, float]:
        try:
            commit_count = sum(1 for _ in git.Repo(repo_path).iter_commits())
        except Exception:
            commit_count = 0
        total_bytes = sum(f.stat().st_size for f in repo_path.rglob("*") if f.is_file())
        return commit_count, round(total_bytes / (1024 * 1024), 3)

    def image_info(self) -> Dict[str, str]:
        """Resolved image ID / repo digests, recorded for reproducibility."""
        try:
            res = subprocess.run(
                ["docker", "image", "inspect", "-f", "{{.Id}} {{.RepoDigests}}", self.docker_image],
                capture_output=True, text=True, timeout=10.0,
            )
            info = res.stdout.strip() if res.returncode == 0 else "unavailable"
        except Exception:
            info = "unavailable"
        return {"image": self.docker_image, "resolved": info}

    def _run_container(self, cmd: List[str], container_name: str,
                       monitor_memory: bool = True) -> RunResult:
        status, exit_code, stdout, stderr = "SUCCESS", 0, "", ""
        monitor = DockerMemoryMonitor(container_name) if monitor_memory else None
        proc = None
        end: Optional[float] = None
        start = time.perf_counter()
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if monitor:
                monitor.start()
            stdout, stderr = proc.communicate(timeout=SCANNER_TIMEOUT_SECONDS)
            end = time.perf_counter()  # stop the clock BEFORE any cleanup work
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            end = time.perf_counter()
            proc.kill()
            stdout, stderr = proc.communicate()
            status = "TIMEOUT"
        except Exception as e:
            end = time.perf_counter()
            status, stderr = "ERROR", str(e)
        finally:
            peak = monitor.stop() if monitor else 0.0
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
        duration = (end if end is not None else time.perf_counter()) - start

        if status == "SUCCESS" and exit_code not in self.allowed_exit_codes:
            status = "ERROR"
        return RunResult(status, exit_code, stdout, stderr, duration, peak)

    def _persist(self, repo_name: str, raw: str) -> Tuple[Path, Path]:
        raw_file = RAW_RESULTS_DIR / f"{self.name}_{repo_name}_raw.txt"
        parsed_file = PARSED_RESULTS_DIR / f"{self.name}_{repo_name}_findings.json"
        raw_file.write_text(raw, encoding="utf-8")
        return raw_file, parsed_file

    # ---- public API -----------------------------------------------------
    def measure_baseline(self, runs: int) -> List[float]:
        """Wall time of an empty invocation (container startup only). First run is
        discarded as warm-up. Used to report net-of-startup times."""
        times: List[float] = []
        for i in range(runs + 1):
            name = f"bench_{self.name}_base_{uuid.uuid4().hex[:8]}"
            cmd = ["docker", "run", f"--name={name}", *self._cpu_flags(),
                   self.docker_image, *self.baseline_args()]
            res = self._run_container(cmd, name, monitor_memory=False)
            if i > 0 and res.status == "SUCCESS":
                times.append(res.duration_sec)
        return times

    def scan(self, repo_path: Path, monitor_memory: bool = True) -> Dict[str, Any]:
        repo_name = repo_path.name
        abs_repo = repo_path.resolve()
        commits, size_mb = self.get_repo_stats(abs_repo)

        container_name = f"bench_{self.name}_{uuid.uuid4().hex[:8]}"
        report_dir = RAW_RESULTS_DIR / f"_report_{container_name}"
        report_dir.mkdir(parents=True, exist_ok=True)

        print(f"[{self.name.upper()}] Scanning '{repo_name}' ({commits} commits, {size_mb} MB)...")
        cmd = self.build_command(abs_repo, report_dir, container_name)
        run = self._run_container(cmd, container_name, monitor_memory=monitor_memory)

        raw = run.stdout
        report_file = report_dir / "report.json"
        if report_file.exists() and report_file.stat().st_size > 0:
            raw = report_file.read_text(encoding="utf-8")
        shutil.rmtree(report_dir, ignore_errors=True)

        raw_file, parsed_file = self._persist(repo_name, raw or run.stderr)

        findings: List[Dict[str, Any]] = []
        if run.status == "SUCCESS":
            findings = self.parse_findings(raw, repo_name)
            parsed_file.write_text(json.dumps(findings, indent=2), encoding="utf-8")
        else:
            parsed_file.unlink(missing_ok=True)
            print(f"{self.name} on {repo_name}: {run.status} (exit {run.exit_code}) "
                  f"stderr: {run.stderr[:300]!r}")

        perf = compute_throughput(commits, size_mb, run.duration_sec, run.peak_memory_mb)
        return {
            "scanner": self.name,
            "repo_name": repo_name,
            "status": run.status,
            "exit_code": run.exit_code,
            "total_commits": commits,
            "repo_size_mb": size_mb,
            "execution_time_sec": perf.execution_time_sec,
            "throughput_commits_per_sec": perf.throughput_commits_sec,
            "throughput_mb_per_sec": perf.throughput_mb_sec,
            "peak_memory_mb": perf.peak_memory_mb,
            "memory_monitored": monitor_memory,
            "findings_count": len(findings),
            "raw_output_path": str(raw_file),
            "parsed_output_path": str(parsed_file),
        }


def median_or_zero(values: List[float]) -> float:
    return round(statistics.median(values), 3) if values else 0.0