import json
import tempfile
from pathlib import Path
from typing import Any, ClassVar, Dict, FrozenSet, List, Optional

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner

REPORT_MOUNT = "/gitleaks-output"
CONFIG_MOUNT = "/gitleaks-config/gitleaks.toml"


class GitleaksScanner(BaseScanner):
    # gitleaks exits 1 when it finds leaks, which is a normal outcome.
    allowed_exit_codes: ClassVar[FrozenSet[int]] = frozenset({0, 1})

    def __init__(self, config_path: Optional[Path] = None, name: str = "gitleaks"):
        super().__init__(name, DOCKER_IMAGES["gitleaks"])
        self.config_path = Path(config_path).resolve() if config_path else None

    def baseline_args(self) -> List[str]:
        return ["version"]

    def extra_docker_args(self, report_dir: Path) -> List[str]:
        # Write the report to a mounted file: stdout is interleaved with log lines.
        args = [
            "-e", "GIT_DISCOVERY_ACROSS_FILESYSTEM=1",
            "-v", f"{report_dir}:{REPORT_MOUNT}",
        ]
        if self.config_path is not None:
            args.extend(["-v", f"{self.config_path}:{CONFIG_MOUNT}:ro"])
        return args

    def scanner_args(self, report_dir: Path) -> List[str]:
        args = [
            "git", CONTAINER_TARGET_MOUNT,
            "--report-format=json",
            f"--report-path={REPORT_MOUNT}/report.json",
            "--no-banner",
            "--redact=0",
        ]
        if self.config_path is not None:
            args.append(f"--config={CONFIG_MOUNT}")
        return args

    def local_scanner_args(self, repo_path: Path, report_dir: Path) -> List[str]:
        report_file = report_dir / "report.json"
        args = [
            "git", str(repo_path),
            "--report-format=json",
            f"--report-path={str(report_file)}",
            "--no-banner",
            "--redact=0",
        ]
        if self.config_path is not None:
            args.extend(["--config", str(self.config_path)])
        return args

    def scan_findings(self, repo_path: Path) -> List[Dict[str, Any]]:
        """Runs Gitleaks into a temporary directory and returns parsed findings without
        overwriting persisted benchmark raw/parsed outputs."""
        if self.config_path is not None and not self.config_path.exists():
            raise FileNotFoundError(f"Gitleaks config not found: {self.config_path}")

        abs_repo = repo_path.resolve()
        if not abs_repo.exists():
            raise FileNotFoundError(f"Repository path not found: {abs_repo}")

        with tempfile.TemporaryDirectory() as tmpdir:
            run, raw = self._execute_scan(abs_repo, Path(tmpdir), monitor_memory=False)
            if run.status != "SUCCESS":
                raise RuntimeError(
                    f"{self.name} on {abs_repo.name}: {run.status} (exit {run.exit_code}) "
                    f"stderr: {run.stderr[:300]!r}"
                )
            return self.parse_findings(raw, abs_repo.name)

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        if not raw_output.strip():
            return []
        try:
            entries = json.loads(raw_output)
        except json.JSONDecodeError as e:
            raise ValueError(f"gitleaks report is not valid JSON: {e}") from e
        if not isinstance(entries, list):
            return []

        return [
            {
                "scanner": self.name,
                "repo": repo_name,
                "file_path": item.get("File", "").lstrip("/"),
                "commit_hash": item.get("Commit", "").strip(),
                "secret_type": item.get("RuleID", "generic"),
                "secret_value": item.get("Secret") or item.get("Match", "").strip(),
                "line_number": item.get("StartLine"),
            }
            for item in entries
        ]