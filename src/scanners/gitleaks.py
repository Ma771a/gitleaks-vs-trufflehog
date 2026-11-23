import json
from pathlib import Path
from typing import Any, ClassVar, Dict, FrozenSet, List

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner

REPORT_MOUNT = "/gitleaks-output"


class GitleaksScanner(BaseScanner):
    # gitleaks exits 1 when it finds leaks, which is a normal outcome.
    allowed_exit_codes: ClassVar[FrozenSet[int]] = frozenset({0, 1})

    def __init__(self):
        super().__init__("gitleaks", DOCKER_IMAGES["gitleaks"])

    def baseline_args(self) -> List[str]:
        return ["version"]

    def extra_docker_args(self, report_dir: Path) -> List[str]:
        # Write the report to a mounted file: stdout is interleaved with log lines.
        return [
            "-e", "GIT_DISCOVERY_ACROSS_FILESYSTEM=1",
            "-v", f"{report_dir}:{REPORT_MOUNT}",
        ]

    def scanner_args(self, report_dir: Path) -> List[str]:
        return [
            "git", CONTAINER_TARGET_MOUNT,
            "--report-format=json",
            f"--report-path={REPORT_MOUNT}/report.json",
            "--no-banner",
            "--redact=0",
        ]

    def local_scanner_args(self, repo_path: Path, report_dir: Path) -> List[str]:
        report_file = report_dir / "report.json"
        return [
            "git", str(repo_path),
            "--report-format=json",
            f"--report-path={str(report_file)}",
            "--no-banner",
            "--redact=0",
        ]

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        if not raw_output.strip():
            return []
        try:
            entries = json.loads(raw_output)
        except json.JSONDecodeError as e:
            raise ValueError(f"gitleaks report is not valid JSON: {e}") from e
        if not isinstance(entries, list):  # gitleaks may write `null` for no findings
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