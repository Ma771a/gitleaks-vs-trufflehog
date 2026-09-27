import json
from pathlib import Path
from typing import Any, Dict, List

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner

# Fixed mount point inside the container for the report output directory
REPORT_MOUNT = "/gitleaks-output"


class GitleaksScanner(BaseScanner):
    def __init__(self):
        super().__init__(
            name="gitleaks",
            docker_image=DOCKER_IMAGES["gitleaks"],
        )

    def build_command(self, host_repo_path: Path, report_dir: Path) -> List[str]:
        return [
            "docker", "run",
            "-e", "GIT_DISCOVERY_ACROSS_FILESYSTEM=1",
            "-e", "GIT_CONFIG_COUNT=1",
            "-e", "GIT_CONFIG_KEY_0=safe.directory",
            "-e", "GIT_CONFIG_VALUE_0=*",
            "-v", f"{host_repo_path}:{CONTAINER_TARGET_MOUNT}:ro",
            # FIX: mount a writable host directory and have gitleaks write its
            # report there, instead of "--report-path=/dev/stdout" which was
            # getting lost/interleaved with gitleaks' own INF/WRN log lines when
            # captured through a subprocess pipe. Reading a real file is reliable.
            "-v", f"{report_dir}:{REPORT_MOUNT}",
            self.docker_image,
            "git",
            CONTAINER_TARGET_MOUNT,
            "--report-format=json",
            f"--report-path={REPORT_MOUNT}/report.json",
            "--no-banner",
            "--redact=0",
        ]

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not raw_output or not raw_output.strip():
            return findings

        json_start = raw_output.find("[")
        json_end = raw_output.rfind("]")

        if json_start == -1 or json_end == -1:
            return findings

        try:
            raw_entries = json.loads(raw_output[json_start : json_end + 1])
            for item in raw_entries:
                findings.append({
                    "scanner": self.name,
                    "repo": repo_name,
                    "file_path": item.get("File", "").lstrip("/"),
                    "commit_hash": item.get("Commit", "").strip(),
                    "secret_type": item.get("RuleID", "generic"),
                    "secret_value": item.get("Secret") or item.get("Match", "").strip(),
                    "line_number": item.get("StartLine"),
                })
        except json.JSONDecodeError:
            pass

        return findings